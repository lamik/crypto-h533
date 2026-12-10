/* Crypto on MCU series, part 2 "PKA and SAES" on NUCLEO-H533RE (STM32H533RET6, 250 MHz).
 *
 * 1) checks the PKA (ECDSA, ECDH on P-256) and SAES (AES-GCM, DHUK, wrapped and shared keys) against official
 *    test vectors (KAT) and against the software library (X-CUBE-CRYPTOLIB),
 * 2) measures every operation with the DWT cycle counter (interrupts disabled while measuring)
 *    and its peak stack usage (stack painting).
 * Output: text on USART2 = ST-LINK virtual COM port (115200 8N1). */
#include <string.h>
#include "main.h"
#include "crypto.h"

extern UART_HandleTypeDef huart2;
extern RNG_HandleTypeDef hrng;
extern uint32_t _sstack;   /* bottom of the stack from the CubeMX linker script (_estack - _Min_Stack_Size) */

/* ------------------------------------------------------------------ output to VCP */
void out(const char *s) { HAL_UART_Transmit(&huart2, (const uint8_t *)s, (uint16_t)strlen(s), HAL_MAX_DELAY); }
static void out_u32(uint32_t v)
{
  char b[11]; int i = 10; b[i] = 0;
  do { b[--i] = (char)('0' + v % 10U); v /= 10U; } while (v);
  out(&b[i]);
}
void out_hex(const uint8_t *p, size_t n)
{
  static const char h[] = "0123456789abcdef";
  char b[3] = {0};
  for (size_t i = 0; i < n; i++) { b[0] = h[p[i] >> 4]; b[1] = h[p[i] & 15]; out(b); }
}
/* time in microseconds with 2 decimal places (cycles / HCLK) */
static void out_us(uint32_t cyc, uint32_t hz)
{
  uint32_t per_us = hz / 1000000U;
  uint32_t x100 = (uint32_t)(((uint64_t)cyc * 100U) / per_us);
  out_u32(x100 / 100U); out(".");
  if (x100 % 100U < 10U) out("0");
  out_u32(x100 % 100U);
}

/* ------------------------------------------------------------------ TRNG and comparison */
int trng_fill(uint8_t *dst, size_t len)
{
  while (len) {
    uint32_t r;
    if (HAL_RNG_GenerateRandomNumber(&hrng, &r) != HAL_OK) return -1;
    size_t k = len < 4U ? len : 4U;
    memcpy(dst, &r, k);
    dst += k; len -= k;
  }
  return 0;
}

/* random 1 <= k < n: draw len bytes until the number is in range (for P-256 almost always the first draw) */
int trng_scalar(uint8_t *k, const uint8_t *n, size_t len)
{
  for (int tries = 0; tries < 64; tries++) {
    if (trng_fill(k, len)) return -1;
    int lt = 0, gt = 0, nz = 0;   /* k < n ? (big-endian compare without an early exit) */
    for (size_t i = 0; i < len; i++) {
      int l = k[i] < n[i], g = k[i] > n[i];
      lt |= l & !gt & !lt; gt |= g & !lt & !gt;
      nz |= k[i];
    }
    if (lt && nz) return 0;
  }
  return -1;
}

int ct_compare(const uint8_t *a, const uint8_t *b, size_t len)
{
  uint8_t d = 0;
  for (size_t i = 0; i < len; i++) d |= (uint8_t)(a[i] ^ b[i]);
  return d;   /* 0 = equal; timing does not depend on where the difference is */
}

/* ------------------------------------------------------------------ measurement */
#define N_MAX 50U
static uint32_t samples[N_MAX];
static int kat_bad;

static void report(const char *name, int ok)
{
  out(ok ? "  [OK]   " : "  [FAIL] "); out(name); out("\r\n");
  if (!ok) kat_bad++;
}

static uint32_t measure(op_fn f, int *fail)
{
  __disable_irq();
  uint32_t t0 = DWT->CYCCNT;
  int r = f();
  uint32_t t1 = DWT->CYCCNT;
  __enable_irq();
  if (r) (*fail)++;
  return t1 - t0;
}

#define PAINT 0xA5A5A5A5u
static __attribute__((noinline)) uint32_t stack_usage(op_fn f, int *fail)
{
  uint32_t sp = __get_MSP();
  uint32_t *lo = &_sstack, *hi = (uint32_t *)((sp - 64U) & ~3U);
  for (uint32_t *p = lo; p < hi; p++) *p = PAINT;
  if (f()) (*fail)++;
  uint32_t *p = lo;
  while (p < hi && *p == PAINT) p++;
  return sp - (uint32_t)p;
}

static void sort_u32(uint32_t *a, uint32_t n)
{
  for (uint32_t i = 1; i < n; i++) { uint32_t v = a[i], j = i; while (j && a[j - 1] > v) { a[j] = a[j - 1]; j--; } a[j] = v; }
}

/* R,alg,impl,op,n,min_cyc,median_cyc,max_cyc,median_us,stack_bytes,fail */
static void run(const op_t *o, uint32_t hz)
{
  int fail = 0;
  uint32_t n = o->n > N_MAX ? N_MAX : o->n;
  uint32_t st = stack_usage(o->f, &fail);
  for (uint32_t i = 0; i < n; i++) samples[i] = measure(o->f, &fail);
  sort_u32(samples, n);
  out("R,"); out(o->alg); out(","); out(o->impl); out(","); out(o->op); out(",");
  out_u32(n); out(","); out_u32(samples[0]); out(","); out_u32(samples[n / 2U]); out(",");
  out_u32(samples[n - 1U]); out(","); out_us(samples[n / 2U], hz); out(","); out_u32(st); out(",");
  out_u32((uint32_t)fail); out("\r\n");
}

void app_run(void)
{
  uint32_t hz = HAL_RCC_GetHCLKFreq();
  DCB->DEMCR |= DCB_DEMCR_TRCENA_Msk;   /* core cycle counter */
  DWT->CYCCNT = 0;
  DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;

  HAL_Delay(1500);   /* time to open the terminal after reset */
  out("\r\n# crypto-h533: part 2 \"PKA and SAES\" | NUCLEO-H533RE | HCLK=");
  out_u32(hz / 1000000U); out(" MHz | GCC " __VERSION__ "\r\n");

  if (sw_init() != 0) out("# sw_init: FAIL\r\n");
  if (pka_init() != 0) out("# pka_init: FAIL\r\n");
  if (saes_init() != 0) out("# saes_init: FAIL\r\n");

  out("# Test vectors (KAT) - software, X-CUBE-CRYPTOLIB:\r\n");
  sw_kat(report);
  out("# Test vectors (KAT) - PKA via HAL:\r\n");
  pka_kat(report);
  out("# Test vectors (KAT) - AES / SAES via HAL:\r\n");
  saes_kat(report);
  out("# KAT: "); out(kat_bad ? "FAILURES" : "all OK"); out("\r\n");

  out("H,alg,impl,op,n,min_cyc,median_cyc,max_cyc,median_us,stack_bytes,fail\r\n");
  for (uint32_t i = 0; i < sw_ops_count; i++) run(&sw_ops[i], hz);
  for (uint32_t i = 0; i < pka_ops_count; i++) run(&pka_ops[i], hz);
  for (uint32_t i = 0; i < saes_ops_count; i++) run(&saes_ops[i], hz);
  out("# DONE\r\n");
}
