/* Crypto on MCU series, part 1 "basics": shared declarations for NUCLEO-H533RE. */
#ifndef CRYPTO_H
#define CRYPTO_H
#include <stddef.h>
#include <stdint.h>

/* Measured operation: returns 0 on success */
typedef int (*op_fn)(void);
typedef struct { const char *alg; const char *impl; const char *op; op_fn f; uint32_t n; } op_t;

/* Random bytes from the hardware TRNG (HAL_RNG). Returns 0 on success. */
int trng_fill(uint8_t *out, size_t len);

/* Constant-time comparison (does not stop at the first differing byte). Returns 0 if equal. */
int ct_compare(const uint8_t *a, const uint8_t *b, size_t len);

/* Software: X-CUBE-CRYPTOLIB (crypto_sw.c) */
int sw_init(void);
void sw_kat(void (*report)(const char *name, int ok));
extern const op_t sw_ops[];
extern const uint32_t sw_ops_count;

/* Hardware: AES, HASH, RNG through the HAL (crypto_hw.c) */
int hw_init(void);
void hw_kat(void (*report)(const char *name, int ok));
extern const op_t hw_ops[];
extern const uint32_t hw_ops_count;

void app_run(void);
#endif
