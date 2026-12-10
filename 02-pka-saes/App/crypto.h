/* Crypto on MCU series, part 2 "PKA and SAES": shared declarations for NUCLEO-H533RE. */
#ifndef CRYPTO_H
#define CRYPTO_H
#include <stddef.h>
#include <stdint.h>

/* Measured operation: returns 0 on success */
typedef int (*op_fn)(void);
typedef struct { const char *alg; const char *impl; const char *op; op_fn f; uint32_t n; } op_t;
typedef void (*report_fn)(const char *name, int ok);

/* Random bytes from the hardware TRNG (HAL_RNG). Returns 0 on success. */
int trng_fill(uint8_t *out, size_t len);
/* Random integer 1 <= k < n (big-endian, len bytes), rejection sampling from the TRNG. Returns 0 on success. */
int trng_scalar(uint8_t *k, const uint8_t *n, size_t len);

/* Constant-time comparison (does not stop at the first differing byte). Returns 0 if equal. */
int ct_compare(const uint8_t *a, const uint8_t *b, size_t len);

/* Text output on the ST-LINK virtual COM port (app.c) */
void out(const char *s);
void out_hex(const uint8_t *p, size_t n);
void out_u32(uint32_t v);
void out_us(uint32_t cycles, uint32_t hz);
void sort_u32(uint32_t *a, uint32_t n);

/* Software reference: X-CUBE-CRYPTOLIB (crypto_sw.c) */
int sw_init(void);
void sw_kat(report_fn report);
extern const op_t sw_ops[];
extern const uint32_t sw_ops_count;

/* PKA: ECDSA/ECDH on P-256 and P-384, RSA-2048/3072 through the HAL (crypto_pka.c) */
int pka_init(void);
void pka_kat(report_fn report);
extern const op_t pka_ops[];
extern const uint32_t pka_ops_count;
void pka_it_report(uint32_t hz);   /* interrupt mode: CPU time used while the PKA computes */

/* AES and SAES: AES-GCM, hardware key DHUK, wrapped and shared keys (crypto_saes.c) */
int saes_init(void);
void saes_kat(report_fn report);
extern const op_t saes_ops[];
extern const uint32_t saes_ops_count;

/* Software helpers (X-CUBE-CRYPTOLIB) to cross-check the PKA; bits = 256 or 384. Return 0 on success / valid. */
int sw_ecdsa_verify(int bits, const uint8_t *pub_xy, const uint8_t *hash, const uint8_t *sig_rs);
int sw_ecdsa_sign(int bits, const uint8_t *priv, const uint8_t *hash, uint8_t *sig_rs);
int sw_ecdh(int bits, const uint8_t *priv, const uint8_t *peer_xy, uint8_t *secret, size_t *secret_len);

void app_run(void);
#endif
