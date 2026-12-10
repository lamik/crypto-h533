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

/* Software reference: X-CUBE-CRYPTOLIB (crypto_sw.c) */
int sw_init(void);
void sw_kat(report_fn report);
extern const op_t sw_ops[];
extern const uint32_t sw_ops_count;

/* PKA: ECDSA and ECDH on P-256 through the HAL (crypto_pka.c) */
int pka_init(void);
void pka_kat(report_fn report);
extern const op_t pka_ops[];
extern const uint32_t pka_ops_count;

/* AES and SAES: AES-GCM, hardware key DHUK, wrapped and shared keys (crypto_saes.c) */
int saes_init(void);
void saes_kat(report_fn report);
extern const op_t saes_ops[];
extern const uint32_t saes_ops_count;

/* Software P-256 helpers, used to cross-check the PKA (crypto_sw.c). Return 0 on success / valid signature. */
int sw_ecdsa_verify_p256(const uint8_t pub_xy[64], const uint8_t hash[32], const uint8_t sig_rs[64]);
int sw_ecdsa_sign_p256(const uint8_t priv[32], const uint8_t hash[32], uint8_t sig_rs[64]);
int sw_ecdh_p256(const uint8_t priv[32], const uint8_t peer_xy[64], uint8_t secret[64], size_t *secret_len);

void app_run(void);
#endif
