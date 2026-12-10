/* Crypto on MCU series, part 2: software reference from X-CUBE-CRYPTOLIB v5.0.0 (no accelerators),
 * to compare with the PKA and SAES:
 *   AES-128-GCM (16 B / 64 B / 1 KB), ECDSA P-256 and ECDH P-256 (LOWMEM and HIGHMEM variants), X25519.
 * The ST library is not in this repository (license SLA0044) - download it yourself from st.com. */
#include <string.h>
#include "crypto.h"
#include "cmox_crypto.h"
#include "kat_basics_vectors.h"
#include "kat_ecdsa_vectors.h"
#include "kat_pka_saes_vectors.h"

cmox_init_retval_t cmox_ll_init(void *pArg)   { (void)pArg; return CMOX_INIT_SUCCESS; }
cmox_init_retval_t cmox_ll_deInit(void *pArg) { (void)pArg; return CMOX_INIT_SUCCESS; }

static uint8_t membuf[8192] __attribute__((aligned(8)));   /* ECC working buffer (HIGHMEM variants need more) */
static cmox_ecc_handle_t ecc;

static uint8_t data1k[1024] __attribute__((aligned(4)));
static uint8_t out1k[1024 + 16] __attribute__((aligned(4)));
static uint8_t key128[16], nonce[12];

static int measure_setup(void);

int sw_init(void)
{
  if (cmox_initialize(NULL) != CMOX_INIT_SUCCESS) return -1;
  cmox_ecc_construct(&ecc, CMOX_ECC256_MATH_FUNCS, membuf, sizeof membuf);
  if (trng_fill(data1k, sizeof data1k) || trng_fill(key128, sizeof key128) || trng_fill(nonce, sizeof nonce)) return -1;
  return measure_setup();
}

/* ------------------------------------------------------------------ helpers for the PKA cross checks */
int sw_ecdsa_verify_p256(const uint8_t pub_xy[64], const uint8_t hash[32], const uint8_t sig_rs[64])
{
  uint32_t fc = 0;
  return (cmox_ecdsa_verify(&ecc, CMOX_ECC_SECP256R1_LOWMEM, pub_xy, 64, hash, 32, sig_rs, 64, &fc) == CMOX_ECC_AUTH_SUCCESS
          && fc == CMOX_ECC_AUTH_SUCCESS) ? 0 : -1;
}

int sw_ecdsa_sign_p256(const uint8_t priv[32], const uint8_t hash[32], uint8_t sig_rs[64])
{
  uint8_t rnd[80]; size_t l; cmox_ecc_retval_t r;
  do {
    if (trng_fill(rnd, sizeof rnd)) return -1;
    r = cmox_ecdsa_sign(&ecc, CMOX_ECC_SECP256R1_LOWMEM, rnd, sizeof rnd, priv, 32, hash, 32, sig_rs, &l);
  } while (r == CMOX_ECC_ERR_WRONG_RANDOM);
  return r == CMOX_ECC_SUCCESS ? 0 : -1;
}

int sw_ecdh_p256(const uint8_t priv[32], const uint8_t peer_xy[64], uint8_t secret[64], size_t *secret_len)
{
  return cmox_ecdh(&ecc, CMOX_ECC_SECP256R1_LOWMEM, priv, 32, peer_xy, 64, secret, secret_len) == CMOX_ECC_SUCCESS ? 0 : -1;
}

/* ------------------------------------------------------------------ test vectors */
void sw_kat(report_fn report)
{
  uint8_t buf[128]; size_t len; uint32_t fc;
  uint8_t pub[64], sig[64], peer[64];

  report("SW AES-128-GCM encrypt              GCM TC4",
         cmox_aead_encrypt(CMOX_AESFAST_GCMFAST_ENC_ALGO, kp_gcm_pt, sizeof kp_gcm_pt, 16, kp_gcm_key, sizeof kp_gcm_key,
                           kp_gcm_iv, sizeof kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad, buf, &len) == CMOX_CIPHER_SUCCESS
         && len == sizeof kp_gcm_ct_tag && !memcmp(buf, kp_gcm_ct_tag, len));

  memcpy(pub, rfc6979_ux, 32); memcpy(pub + 32, rfc6979_uy, 32);
  memcpy(sig, rfc6979_r, 32); memcpy(sig + 32, rfc6979_s, 32);
  report("SW ECDSA P-256 verify (LOWMEM)      RFC 6979 A.2.5",
         cmox_ecdsa_verify(&ecc, CMOX_ECC_SECP256R1_LOWMEM, pub, 64, rfc6979_hash, 32, sig, 64, &fc) == CMOX_ECC_AUTH_SUCCESS
         && fc == CMOX_ECC_AUTH_SUCCESS);
  report("SW ECDSA P-256 verify (HIGHMEM)     RFC 6979 A.2.5",
         cmox_ecdsa_verify(&ecc, CMOX_ECC_SECP256R1_HIGHMEM, pub, 64, rfc6979_hash, 32, sig, 64, &fc) == CMOX_ECC_AUTH_SUCCESS
         && fc == CMOX_ECC_AUTH_SUCCESS);

  memcpy(peer, cdh_peer_x, 32); memcpy(peer + 32, cdh_peer_y, 32);
  len = 0;
  report("SW ECDH P-256 shared secret         NIST CAVS CDH #0",
         cmox_ecdh(&ecc, CMOX_ECC_SECP256R1_LOWMEM, cdh_d, 32, peer, 64, buf, &len) == CMOX_ECC_SUCCESS
         && len >= 32 && !memcmp(buf, cdh_z, 32));
  out("#   cmox_ecdh P-256 output length: "); { char c[3] = {(char)('0' + len / 10), (char)('0' + len % 10), 0}; out(c); } out(" B\r\n");
  peer[63] ^= 0x01u;
  report("SW ECDH rejects a point off the curve",
         cmox_ecdh(&ecc, CMOX_ECC_SECP256R1_LOWMEM, cdh_d, 32, peer, 64, buf, &len) != CMOX_ECC_SUCCESS);
}

/* ------------------------------------------------------------------ measured operations */
static int gcm_enc(size_t n)
{
  size_t len;
  return cmox_aead_encrypt(CMOX_AESFAST_GCMFAST_ENC_ALGO, data1k, n, 16, key128, sizeof key128,
                           nonce, sizeof nonce, NULL, 0, out1k, &len) == CMOX_CIPHER_SUCCESS ? 0 : -1;
}
static int gcm_16(void) { return gcm_enc(16); }
static int gcm_64(void) { return gcm_enc(64); }
static int gcm_1k(void) { return gcm_enc(1024); }

static uint8_t epriv[32], epub[64], esig[64], peer_pub[64];

static int kg(const cmox_ecc_impl_t impl)
{
  uint8_t rnd[80]; size_t a, b; cmox_ecc_retval_t r;
  do {
    if (trng_fill(rnd, sizeof rnd)) return -1;
    r = cmox_ecdsa_keyGen(&ecc, impl, rnd, sizeof rnd, epriv, &a, epub, &b);
  } while (r == CMOX_ECC_ERR_WRONG_RANDOM);
  return r == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int sign(const cmox_ecc_impl_t impl)
{
  uint8_t rnd[80]; size_t l; cmox_ecc_retval_t r;
  do {
    if (trng_fill(rnd, sizeof rnd)) return -1;
    r = cmox_ecdsa_sign(&ecc, impl, rnd, sizeof rnd, epriv, 32, kc_digest256, 32, esig, &l);
  } while (r == CMOX_ECC_ERR_WRONG_RANDOM);
  return r == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int verify(const cmox_ecc_impl_t impl)
{
  uint32_t fc;
  return (cmox_ecdsa_verify(&ecc, impl, epub, 64, kc_digest256, 32, esig, 64, &fc) == CMOX_ECC_AUTH_SUCCESS
          && fc == CMOX_ECC_AUTH_SUCCESS) ? 0 : -1;
}
static int ecdh(const cmox_ecc_impl_t impl)
{
  uint8_t s[64]; size_t len;
  return cmox_ecdh(&ecc, impl, epriv, 32, peer_pub, 64, s, &len) == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int kg_lo(void)   { return kg(CMOX_ECC_SECP256R1_LOWMEM); }
static int sign_lo(void) { return sign(CMOX_ECC_SECP256R1_LOWMEM); }
static int ver_lo(void)  { return verify(CMOX_ECC_SECP256R1_LOWMEM); }
static int ecdh_lo(void) { return ecdh(CMOX_ECC_SECP256R1_LOWMEM); }
static int kg_hi(void)   { return kg(CMOX_ECC_SECP256R1_HIGHMEM); }
static int sign_hi(void) { return sign(CMOX_ECC_SECP256R1_HIGHMEM); }
static int ver_hi(void)  { return verify(CMOX_ECC_SECP256R1_HIGHMEM); }
static int ecdh_hi(void) { return ecdh(CMOX_ECC_SECP256R1_HIGHMEM); }

static const uint8_t x25519_base[32] = {9};
static uint8_t x_priv[32];
static int x25519_shared(void)
{
  uint8_t s[32]; size_t len;
  return cmox_ecdh(&ecc, CMOX_ECC_CURVE25519, x_priv, 32, kp_x_b_pub, 32, s, &len) == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int x25519_keypair(void)
{
  uint8_t pub[32]; size_t len;
  if (trng_fill(x_priv, sizeof x_priv)) return -1;
  return cmox_ecdh(&ecc, CMOX_ECC_CURVE25519, x_priv, 32, x25519_base, 32, pub, &len) == CMOX_ECC_SUCCESS ? 0 : -1;
}

/* before the measurements: a peer public key for ECDH, then our key pair and a signature (all from the library) */
static int measure_setup(void)
{
  if (kg_lo()) return -1;
  memcpy(peer_pub, epub, 64);
  return kg_lo() || sign_lo();
}

#define N 50U
#define N_SLOW 20U   /* software ECC: ~10-20 ms per operation */
const op_t sw_ops[] = {
  {"AES-128-GCM", "SW", "enc_16B", gcm_16, N},
  {"AES-128-GCM", "SW", "enc_64B", gcm_64, N},
  {"AES-128-GCM", "SW", "enc_1KB", gcm_1k, N},
  {"ECDSA-P256", "SW-LOWMEM", "keypair", kg_lo, N_SLOW},
  {"ECDSA-P256", "SW-LOWMEM", "sign", sign_lo, N_SLOW},
  {"ECDSA-P256", "SW-LOWMEM", "verify", ver_lo, N_SLOW},
  {"ECDH-P256", "SW-LOWMEM", "shared", ecdh_lo, N_SLOW},
  {"ECDSA-P256", "SW-HIGHMEM", "keypair", kg_hi, N_SLOW},
  {"ECDSA-P256", "SW-HIGHMEM", "sign", sign_hi, N_SLOW},
  {"ECDSA-P256", "SW-HIGHMEM", "verify", ver_hi, N_SLOW},
  {"ECDH-P256", "SW-HIGHMEM", "shared", ecdh_hi, N_SLOW},
  {"X25519", "SW", "keypair", x25519_keypair, N_SLOW},
  {"X25519", "SW", "shared", x25519_shared, N_SLOW},
};
const uint32_t sw_ops_count = sizeof sw_ops / sizeof sw_ops[0];
