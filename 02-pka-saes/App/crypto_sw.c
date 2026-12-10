/* Crypto on MCU series, part 2: software reference from X-CUBE-CRYPTOLIB v5.0.0 (no accelerators),
 * to compare with the PKA and SAES:
 *   AES-128-GCM (16 B / 64 B / 1 KB), ECDSA and ECDH on P-256 and P-384 (LOWMEM and HIGHMEM variants), X25519,
 *   RSA-2048/3072 PKCS#1 v1.5 (constant-time private exponentiation, MIDMEM and HIGHMEM, CRT).
 * The ST library is not in this repository (license SLA0044) - download it yourself from st.com. */
#include <string.h>
#include "crypto.h"
#include "cmox_crypto.h"
#include "kat_basics_vectors.h"
#include "kat_ecdsa_vectors.h"
#include "kat_pka_saes_vectors.h"
#include "kat_ext_vectors.h"

cmox_init_retval_t cmox_ll_init(void *pArg)   { (void)pArg; return CMOX_INIT_SUCCESS; }
cmox_init_retval_t cmox_ll_deInit(void *pArg) { (void)pArg; return CMOX_INIT_SUCCESS; }

static uint8_t membuf[16384] __attribute__((aligned(8)));  /* working buffer (RSA-3072 HIGHMEM needs the most) */
static cmox_ecc_handle_t ecc, ecc384;
static cmox_rsa_handle_t rsa_pub, rsa_mid, rsa_high;
static cmox_rsa_key_t k2048_pub, k2048_priv, k3072_pub, k3072_priv;

static uint8_t data1k[1024] __attribute__((aligned(4)));
static uint8_t out1k[1024 + 16] __attribute__((aligned(4)));
static uint8_t key128[16], nonce[12];

static int measure_setup(void);

int sw_init(void)
{
  if (cmox_initialize(NULL) != CMOX_INIT_SUCCESS) return -1;
  cmox_ecc_construct(&ecc, CMOX_ECC256_MATH_FUNCS, membuf, sizeof membuf);    /* SUPERFAST256 */
  cmox_ecc_construct(&ecc384, CMOX_MATH_FUNCS_FAST, membuf, sizeof membuf);     /* fastest set for P-384 */
  cmox_rsa_construct(&rsa_pub, CMOX_RSA_MATH_FUNCS, CMOX_MODEXP_PUBLIC, membuf, sizeof membuf);
  cmox_rsa_construct(&rsa_mid, CMOX_RSA_MATH_FUNCS, CMOX_MODEXP_PRIVATE_MIDMEM_CRT, membuf, sizeof membuf);
  cmox_rsa_construct(&rsa_high, CMOX_RSA_MATH_FUNCS, CMOX_MODEXP_PRIVATE_HIGHMEM_CRT, membuf, sizeof membuf);
  if (cmox_rsa_setKey(&k2048_pub, rsa2048_n, 256, rsa2048_e, 3) != CMOX_RSA_SUCCESS ||
      cmox_rsa_setKeyCRT(&k2048_priv, 2048, rsa2048_dp, 128, rsa2048_dq, 128, rsa2048_p, 128, rsa2048_q, 128, rsa2048_iq, 128) != CMOX_RSA_SUCCESS ||
      cmox_rsa_setKey(&k3072_pub, rsa3072_n, 384, rsa3072_e, 3) != CMOX_RSA_SUCCESS ||
      cmox_rsa_setKeyCRT(&k3072_priv, 3072, rsa3072_dp, 192, rsa3072_dq, 192, rsa3072_p, 192, rsa3072_q, 192, rsa3072_iq, 192) != CMOX_RSA_SUCCESS)
    return -1;
  if (trng_fill(data1k, sizeof data1k) || trng_fill(key128, sizeof key128) || trng_fill(nonce, sizeof nonce)) return -1;
  return measure_setup();
}

/* ------------------------------------------------------------------ helpers for the PKA cross checks */
static cmox_ecc_handle_t *ctx(int bits) { return bits == 384 ? &ecc384 : &ecc; }
static cmox_ecc_impl_t curve(int bits)  { return bits == 384 ? CMOX_ECC_SECP384R1_LOWMEM : CMOX_ECC_SECP256R1_LOWMEM; }

int sw_ecdsa_verify(int bits, const uint8_t *pub_xy, const uint8_t *hash, const uint8_t *sig_rs)
{
  uint32_t fc = 0; size_t L = (size_t)bits / 8U;
  return (cmox_ecdsa_verify(ctx(bits), curve(bits), pub_xy, 2 * L, hash, L, sig_rs, 2 * L, &fc) == CMOX_ECC_AUTH_SUCCESS
          && fc == CMOX_ECC_AUTH_SUCCESS) ? 0 : -1;
}

int sw_ecdsa_sign(int bits, const uint8_t *priv, const uint8_t *hash, uint8_t *sig_rs)
{
  uint8_t rnd[96]; size_t l, L = (size_t)bits / 8U; cmox_ecc_retval_t r;
  do {
    if (trng_fill(rnd, sizeof rnd)) return -1;
    r = cmox_ecdsa_sign(ctx(bits), curve(bits), rnd, sizeof rnd, priv, L, hash, L, sig_rs, &l);
  } while (r == CMOX_ECC_ERR_WRONG_RANDOM);
  return r == CMOX_ECC_SUCCESS ? 0 : -1;
}

int sw_ecdh(int bits, const uint8_t *priv, const uint8_t *peer_xy, uint8_t *secret, size_t *secret_len)
{
  size_t L = (size_t)bits / 8U;
  return cmox_ecdh(ctx(bits), curve(bits), priv, L, peer_xy, 2 * L, secret, secret_len) == CMOX_ECC_SUCCESS ? 0 : -1;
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

  report("SW ECDSA P-384 accepts OpenSSL signature", sw_ecdsa_verify(384, p384_pub_a, p384_digest, p384_sig_a) == 0);
  len = 0;
  report("SW ECDH P-384 shared secret         OpenSSL",
         sw_ecdh(384, p384_priv_a, p384_pub_b, buf, &len) == 0 && len >= 48 && !memcmp(buf, p384_shared, 48));
  {
    static uint8_t sig[384]; size_t sl; uint32_t f;
    report("SW RSA-2048 sign = OpenSSL (PKCS#1 v1.5)",
           cmox_rsa_pkcs1v15_sign(&rsa_mid, &k2048_priv, rsa_digest, CMOX_RSA_PKCS1V15_HASH_SHA256, sig, &sl) == CMOX_RSA_SUCCESS
           && sl == 256 && !memcmp(sig, rsa2048_sig, 256));
    report("SW RSA-3072 sign = OpenSSL (PKCS#1 v1.5)",
           cmox_rsa_pkcs1v15_sign(&rsa_high, &k3072_priv, rsa_digest, CMOX_RSA_PKCS1V15_HASH_SHA256, sig, &sl) == CMOX_RSA_SUCCESS
           && sl == 384 && !memcmp(sig, rsa3072_sig, 384));
    report("SW RSA-3072 verify OpenSSL signature",
           cmox_rsa_pkcs1v15_verify(&rsa_pub, &k3072_pub, rsa_digest, CMOX_RSA_PKCS1V15_HASH_SHA256, rsa3072_sig, 384, &f)
             == CMOX_RSA_AUTH_SUCCESS && f == CMOX_RSA_AUTH_SUCCESS);
  }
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

/* P-384 */
static uint8_t e4priv[48], e4pub[96], e4sig[96];
static int kg4(const cmox_ecc_impl_t impl)
{
  uint8_t rnd[96]; size_t a, b; cmox_ecc_retval_t r;
  do {
    if (trng_fill(rnd, sizeof rnd)) return -1;
    r = cmox_ecdsa_keyGen(&ecc384, impl, rnd, sizeof rnd, e4priv, &a, e4pub, &b);
  } while (r == CMOX_ECC_ERR_WRONG_RANDOM);
  return r == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int sign4(const cmox_ecc_impl_t impl)
{
  uint8_t rnd[96]; size_t l; cmox_ecc_retval_t r;
  do {
    if (trng_fill(rnd, sizeof rnd)) return -1;
    r = cmox_ecdsa_sign(&ecc384, impl, rnd, sizeof rnd, e4priv, 48, p384_digest, 48, e4sig, &l);
  } while (r == CMOX_ECC_ERR_WRONG_RANDOM);
  return r == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int verify4(const cmox_ecc_impl_t impl)
{
  uint32_t fc;
  return (cmox_ecdsa_verify(&ecc384, impl, e4pub, 96, p384_digest, 48, e4sig, 96, &fc) == CMOX_ECC_AUTH_SUCCESS
          && fc == CMOX_ECC_AUTH_SUCCESS) ? 0 : -1;
}
static int ecdh4(const cmox_ecc_impl_t impl)
{
  uint8_t s[96]; size_t len;
  return cmox_ecdh(&ecc384, impl, e4priv, 48, p384_pub_b, 96, s, &len) == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int kg4_lo(void)   { return kg4(CMOX_ECC_SECP384R1_LOWMEM); }
static int sign4_lo(void) { return sign4(CMOX_ECC_SECP384R1_LOWMEM); }
static int ver4_lo(void)  { return verify4(CMOX_ECC_SECP384R1_LOWMEM); }
static int ecdh4_lo(void) { return ecdh4(CMOX_ECC_SECP384R1_LOWMEM); }
static int kg4_hi(void)   { return kg4(CMOX_ECC_SECP384R1_HIGHMEM); }
static int sign4_hi(void) { return sign4(CMOX_ECC_SECP384R1_HIGHMEM); }
static int ver4_hi(void)  { return verify4(CMOX_ECC_SECP384R1_HIGHMEM); }
static int ecdh4_hi(void) { return ecdh4(CMOX_ECC_SECP384R1_HIGHMEM); }

/* RSA PKCS#1 v1.5 with SHA-256 */
static uint8_t rsig[384]; static size_t rsig_len;
static int rsa_sign(cmox_rsa_handle_t *h, cmox_rsa_key_t *k)
{
  return cmox_rsa_pkcs1v15_sign(h, k, rsa_digest, CMOX_RSA_PKCS1V15_HASH_SHA256, rsig, &rsig_len) == CMOX_RSA_SUCCESS ? 0 : -1;
}
static int rsa_ver(cmox_rsa_key_t *k, const uint8_t *sig, size_t len)
{
  uint32_t f;
  return (cmox_rsa_pkcs1v15_verify(&rsa_pub, k, rsa_digest, CMOX_RSA_PKCS1V15_HASH_SHA256, sig, len, &f) == CMOX_RSA_AUTH_SUCCESS
          && f == CMOX_RSA_AUTH_SUCCESS) ? 0 : -1;
}
static int r2_ver(void)   { return rsa_ver(&k2048_pub, rsa2048_sig, 256); }
static int r2_mid(void)   { return rsa_sign(&rsa_mid, &k2048_priv); }
static int r2_high(void)  { return rsa_sign(&rsa_high, &k2048_priv); }
static int r3_ver(void)   { return rsa_ver(&k3072_pub, rsa3072_sig, 384); }
static int r3_mid(void)   { return rsa_sign(&rsa_mid, &k3072_priv); }
static int r3_high(void)  { return rsa_sign(&rsa_high, &k3072_priv); }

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
  return kg_lo() || sign_lo() || kg4_lo() || sign4_lo();
}

#define N 50U
#define N_SLOW 20U   /* software ECC: ~10-20 ms per operation */
#define N_P384 10U
#define N_RSA 5U     /* software RSA signature: up to ~0.5 s */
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
  {"ECDSA-P384", "SW-LOWMEM", "keypair", kg4_lo, N_P384},
  {"ECDSA-P384", "SW-LOWMEM", "sign", sign4_lo, N_P384},
  {"ECDSA-P384", "SW-LOWMEM", "verify", ver4_lo, N_P384},
  {"ECDH-P384", "SW-LOWMEM", "shared", ecdh4_lo, N_P384},
  {"ECDSA-P384", "SW-HIGHMEM", "keypair", kg4_hi, N_P384},
  {"ECDSA-P384", "SW-HIGHMEM", "sign", sign4_hi, N_P384},
  {"ECDSA-P384", "SW-HIGHMEM", "verify", ver4_hi, N_P384},
  {"ECDH-P384", "SW-HIGHMEM", "shared", ecdh4_hi, N_P384},
  {"RSA-2048", "SW", "verify", r2_ver, N_SLOW},
  {"RSA-2048", "SW-MIDMEM", "sign_crt", r2_mid, N_RSA},
  {"RSA-2048", "SW-HIGHMEM", "sign_crt", r2_high, N_RSA},
  {"RSA-3072", "SW", "verify", r3_ver, N_SLOW},
  {"RSA-3072", "SW-MIDMEM", "sign_crt", r3_mid, N_RSA},
  {"RSA-3072", "SW-HIGHMEM", "sign_crt", r3_high, N_RSA},
};
const uint32_t sw_ops_count = sizeof sw_ops / sizeof sw_ops[0];
