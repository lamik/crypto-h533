/* Crypto on MCU series, part 1: four building blocks from X-CUBE-CRYPTOLIB v5.0.0, computed in software.
 *   1) hash            SHA-256
 *   2) MAC             HMAC-SHA256
 *   3) AEAD encryption AES-128-GCM and ChaCha20-Poly1305
 *   4) asymmetric      X25519 + HKDF (key agreement), ECDSA P-256 (signature)
 * The ST library is not in this repository (license SLA0044) - download it yourself from st.com. */
#include <string.h>
#include "crypto.h"
#include "cmox_crypto.h"
#include "kat_basics_vectors.h"
#include "kat_ecdsa_vectors.h"

/* The library calls these two functions from cmox_initialize()/cmox_finalize(). In v5.0.0 they can be empty. */
cmox_init_retval_t cmox_ll_init(void *pArg)   { (void)pArg; return CMOX_INIT_SUCCESS; }
cmox_init_retval_t cmox_ll_deInit(void *pArg) { (void)pArg; return CMOX_INIT_SUCCESS; }

static uint8_t membuf[2048] __attribute__((aligned(8)));   /* ECC working buffer (P-256 needs < 1 KB) */
static cmox_ecc_handle_t ecc;

static uint8_t data1k[1024] __attribute__((aligned(4)));
static uint8_t out1k[1024 + 16] __attribute__((aligned(4)));   /* ciphertext || tag */
static uint8_t key128[16], key256[32], nonce[12];

int sw_init(void)
{
  if (cmox_initialize(NULL) != CMOX_INIT_SUCCESS) return -1;
  cmox_ecc_construct(&ecc, CMOX_ECC256_MATH_FUNCS, membuf, sizeof membuf);
  if (trng_fill(data1k, sizeof data1k) || trng_fill(key128, sizeof key128) ||
      trng_fill(key256, sizeof key256) || trng_fill(nonce, sizeof nonce)) return -1;
  return 0;
}

/* ------------------------------------------------------------------ test vectors */
static const uint8_t x25519_base[32] = {9};

void sw_kat(void (*report)(const char *, int))
{
  uint8_t buf[128]; size_t len; uint32_t fc;

  report("SHA-256(\"abc\")                     FIPS 180-2",
         cmox_hash_compute(CMOX_SHA256_ALGO, kp_sha_msg, sizeof kp_sha_msg, buf, 32, &len) == CMOX_HASH_SUCCESS
         && !memcmp(buf, kp_sha_out, 32));

  report("HMAC-SHA256 (\"Jefe\")               RFC 4231 TC2",
         cmox_mac_compute(CMOX_HMAC_SHA256_ALGO, kp_hmac_msg, sizeof kp_hmac_msg, kp_hmac_key, sizeof kp_hmac_key,
                          NULL, 0, buf, 32, &len) == CMOX_MAC_SUCCESS && !memcmp(buf, kp_hmac_out, 32));

  report("AES-128-GCM encrypt                 GCM TC4",
         cmox_aead_encrypt(CMOX_AESFAST_GCMFAST_ENC_ALGO, kp_gcm_pt, sizeof kp_gcm_pt, 16, kp_gcm_key, sizeof kp_gcm_key,
                           kp_gcm_iv, sizeof kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad, buf, &len) == CMOX_CIPHER_SUCCESS
         && len == sizeof kp_gcm_ct_tag && !memcmp(buf, kp_gcm_ct_tag, len));

  report("AES-128-GCM decrypt                 GCM TC4",
         cmox_aead_decrypt(CMOX_AESFAST_GCMFAST_DEC_ALGO, kp_gcm_ct_tag, sizeof kp_gcm_ct_tag, 16, kp_gcm_key,
                           sizeof kp_gcm_key, kp_gcm_iv, sizeof kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad, buf, &len)
           == CMOX_CIPHER_AUTH_SUCCESS && len == sizeof kp_gcm_pt && !memcmp(buf, kp_gcm_pt, len));

  {
    uint8_t ct[sizeof kp_gcm_ct_tag];
    memcpy(ct, kp_gcm_ct_tag, sizeof ct);
    ct[5] ^= 0x01u;   /* the "attacker" flips one bit of the ciphertext */
    report("AES-128-GCM rejects a flipped bit",
           cmox_aead_decrypt(CMOX_AESFAST_GCMFAST_DEC_ALGO, ct, sizeof ct, 16, kp_gcm_key, sizeof kp_gcm_key,
                             kp_gcm_iv, sizeof kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad, buf, &len)
             != CMOX_CIPHER_AUTH_SUCCESS);
  }

  report("HKDF-SHA256                         RFC 5869 TC1",
         cmox_kdf_compute(CMOX_HKDF_SHA256_ALGO, kp_hkdf_ikm, sizeof kp_hkdf_ikm, kp_hkdf_salt, sizeof kp_hkdf_salt,
                          kp_hkdf_info, sizeof kp_hkdf_info, buf, sizeof kp_hkdf_okm, &len) == CMOX_KDF_SUCCESS
         && !memcmp(buf, kp_hkdf_okm, sizeof kp_hkdf_okm));

  report("X25519 Alice's public key           RFC 7748",
         cmox_ecdh(&ecc, CMOX_ECC_CURVE25519, kp_x_a_priv, 32, x25519_base, 32, buf, &len) == CMOX_ECC_SUCCESS
         && !memcmp(buf, kp_x_a_pub, 32));
  report("X25519 shared secret                RFC 7748",
         cmox_ecdh(&ecc, CMOX_ECC_CURVE25519, kp_x_a_priv, 32, kp_x_b_pub, 32, buf, &len) == CMOX_ECC_SUCCESS
         && !memcmp(buf, kp_x_shared, 32));

  report("ECDSA P-256 accepts OpenSSL signature",
         cmox_ecdsa_verify(&ecc, CMOX_ECC_SECP256R1_LOWMEM, kc_p256_pub_a, 64, kc_digest256, 32, kc_p256_sig_a, 64, &fc)
           == CMOX_ECC_AUTH_SUCCESS && fc == CMOX_ECC_AUTH_SUCCESS);
  {
    uint8_t sig[64];
    memcpy(sig, kc_p256_sig_a, sizeof sig);
    sig[10] ^= 0x01u;
    report("ECDSA P-256 rejects a modified signature",
           cmox_ecdsa_verify(&ecc, CMOX_ECC_SECP256R1_LOWMEM, kc_p256_pub_a, 64, kc_digest256, 32, sig, 64, &fc)
             != CMOX_ECC_AUTH_SUCCESS);
  }
}

/* ------------------------------------------------------------------ measured operations */
static int sha256_1k(void)
{
  uint8_t d[32]; size_t len;
  return cmox_hash_compute(CMOX_SHA256_ALGO, data1k, sizeof data1k, d, 32, &len) == CMOX_HASH_SUCCESS ? 0 : -1;
}
static int hmac_1k(void)
{
  uint8_t t[32]; size_t len;
  return cmox_mac_compute(CMOX_HMAC_SHA256_ALGO, data1k, sizeof data1k, key128, sizeof key128, NULL, 0, t, 32, &len)
           == CMOX_MAC_SUCCESS ? 0 : -1;
}
static int gcm_enc(size_t n)
{
  size_t len;
  return cmox_aead_encrypt(CMOX_AESFAST_GCMFAST_ENC_ALGO, data1k, n, 16, key128, sizeof key128,
                           nonce, sizeof nonce, NULL, 0, out1k, &len) == CMOX_CIPHER_SUCCESS ? 0 : -1;
}
static int gcm_enc_64(void) { return gcm_enc(64); }
static int gcm_enc_1k(void) { return gcm_enc(1024); }
/* measured right after gcm_enc_1k (out1k = 1 KB ciphertext || tag) */
static int gcm_dec_1k(void)
{
  static uint8_t pt[1024]; size_t len;
  /* no memcmp of the result inside the measurement (see crypto_hw.c) - the library checks the tag itself */
  return cmox_aead_decrypt(CMOX_AESFAST_GCMFAST_DEC_ALGO, out1k, sizeof out1k, 16, key128, sizeof key128,
                           nonce, sizeof nonce, NULL, 0, pt, &len) == CMOX_CIPHER_AUTH_SUCCESS ? 0 : -1;
}
static int chacha_enc(size_t n)
{
  size_t len;
  return cmox_aead_encrypt(CMOX_CHACHAPOLY_ENC_ALGO, data1k, n, 16, key256, sizeof key256,
                           nonce, sizeof nonce, NULL, 0, out1k, &len) == CMOX_CIPHER_SUCCESS ? 0 : -1;
}
static int chacha_enc_64(void) { return chacha_enc(64); }
static int chacha_enc_1k(void) { return chacha_enc(1024); }
static int hkdf_32(void)
{
  uint8_t k[32]; size_t len;
  return cmox_kdf_compute(CMOX_HKDF_SHA256_ALGO, kp_x_shared, 32, NULL, 0, (const uint8_t *)"session", 7, k, 32, &len)
           == CMOX_KDF_SUCCESS ? 0 : -1;
}
static uint8_t x_priv[32];
static int x25519_shared(void)
{
  uint8_t s[32]; size_t len;
  return cmox_ecdh(&ecc, CMOX_ECC_CURVE25519, x_priv, 32, kp_x_b_pub, 32, s, &len) == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int x25519_keypair(void)
{
  uint8_t pub[32]; size_t len;
  if (trng_fill(x_priv, sizeof x_priv)) return -1;   /* private key = 32 bytes from the TRNG */
  return cmox_ecdh(&ecc, CMOX_ECC_CURVE25519, x_priv, 32, x25519_base, 32, pub, &len) == CMOX_ECC_SUCCESS ? 0 : -1;
}
static uint8_t epriv[32], epub[64], esig[64];
static int ecdsa_kg(void)
{
  uint8_t rnd[80]; size_t a, b; cmox_ecc_retval_t r;
  do {
    if (trng_fill(rnd, sizeof rnd)) return -1;
    r = cmox_ecdsa_keyGen(&ecc, CMOX_ECC_SECP256R1_LOWMEM, rnd, sizeof rnd, epriv, &a, epub, &b);
  } while (r == CMOX_ECC_ERR_WRONG_RANDOM);
  return r == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int ecdsa_sign(void)
{
  uint8_t rnd[80]; size_t l; cmox_ecc_retval_t r;
  do {
    if (trng_fill(rnd, sizeof rnd)) return -1;   /* fresh randomness for EVERY signature */
    r = cmox_ecdsa_sign(&ecc, CMOX_ECC_SECP256R1_LOWMEM, rnd, sizeof rnd, epriv, 32, kc_digest256, 32, esig, &l);
  } while (r == CMOX_ECC_ERR_WRONG_RANDOM);
  return r == CMOX_ECC_SUCCESS ? 0 : -1;
}
static int ecdsa_verify(void)
{
  uint32_t fc;
  return (cmox_ecdsa_verify(&ecc, CMOX_ECC_SECP256R1_LOWMEM, epub, 64, kc_digest256, 32, esig, 64, &fc)
            == CMOX_ECC_AUTH_SUCCESS && fc == CMOX_ECC_AUTH_SUCCESS) ? 0 : -1;
}

#define N 50U
const op_t sw_ops[] = {
  {"SHA-256", "SW", "1KB", sha256_1k, N},
  {"HMAC-SHA256", "SW", "1KB", hmac_1k, N},
  {"AES-128-GCM", "SW", "enc_64B", gcm_enc_64, N},
  {"AES-128-GCM", "SW", "enc_1KB", gcm_enc_1k, N},
  {"AES-128-GCM", "SW", "dec_1KB", gcm_dec_1k, N},
  {"ChaCha20-Poly1305", "SW", "enc_64B", chacha_enc_64, N},
  {"ChaCha20-Poly1305", "SW", "enc_1KB", chacha_enc_1k, N},
  {"HKDF-SHA256", "SW", "32B", hkdf_32, N},
  {"X25519", "SW", "keypair", x25519_keypair, N},
  {"X25519", "SW", "shared", x25519_shared, N},
  {"ECDSA-P256", "SW", "keypair", ecdsa_kg, N},
  {"ECDSA-P256", "SW", "sign", ecdsa_sign, N},
  {"ECDSA-P256", "SW", "verify", ecdsa_verify, N},
};
const uint32_t sw_ops_count = sizeof sw_ops / sizeof sw_ops[0];
