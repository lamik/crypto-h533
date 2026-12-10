/* Crypto on MCU series, part 1: the same building blocks on the STM32H533 accelerators, via the HAL.
 *   HASH  - SHA-256 and HMAC-SHA256 (HASH peripheral)
 *   AES   - AES-128-GCM (AES peripheral)
 *   RNG   - true random numbers (TRNG)
 * CubeMX initialised the peripherals (MX_AES_Init, MX_HASH_Init, MX_RNG_Init); here we only change
 * the configuration for each operation (HAL_CRYP_SetConfig / HAL_HASH_SetConfig). */
#include <string.h>
#include "main.h"
#include "crypto.h"
#include "kat_basics_vectors.h"

extern CRYP_HandleTypeDef hcryp;
extern HASH_HandleTypeDef hhash;
extern RNG_HandleTypeDef hrng;

#define TIMEOUT 100U   /* ms */

/* ------------------------------------------------------------------ AES-GCM via the HAL
 * The HAL wants the key and IV as 32-bit big-endian words, and the GCM IV is 16 bytes:
 * 12-byte nonce + counter 0x00000002 (first data block; the block with counter 1 is used for the tag). */
static uint32_t gcm_key[4], gcm_iv[4];

static void be_words(uint32_t *w, const uint8_t *b, size_t nbytes)
{
  for (size_t i = 0; i < nbytes / 4U; i++)
    w[i] = ((uint32_t)b[4 * i] << 24) | ((uint32_t)b[4 * i + 1] << 16) | ((uint32_t)b[4 * i + 2] << 8) | b[4 * i + 3];
}

static int gcm_setup(const uint8_t key[16], const uint8_t iv[12], const uint8_t *aad, uint32_t aad_len)
{
  CRYP_ConfigTypeDef c;
  be_words(gcm_key, key, 16);
  be_words(gcm_iv, iv, 12);
  gcm_iv[3] = 2U;
  if (HAL_CRYP_GetConfig(&hcryp, &c) != HAL_OK) return -1;
  c.DataType = CRYP_BYTE_SWAP;                 /* data passed as plain bytes */
  c.KeySize = CRYP_KEYSIZE_128B;
  c.pKey = gcm_key;
  c.pInitVect = gcm_iv;
  c.Algorithm = CRYP_AES_GCM_GMAC;
  c.Header = (uint32_t *)(uintptr_t)aad;       /* AAD: not encrypted, but protected by the tag */
  c.HeaderSize = aad_len;
  c.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;   /* sizes in bytes */
  c.HeaderWidthUnit = CRYP_HEADERWIDTHUNIT_BYTE;
  c.KeyIVConfigSkip = CRYP_KEYIVCONFIG_ALWAYS; /* key and IV loaded for every operation */
  return HAL_CRYP_SetConfig(&hcryp, &c) == HAL_OK ? 0 : -1;
}

/* encryption: ct (len bytes) + tag (16 bytes) */
static int hw_gcm_encrypt(const uint8_t *pt, uint32_t len, uint8_t *ct, uint8_t tag[16])
{
  if (HAL_CRYP_Encrypt(&hcryp, (uint32_t *)(uintptr_t)pt, (uint16_t)len, (uint32_t *)ct, TIMEOUT) != HAL_OK) return -1;
  return HAL_CRYPEx_AESGCM_GenerateAuthTAG(&hcryp, (uint32_t *)tag, TIMEOUT) == HAL_OK ? 0 : -1;
}

/* decryption: the HAL does NOT check the tag - we compute it and compare in constant time.
 * On a tag mismatch the output is wiped, so nobody can use unauthenticated data. */
static int hw_gcm_decrypt(const uint8_t *ct, uint32_t len, const uint8_t tag[16], uint8_t *pt)
{
  uint8_t calc[16] __attribute__((aligned(4)));
  if (HAL_CRYP_Decrypt(&hcryp, (uint32_t *)(uintptr_t)ct, (uint16_t)len, (uint32_t *)pt, TIMEOUT) != HAL_OK) return -1;
  if (HAL_CRYPEx_AESGCM_GenerateAuthTAG(&hcryp, (uint32_t *)calc, TIMEOUT) != HAL_OK) return -1;
  if (ct_compare(calc, tag, 16) != 0) { memset(pt, 0, len); return -2; }
  return 0;
}

/* ------------------------------------------------------------------ HASH via the HAL */
static int hash_cfg(uint32_t algo, const uint8_t *key, uint32_t key_len)
{
  HASH_ConfigTypeDef c;
  if (HAL_HASH_GetConfig(&hhash, &c) != HAL_OK) return -1;
  c.DataType = HASH_BYTE_SWAP;
  c.Algorithm = algo;
  c.pKey = (uint8_t *)(uintptr_t)key;
  c.KeySize = key_len;
  return HAL_HASH_SetConfig(&hhash, &c) == HAL_OK ? 0 : -1;
}

static int hw_sha256(const uint8_t *in, uint32_t len, uint8_t out[32])
{
  if (hash_cfg(HASH_ALGOSELECTION_SHA256, NULL, 0)) return -1;
  return HAL_HASH_Start(&hhash, in, len, out, TIMEOUT) == HAL_OK ? 0 : -1;
}

static int hw_hmac_sha256(const uint8_t *key, uint32_t key_len, const uint8_t *in, uint32_t len, uint8_t out[32])
{
  if (hash_cfg(HASH_ALGOSELECTION_SHA256, key, key_len)) return -1;
  return HAL_HASH_HMAC_Start(&hhash, in, len, out, TIMEOUT) == HAL_OK ? 0 : -1;
}

/* ------------------------------------------------------------------ test vectors (same as SW) */
void hw_kat(void (*report)(const char *, int))
{
  uint8_t buf[64] __attribute__((aligned(4)));
  uint8_t ct[64] __attribute__((aligned(4))), tag[16] __attribute__((aligned(4)));

  report("HW SHA-256(\"abc\")                  FIPS 180-2",
         hw_sha256(kp_sha_msg, sizeof kp_sha_msg, buf) == 0 && !memcmp(buf, kp_sha_out, 32));
  report("HW HMAC-SHA256 (\"Jefe\")            RFC 4231 TC2",
         hw_hmac_sha256(kp_hmac_key, sizeof kp_hmac_key, kp_hmac_msg, sizeof kp_hmac_msg, buf) == 0
         && !memcmp(buf, kp_hmac_out, 32));

  int ok = gcm_setup(kp_gcm_key, kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad) == 0
           && hw_gcm_encrypt(kp_gcm_pt, sizeof kp_gcm_pt, ct, tag) == 0
           && !memcmp(ct, kp_gcm_ct_tag, sizeof kp_gcm_pt)
           && !memcmp(tag, kp_gcm_ct_tag + sizeof kp_gcm_pt, 16);
  report("HW AES-128-GCM encrypt              GCM TC4", ok);

  ok = hw_gcm_decrypt(kp_gcm_ct_tag, sizeof kp_gcm_pt, kp_gcm_ct_tag + sizeof kp_gcm_pt, buf) == 0
       && !memcmp(buf, kp_gcm_pt, sizeof kp_gcm_pt);
  report("HW AES-128-GCM decrypt              GCM TC4", ok);

  memcpy(ct, kp_gcm_ct_tag, sizeof kp_gcm_pt);
  ct[5] ^= 0x01u;
  report("HW AES-128-GCM rejects a flipped bit",
         hw_gcm_decrypt(ct, sizeof kp_gcm_pt, kp_gcm_ct_tag + sizeof kp_gcm_pt, buf) == -2);
}

/* ------------------------------------------------------------------ measured operations */
static uint8_t hdata[1024] __attribute__((aligned(4)));
static uint8_t hout[1024] __attribute__((aligned(4)));
static uint8_t htag[16] __attribute__((aligned(4)));
static uint8_t hkey[16], hnonce[12];

static int sha_1k(void)  { uint8_t d[32] __attribute__((aligned(4))); return hw_sha256(hdata, 1024, d); }
static int hmac_1k(void) { uint8_t d[32] __attribute__((aligned(4))); return hw_hmac_sha256(hkey, 16, hdata, 1024, d); }
static int gcm_enc_64(void) { return gcm_setup(hkey, hnonce, NULL, 0) || hw_gcm_encrypt(hdata, 64, hout, htag); }
static int gcm_enc_1k(void) { return gcm_setup(hkey, hnonce, NULL, 0) || hw_gcm_encrypt(hdata, 1024, hout, htag); }
/* decryption + tag check; the result is not compared with memcmp inside the measurement
 * (memcmp of 1 KB from newlib-nano takes ~45 us, half the hardware AES time) - test vectors check correctness */
static int gcm_dec_1k(void)
{
  static uint8_t pt[1024] __attribute__((aligned(4)));
  return gcm_setup(hkey, hnonce, NULL, 0) || hw_gcm_decrypt(hout, 1024, htag, pt);
}
static int rng_32b(void) { uint8_t r[32]; return trng_fill(r, sizeof r); }

#ifdef CRYPTO_DIAG
/* Diagnostics: what the GCM decryption time is made of (1 KB ciphertext from gcm_enc_1k) */
static uint8_t dpt[1024] __attribute__((aligned(4)));
static int d_setup(void)      { return gcm_setup(hkey, hnonce, NULL, 0); }
static int d_enc_only(void)   { return d_setup() || HAL_CRYP_Encrypt(&hcryp, (uint32_t *)hdata, 1024, (uint32_t *)hout, TIMEOUT) != HAL_OK; }
static int d_enc_tag(void)    { return d_enc_only() || HAL_CRYPEx_AESGCM_GenerateAuthTAG(&hcryp, (uint32_t *)htag, TIMEOUT) != HAL_OK; }
static int d_dec_only(void)   { return d_setup() || HAL_CRYP_Decrypt(&hcryp, (uint32_t *)hout, 1024, (uint32_t *)dpt, TIMEOUT) != HAL_OK; }
static int d_dec_tag(void)
{
  uint8_t c[16] __attribute__((aligned(4)));
  return d_dec_only() || HAL_CRYPEx_AESGCM_GenerateAuthTAG(&hcryp, (uint32_t *)c, TIMEOUT) != HAL_OK;
}
static int d_memcmp(void)     { return memcmp(dpt, hdata, 1024) != 0; }
static int d_dec_inplace(void) { return d_setup() || HAL_CRYP_Decrypt(&hcryp, (uint32_t *)hout, 1024, (uint32_t *)hout, TIMEOUT) != HAL_OK; }
#endif

#define N 50U
const op_t hw_ops[] = {
  {"SHA-256", "HW", "1KB", sha_1k, N},
  {"HMAC-SHA256", "HW", "1KB", hmac_1k, N},
  {"AES-128-GCM", "HW", "enc_64B", gcm_enc_64, N},
  {"AES-128-GCM", "HW", "enc_1KB", gcm_enc_1k, N},
  {"AES-128-GCM", "HW", "dec_1KB", gcm_dec_1k, N},
  {"TRNG", "HW", "32B", rng_32b, N},
#ifdef CRYPTO_DIAG
  {"DIAG-GCM", "HW", "setup", d_setup, N},
  {"DIAG-GCM", "HW", "enc_only", d_enc_only, N},
  {"DIAG-GCM", "HW", "enc+tag", d_enc_tag, N},
  {"DIAG-GCM", "HW", "dec_only", d_dec_only, N},
  {"DIAG-GCM", "HW", "dec+tag", d_dec_tag, N},
  {"DIAG-GCM", "HW", "memcmp_1KB", d_memcmp, N},
  {"DIAG-GCM", "HW", "enc+tag_again", d_enc_tag, N},
  {"DIAG-GCM", "HW", "dec_inplace", d_dec_inplace, 1U},
#endif
};
const uint32_t hw_ops_count = sizeof hw_ops / sizeof hw_ops[0];

/* CubeMX code initialised the peripherals; here only random data, key and nonce for the measurements (from the TRNG). */
int hw_init(void)
{
  return trng_fill(hdata, sizeof hdata) || trng_fill(hkey, sizeof hkey) || trng_fill(hnonce, sizeof hnonce);
}
