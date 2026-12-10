/* Crypto on MCU series, part 2: the two AES engines of the STM32H533, via the HAL.
 *   AES  - fast (51 cycles per block), keys written by the program
 *   SAES - "secure AES": side-channel (DPA) protected, ~10x slower per block, and it can use keys the program
 *          never sees: DHUK (derived hardware unique key, different on every chip) and BHK (boot key in TAMP).
 * Shown here:
 *   1) AES-GCM on SAES with a normal key - same results as on AES,
 *   2) SAES-GCM with the DHUK - encryption with a key nobody knows (only this chip can decrypt),
 *   3) wrapped key - our AES key encrypted with the DHUK ("blob"), which can be kept in Flash; SAES unwraps it
 *      into its key registers without the program seeing the key,
 *   4) shared key - the same blob unwrapped by SAES straight into the fast AES (dedicated hardware key bus).
 *
 * CubeMX (6.18.1) generates ONE handle "hcryp" for both AES and SAES (MX_AES_Init, then MX_SAES_AES_Init
 * overwrites it), so this file uses its own handles haes and hsaes. */
#include <string.h>
#include "main.h"
#include "crypto.h"
#include "kat_basics_vectors.h"
#include "kat_pka_saes_vectors.h"

#define TIMEOUT 100U   /* ms */

static CRYP_HandleTypeDef haes, hsaes;
static uint32_t zero_key[8];

static void be_words(uint32_t *w, const uint8_t *b, size_t nbytes)
{
  for (size_t i = 0; i < nbytes / 4U; i++)
    w[i] = ((uint32_t)b[4 * i] << 24) | ((uint32_t)b[4 * i + 1] << 16) | ((uint32_t)b[4 * i + 2] << 8) | b[4 * i + 3];
}
static void words_be(uint8_t *b, const uint32_t *w, size_t nbytes)
{
  for (size_t i = 0; i < nbytes / 4U; i++) {
    b[4 * i] = (uint8_t)(w[i] >> 24); b[4 * i + 1] = (uint8_t)(w[i] >> 16);
    b[4 * i + 2] = (uint8_t)(w[i] >> 8); b[4 * i + 3] = (uint8_t)w[i];
  }
}

static int cryp_open(CRYP_HandleTypeDef *h, AES_TypeDef *inst)
{
  memset(h, 0, sizeof *h);
  h->Instance = inst;
  h->Init.DataType = CRYP_NO_SWAP;
  h->Init.KeySize = CRYP_KEYSIZE_128B;
  h->Init.pKey = zero_key;
  h->Init.Algorithm = CRYP_AES_ECB;
  h->Init.DataWidthUnit = CRYP_DATAWIDTHUNIT_WORD;
  h->Init.HeaderWidthUnit = CRYP_HEADERWIDTHUNIT_WORD;
  h->Init.KeyIVConfigSkip = CRYP_KEYIVCONFIG_ALWAYS;
  h->Init.KeyMode = CRYP_KEYMODE_NORMAL;
  h->Init.KeySelect = CRYP_KEYSEL_NORMAL;
  h->Init.KeyProtection = CRYP_KEYPROT_DISABLE;
  return HAL_CRYP_Init(h) == HAL_OK ? 0 : -1;
}

/* ------------------------------------------------------------------ AES-GCM on either engine
 * key = NULL: use the key that is already in the engine (DHUK selected by keysel, or a shared key). */
static uint32_t gcm_key[4], gcm_iv[4];

static int gcm_setup(CRYP_HandleTypeDef *h, const uint8_t *key, uint32_t keysel, uint32_t keymode,
                     const uint8_t iv[12], const uint8_t *aad, uint32_t aad_len)
{
  CRYP_ConfigTypeDef c;
  if (key) be_words(gcm_key, key, 16);
  be_words(gcm_iv, iv, 12);
  gcm_iv[3] = 2U;                              /* 12-byte nonce + counter 2 (first data block) */
  if (HAL_CRYP_GetConfig(h, &c) != HAL_OK) return -1;
  c.DataType = CRYP_BYTE_SWAP;
  c.KeySize = CRYP_KEYSIZE_128B;
  c.pKey = gcm_key;
  c.pInitVect = gcm_iv;
  c.Algorithm = CRYP_AES_GCM_GMAC;
  c.Header = (uint32_t *)(uintptr_t)aad;
  c.HeaderSize = aad_len;
  c.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;
  c.HeaderWidthUnit = CRYP_HEADERWIDTHUNIT_BYTE;
  c.KeyIVConfigSkip = CRYP_KEYIVCONFIG_ALWAYS;
  c.KeyMode = keymode;
  c.KeySelect = keysel;                        /* SAES only: NORMAL = our key, HW = DHUK */
  c.KeyProtection = CRYP_KEYPROT_DISABLE;
  return HAL_CRYP_SetConfig(h, &c) == HAL_OK ? 0 : -1;
}

static int gcm_encrypt(CRYP_HandleTypeDef *h, const uint8_t *pt, uint32_t len, uint8_t *ct, uint8_t tag[16])
{
  if (HAL_CRYP_Encrypt(h, (uint32_t *)(uintptr_t)pt, (uint16_t)len, (uint32_t *)ct, TIMEOUT) != HAL_OK) return -1;
  return HAL_CRYPEx_AESGCM_GenerateAuthTAG(h, (uint32_t *)tag, TIMEOUT) == HAL_OK ? 0 : -1;
}

/* the HAL does NOT check the GCM tag (see part 1) - we do it, in constant time, and wipe the output on mismatch */
static int gcm_decrypt(CRYP_HandleTypeDef *h, const uint8_t *ct, uint32_t len, const uint8_t tag[16], uint8_t *pt)
{
  uint8_t calc[16] __attribute__((aligned(4)));
  if (HAL_CRYP_Decrypt(h, (uint32_t *)(uintptr_t)ct, (uint16_t)len, (uint32_t *)pt, TIMEOUT) != HAL_OK) return -1;
  if (HAL_CRYPEx_AESGCM_GenerateAuthTAG(h, (uint32_t *)calc, TIMEOUT) != HAL_OK) return -1;
  if (ct_compare(calc, tag, 16) != 0) { memset(pt, 0, len); return -2; }
  return 0;
}

/* ------------------------------------------------------------------ hardware keys
 * SAES in ECB mode with the DHUK as the key-encryption key. The blob depends on this chip (and on the context:
 * privilege, TrustZone state, mode, key size), so it is useless on any other STM32. */
/* Reset of the SAES core (IPRST): erases the key registers and clears KEYVALID. Needed before switching between
 * wrapped / shared / DHUK modes - the DHUK depends on the mode (KMOD), but writing the same KEYSEL again reloads it
 * only when KEYVALID is cleared; otherwise SAES flags a key error (KEIF) and every next operation times out. */
static int saes_reset(void)
{
  SAES->ICR = AES_ICR_CCF | AES_ICR_RWEIF | AES_ICR_KEIF;   /* RM0481: clear KEIF before re-configuring */
  SET_BIT(SAES->CR, AES_CR_IPRST);
  CLEAR_BIT(SAES->CR, AES_CR_IPRST);
  for (uint32_t i = 0; SAES->SR & AES_SR_BUSY; i++) if (i > 100000U) return -1;
  hsaes.ErrorCode = HAL_CRYP_ERROR_NONE;
  return 0;
}

static int saes_kek_setup(uint32_t keymode)
{
  CRYP_ConfigTypeDef c;
  if (saes_reset()) return -1;
  if (HAL_CRYP_GetConfig(&hsaes, &c) != HAL_OK) return -1;
  c.DataType = CRYP_NO_SWAP;                   /* keys are passed as 32-bit words */
  c.KeySize = CRYP_KEYSIZE_128B;
  c.pKey = zero_key;
  c.Algorithm = CRYP_AES_ECB;
  c.DataWidthUnit = CRYP_DATAWIDTHUNIT_WORD;
  c.HeaderWidthUnit = CRYP_HEADERWIDTHUNIT_WORD;
  c.KeyIVConfigSkip = CRYP_KEYIVCONFIG_ALWAYS;
  c.KeyMode = keymode;                         /* WRAPPED: key for SAES itself, SHARED: key for the AES engine */
  c.KeySelect = CRYP_KEYSEL_HW;                /* DHUK */
  c.KeyProtection = CRYP_KEYPROT_DISABLE;
  return HAL_CRYP_SetConfig(&hsaes, &c) == HAL_OK ? 0 : -1;
}

/* wrap: blob = AES-ECB(DHUK, key). Done once (e.g. in production), the blob goes to Flash. */
static int saes_wrap(const uint8_t key[16], uint32_t blob[4])
{
  uint32_t kw[4];
  be_words(kw, key, 16);
  int r = saes_kek_setup(CRYP_KEYMODE_WRAPPED) || HAL_CRYPEx_WrapKey(&hsaes, kw, blob, TIMEOUT) != HAL_OK;
  memset(kw, 0, sizeof kw);
  return r ? -1 : 0;
}

/* unwrap: SAES decrypts the blob straight into its own key registers - the key never appears in RAM */
static int saes_unwrap(const uint32_t blob[4])
{
  return (saes_kek_setup(CRYP_KEYMODE_WRAPPED) || HAL_CRYPEx_UnwrapKey(&hsaes, (uint32_t *)(uintptr_t)blob, TIMEOUT) != HAL_OK) ? -1 : 0;
}

/* shared key: the same idea, but the decrypted key goes over the hardware key bus into the fast AES engine */
static int saes_share_wrap(const uint8_t key[16], uint32_t blob[4])
{
  uint32_t kw[4];
  be_words(kw, key, 16);
  int r = saes_kek_setup(CRYP_KEYMODE_SHARED) ||
          HAL_CRYPEx_EncryptSharedKey(&hsaes, kw, blob, CRYP_KSHAREID_AES, TIMEOUT) != HAL_OK;
  memset(kw, 0, sizeof kw);
  return r ? -1 : 0;
}
/* 1) SAES decrypts the blob into its key registers (and stays in "key sharing" state),
 * 2) AES takes the key over the key bus. RM0481 39.4.14: the transfer starts only when AES KEYVALID is CLEARED -
 *    if AES already had a key (e.g. a normal GCM before), writing KMOD = shared silently keeps the old key.
 *    So: reset AES (IPRST), set key size + KMOD = shared, wait for BUSY = 0 and KEYVALID = 1. */
static int saes_share_load(const uint32_t blob[4])
{
  if (saes_kek_setup(CRYP_KEYMODE_SHARED) ||
      HAL_CRYPEx_DecryptSharedKey(&hsaes, (uint32_t *)(uintptr_t)blob, CRYP_KSHAREID_AES, TIMEOUT) != HAL_OK) return -1;

  SET_BIT(AES->CR, AES_CR_IPRST);              /* clears AES configuration and KEYVALID */
  CLEAR_BIT(AES->CR, AES_CR_IPRST);
  MODIFY_REG(AES->CR, AES_CR_KEYSIZE | AES_CR_KMOD, CRYP_KEYSIZE_128B | CRYP_KEYMODE_SHARED);
  for (uint32_t i = 0; (AES->SR & AES_SR_BUSY) || !(AES->SR & AES_SR_KEYVALID); i++)
    if (i > 100000U || (AES->ISR & AES_ISR_KEIF)) { AES->ICR = AES_ICR_KEIF; return -2; }
  return 0;
}

/* ECB encryption of one block with the key that is in SAES (after unwrap), 32-bit words as in the ST example */
static int saes_ecb_block(const uint8_t in[16], uint8_t out[16])
{
  uint32_t i[4], o[4];
  be_words(i, in, 16);
  if (HAL_CRYP_Encrypt(&hsaes, i, 4, o, TIMEOUT) != HAL_OK) return -1;
  words_be(out, o, 16);
  return 0;
}

/* ------------------------------------------------------------------ test vectors */
static uint32_t blob_wrapped[4], blob_shared[4];

void saes_kat(report_fn report)
{
  uint8_t buf[64] __attribute__((aligned(4)));
  uint8_t ct[64] __attribute__((aligned(4))), tag[16] __attribute__((aligned(4)));
  const uint32_t n = sizeof kp_gcm_pt;
  int ok;

  /* 1) both engines with a normal key: GCM test case 4 */
  ok = gcm_setup(&haes, kp_gcm_key, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_NORMAL, kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad) == 0
       && gcm_encrypt(&haes, kp_gcm_pt, n, ct, tag) == 0 && !memcmp(ct, kp_gcm_ct_tag, n) && !memcmp(tag, kp_gcm_ct_tag + n, 16);
  report("AES  AES-128-GCM encrypt            GCM TC4", ok);
  ok = gcm_setup(&hsaes, kp_gcm_key, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_NORMAL, kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad) == 0
       && gcm_encrypt(&hsaes, kp_gcm_pt, n, ct, tag) == 0 && !memcmp(ct, kp_gcm_ct_tag, n) && !memcmp(tag, kp_gcm_ct_tag + n, 16);
  report("SAES AES-128-GCM encrypt            GCM TC4", ok);
  ok = gcm_setup(&hsaes, kp_gcm_key, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_NORMAL, kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad) == 0
       && gcm_decrypt(&hsaes, kp_gcm_ct_tag, n, kp_gcm_ct_tag + n, buf) == 0 && !memcmp(buf, kp_gcm_pt, n);
  report("SAES AES-128-GCM decrypt            GCM TC4", ok);
  memcpy(ct, kp_gcm_ct_tag, n); ct[5] ^= 0x01u;
  ok = gcm_setup(&hsaes, kp_gcm_key, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_NORMAL, kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad) == 0
       && gcm_decrypt(&hsaes, ct, n, kp_gcm_ct_tag + n, buf) == -2;
  report("SAES AES-128-GCM rejects a flipped bit", ok);

  /* 2) DHUK as the GCM key: no expected value exists (the key is secret and unique) - round trip + tamper check */
  static const uint8_t secret_msg[32] = "device secret, e.g. a Wi-Fi key";
  uint8_t enc[32] __attribute__((aligned(4)));
  ok = gcm_setup(&hsaes, NULL, CRYP_KEYSEL_HW, CRYP_KEYMODE_NORMAL, kp_gcm_iv, NULL, 0) == 0
       && gcm_encrypt(&hsaes, secret_msg, sizeof secret_msg, enc, tag) == 0
       && memcmp(enc, secret_msg, sizeof secret_msg) != 0
       && gcm_setup(&hsaes, NULL, CRYP_KEYSEL_HW, CRYP_KEYMODE_NORMAL, kp_gcm_iv, NULL, 0) == 0
       && gcm_decrypt(&hsaes, enc, sizeof enc, tag, buf) == 0 && !memcmp(buf, secret_msg, sizeof secret_msg);
  report("SAES-GCM with DHUK: encrypt + decrypt round trip", ok);
  out("#   DHUK-GCM ciphertext (first 16 B, same after every reset, different on every chip): ");
  out_hex(enc, 16); out("\r\n");
  enc[0] ^= 0x01u;
  ok = gcm_setup(&hsaes, NULL, CRYP_KEYSEL_HW, CRYP_KEYMODE_NORMAL, kp_gcm_iv, NULL, 0) == 0
       && gcm_decrypt(&hsaes, enc, sizeof enc, tag, buf) == -2;
  report("SAES-GCM with DHUK rejects a flipped bit", ok);

  /* 3) wrapped key: FIPS 197 key -> blob -> unwrap inside SAES -> FIPS 197 ciphertext */
  ok = saes_wrap(fips197_key, blob_wrapped) == 0;
  uint8_t blob_b[16]; words_be(blob_b, blob_wrapped, 16);
  ok = ok && memcmp(blob_b, fips197_key, 16) != 0;
  report("SAES wraps the FIPS 197 key with DHUK", ok);
  out("#   wrapped key blob: "); out_hex(blob_b, 16); out("\r\n");
  ok = saes_unwrap(blob_wrapped) == 0 && saes_ecb_block(fips197_pt, buf) == 0 && !memcmp(buf, fips197_ct, 16);
  report("SAES unwrap + AES-128 ECB          FIPS 197 C.1", ok);
  blob_wrapped[0] ^= 1U;
  ok = saes_unwrap(blob_wrapped) == 0 && saes_ecb_block(fips197_pt, buf) == 0 && memcmp(buf, fips197_ct, 16) != 0;
  blob_wrapped[0] ^= 1U;
  report("Modified blob gives a different (useless) key", ok);

  /* 4) shared key: GCM TC4 key -> blob -> SAES loads it into the fast AES -> GCM TC4 on AES */
  ok = saes_share_wrap(kp_gcm_key, blob_shared) == 0 && saes_share_load(blob_shared) == 0
       && gcm_setup(&haes, NULL, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_SHARED, kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad) == 0
       && gcm_encrypt(&haes, kp_gcm_pt, n, ct, tag) == 0 && !memcmp(ct, kp_gcm_ct_tag, n) && !memcmp(tag, kp_gcm_ct_tag + n, 16);
  report("Shared key: AES-GCM on AES, key from SAES  GCM TC4", ok);
  ok = gcm_setup(&haes, NULL, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_SHARED, kp_gcm_iv, kp_gcm_aad, sizeof kp_gcm_aad) == 0
       && gcm_decrypt(&haes, kp_gcm_ct_tag, n, kp_gcm_ct_tag + n, buf) == 0 && !memcmp(buf, kp_gcm_pt, n);
  report("Shared key: second operation, key still in AES     GCM TC4", ok);
}

/* ------------------------------------------------------------------ measured operations */
static uint8_t d[1024] __attribute__((aligned(4)));
static uint8_t o[1024] __attribute__((aligned(4)));
static uint8_t t[16] __attribute__((aligned(4)));
static uint8_t key[16], nonce[12];

static int aes_enc(uint32_t len)  { return gcm_setup(&haes, key, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_NORMAL, nonce, NULL, 0) || gcm_encrypt(&haes, d, len, o, t); }
static int saes_enc(uint32_t len) { return gcm_setup(&hsaes, key, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_NORMAL, nonce, NULL, 0) || gcm_encrypt(&hsaes, d, len, o, t); }
static int dhuk_enc(uint32_t len) { return gcm_setup(&hsaes, NULL, CRYP_KEYSEL_HW, CRYP_KEYMODE_NORMAL, nonce, NULL, 0) || gcm_encrypt(&hsaes, d, len, o, t); }
static int aes_16(void)   { return aes_enc(16); }
static int aes_64(void)   { return aes_enc(64); }
static int aes_1k(void)   { return aes_enc(1024); }
static int saes_16(void)  { return saes_enc(16); }
static int saes_64(void)  { return saes_enc(64); }
static int saes_1k(void)  { return saes_enc(1024); }
static int dhuk_64(void)  { return dhuk_enc(64); }
static int dhuk_1k(void)  { return dhuk_enc(1024); }
static int unwrap(void)   { return saes_unwrap(blob_wrapped); }
static int share(void)    { return saes_share_load(blob_shared); }
/* shared key already in AES (loaded by share() just before) */
static int shared_1k(void) { return gcm_setup(&haes, NULL, CRYP_KEYSEL_NORMAL, CRYP_KEYMODE_SHARED, nonce, NULL, 0) || gcm_encrypt(&haes, d, 1024, o, t); }

#define N 50U
const op_t saes_ops[] = {
  {"AES-128-GCM", "AES", "enc_16B", aes_16, N},
  {"AES-128-GCM", "AES", "enc_64B", aes_64, N},
  {"AES-128-GCM", "AES", "enc_1KB", aes_1k, N},
  {"AES-128-GCM", "SAES", "enc_16B", saes_16, N},
  {"AES-128-GCM", "SAES", "enc_64B", saes_64, N},
  {"AES-128-GCM", "SAES", "enc_1KB", saes_1k, N},
  {"AES-128-GCM", "SAES-DHUK", "enc_64B", dhuk_64, N},
  {"AES-128-GCM", "SAES-DHUK", "enc_1KB", dhuk_1k, N},
  {"KEY", "SAES", "unwrap_128", unwrap, N},
  {"KEY", "SAES->AES", "share_128", share, N},
  {"AES-128-GCM", "AES-shared", "enc_1KB", shared_1k, N},
};
const uint32_t saes_ops_count = sizeof saes_ops / sizeof saes_ops[0];

int saes_init(void)
{
  if (cryp_open(&haes, AES) || cryp_open(&hsaes, SAES)) return -1;
  return trng_fill(d, sizeof d) || trng_fill(key, sizeof key) || trng_fill(nonce, sizeof nonce);
}
