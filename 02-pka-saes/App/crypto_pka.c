/* Crypto on MCU series, part 2: the STM32H533 PKA (public key accelerator), via the HAL.
 *   ECC (P-256, P-384):
 *     keypair  - private key d from the TRNG, public key Q = d*G (HAL_PKA_ECCMul)
 *     sign     - ECDSA signature (HAL_PKA_ECDSASign), fresh random k for every signature
 *     verify   - ECDSA verification (HAL_PKA_ECDSAVerif)
 *     ECDH     - check that the peer's point is on the curve (HAL_PKA_PointCheck), then d*Q_peer (HAL_PKA_ECCMul)
 *   RSA (2048, 3072), PKCS#1 v1.5 signature = em^d mod n, verification = sig^e mod n == em:
 *     verify   - HAL_PKA_ModExp with e = 65537
 *     sign     - three ways: plain modexp, CRT (fast) and PROTECTED modexp (side-channel protected,
 *                recommended by RM0481 for operations with the private key)
 *   Interrupt mode: how much CPU time is really used while the PKA computes (pka_it_report).
 * The PKA works only with short Weierstrass curves (NIST P-xxx, Brainpool, secp256k1...) - no Curve25519,
 * so X25519 stays in software. All numbers are big-endian byte arrays. CubeMX initialised hpka (MX_PKA_Init). */
#include <string.h>
#include "main.h"
#include "crypto.h"
#include "kat_pka_saes_vectors.h"
#include "kat_ecdsa_vectors.h"
#include "kat_ext_vectors.h"

extern PKA_HandleTypeDef hpka;

#define TIMEOUT 5000U   /* ms - RSA-3072 with the full private exponent takes ~1 s */
#define MAXL 48U        /* largest curve here: P-384 */

typedef struct {
  uint32_t len;                                       /* bytes: 32 for P-256, 48 for P-384 */
  const uint8_t *p, *abs_a, *b, *n, *gx, *gy;         /* domain parameters, a = -3 for both */
  uint32_t mont[MAXL / 4];                            /* Montgomery parameter of p (point check), computed once */
} curve_t;

static curve_t P256 = { 32, p256_p, p256_abs_a, p256_b, p256_n, p256_gx, p256_gy, {0} };
static curve_t P384 = { 48, p384_p, p384_abs_a, p384_b, p384_n, p384_gx, p384_gy, {0} };

/* ------------------------------------------------------------------ ECC building blocks */
/* r = k * P. The PKA treats k as a secret (side-channel protected scalar multiplication).
 * P must be on the curve - for points from outside call pka_point_check() first. */
static int pka_mul(const curve_t *c, const uint8_t *k, const uint8_t *px, const uint8_t *py, uint8_t *rx, uint8_t *ry)
{
  PKA_ECCMulInTypeDef in = {
    .scalarMulSize = c->len, .modulusSize = c->len, .coefSign = 1U /* a = -3 */,
    .coefA = c->abs_a, .coefB = c->b, .modulus = c->p, .primeOrder = c->n,
    .pointX = px, .pointY = py, .scalarMul = k,
  };
  PKA_ECCMulOutTypeDef o = { .ptX = rx, .ptY = ry };
  if (HAL_PKA_ECCMul(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  HAL_PKA_ECCMul_GetResult(&hpka, &o);
  return 0;
}

/* 0 = the point (x, y) lies on the curve. ALWAYS check a public key received from outside:
 * a point off the curve is the classic "invalid curve" attack on ECDH, and the PKA itself
 * raises a tamper event when it gets such a point for a scalar multiplication. */
static int pka_point_check(const curve_t *c, const uint8_t *x, const uint8_t *y)
{
  PKA_PointCheckInTypeDef in = {
    .modulusSize = c->len, .coefSign = 1U, .coefA = c->abs_a, .coefB = c->b, .modulus = c->p,
    .pointX = x, .pointY = y, .pMontgomeryParam = c->mont,
  };
  if (HAL_PKA_PointCheck(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  return HAL_PKA_PointCheck_IsOnCurve(&hpka) ? 0 : -2;
}

/* public key from the private key: Q = d * G */
static int pka_pubkey(const curve_t *c, const uint8_t *d, uint8_t *qx, uint8_t *qy)
{
  return pka_mul(c, d, c->gx, c->gy, qx, qy);
}

/* ECDSA signature of a hash (as long as the curve order) with nonce k. k MUST be secret, random and never reused
 * (a repeated k reveals the private key) - the RFC 6979 test vector is the only place with a fixed k. */
static void sign_in(const curve_t *c, PKA_ECDSASignInTypeDef *in, const uint8_t *d, const uint8_t *hash, const uint8_t *k)
{
  *in = (PKA_ECDSASignInTypeDef){
    .primeOrderSize = c->len, .modulusSize = c->len, .coefSign = 1U,
    .coef = c->abs_a, .coefB = c->b, .modulus = c->p, .primeOrder = c->n,
    .basePointX = c->gx, .basePointY = c->gy,
    .integer = k, .hash = hash, .privateKey = d,
  };
}
static int pka_sign_k(const curve_t *c, const uint8_t *d, const uint8_t *hash, const uint8_t *k, uint8_t *sig)
{
  PKA_ECDSASignInTypeDef in;
  sign_in(c, &in, d, hash, k);
  PKA_ECDSASignOutTypeDef o = { .RSign = sig, .SSign = sig + c->len };
  if (HAL_PKA_ECDSASign(&hpka, &in, TIMEOUT) != HAL_OK) return -1;   /* also r = 0 or s = 0 -> error, new k */
  HAL_PKA_ECDSASign_GetResult(&hpka, &o, NULL);
  return 0;
}

static int pka_sign(const curve_t *c, const uint8_t *d, const uint8_t *hash, uint8_t *sig)
{
  uint8_t k[MAXL];
  int r = -1;
  for (int tries = 0; tries < 4 && r != 0; tries++) {
    if (trng_scalar(k, c->n, c->len)) return -1;   /* fresh random 1 <= k < n for EVERY signature */
    r = pka_sign_k(c, d, hash, k, sig);
  }
  memset(k, 0, sizeof k);
  return r;
}

/* 0 = valid signature */
static void verif_in(const curve_t *c, PKA_ECDSAVerifInTypeDef *in, const uint8_t *qx, const uint8_t *qy,
                     const uint8_t *hash, const uint8_t *sig)
{
  *in = (PKA_ECDSAVerifInTypeDef){
    .primeOrderSize = c->len, .modulusSize = c->len, .coefSign = 1U,
    .coef = c->abs_a, .modulus = c->p, .primeOrder = c->n,
    .basePointX = c->gx, .basePointY = c->gy,
    .pPubKeyCurvePtX = qx, .pPubKeyCurvePtY = qy,
    .RSign = sig, .SSign = sig + c->len, .hash = hash,
  };
}
static int pka_verify(const curve_t *c, const uint8_t *qx, const uint8_t *qy, const uint8_t *hash, const uint8_t *sig)
{
  PKA_ECDSAVerifInTypeDef in;
  verif_in(c, &in, qx, qy, hash, sig);
  if (HAL_PKA_ECDSAVerif(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  return HAL_PKA_ECDSAVerif_IsValidSignature(&hpka) ? 0 : -2;
}

/* ECDH: shared secret = x coordinate of d * Q_peer, after checking Q_peer */
static int pka_ecdh(const curve_t *c, const uint8_t *d, const uint8_t *peer_x, const uint8_t *peer_y, uint8_t *secret)
{
  uint8_t sy[MAXL];
  int r = pka_point_check(c, peer_x, peer_y);
  if (r) return r;
  return pka_mul(c, d, peer_x, peer_y, secret, sy);
}

/* ------------------------------------------------------------------ RSA building blocks */
typedef struct {
  uint32_t len;                                       /* modulus bytes: 256 or 384 */
  const uint8_t *n, *e, *d, *phi, *p, *q, *dp, *dq, *iq, *em, *sig;
} rsa_t;
static const rsa_t R2048 = { 256, rsa2048_n, rsa2048_e, rsa2048_d, rsa2048_phi, rsa2048_p, rsa2048_q,
                             rsa2048_dp, rsa2048_dq, rsa2048_iq, rsa2048_em, rsa2048_sig };
static const rsa_t R3072 = { 384, rsa3072_n, rsa3072_e, rsa3072_d, rsa3072_phi, rsa3072_p, rsa3072_q,
                             rsa3072_dp, rsa3072_dq, rsa3072_iq, rsa3072_em, rsa3072_sig };
static uint8_t rsa_out[384];

/* verification: sig^e mod n must give the PKCS#1 v1.5 encoded hash (em). No secrets here. */
static int rsa_verify(const rsa_t *k, const uint8_t *sig)
{
  PKA_ModExpInTypeDef in = { .expSize = 3U, .OpSize = k->len, .pExp = k->e, .pOp1 = sig, .pMod = k->n };
  if (HAL_PKA_ModExp(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  HAL_PKA_ModExp_GetResult(&hpka, rsa_out);
  return ct_compare(rsa_out, k->em, k->len) ? -2 : 0;
}

/* signature, plain modular exponentiation em^d mod n - NOT protected against side channels */
static int rsa_sign_plain(const rsa_t *k)
{
  PKA_ModExpInTypeDef in = { .expSize = k->len, .OpSize = k->len, .pExp = k->d, .pOp1 = k->em, .pMod = k->n };
  if (HAL_PKA_ModExp(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  HAL_PKA_ModExp_GetResult(&hpka, rsa_out);
  return 0;
}

/* signature with CRT (p, q, dp, dq, qinv) - the fast way, NOT marked as protected in RM0481 */
static int rsa_sign_crt(const rsa_t *k)
{
  PKA_RSACRTExpInTypeDef in = { .size = k->len, .pOpDp = k->dp, .pOpDq = k->dq, .pOpQinv = k->iq,
                                .pPrimeP = k->p, .pPrimeQ = k->q, .popA = k->em };
  if (HAL_PKA_RSACRTExp(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  HAL_PKA_RSACRTExp_GetResult(&hpka, rsa_out);
  return 0;
}

/* signature with the PROTECTED modular exponentiation (needs phi = (p-1)(q-1)).
 * RM0481: "it is very important to select protected modular exponentiation when performing RSA decryption". */
static void rsa_prot_in(const rsa_t *k, PKA_ModExpProtectModeInTypeDef *in)
{
  *in = (PKA_ModExpProtectModeInTypeDef){ .expSize = k->len, .OpSize = k->len,
                                          .pOp1 = k->em, .pExp = k->d, .pMod = k->n, .pPhi = k->phi };
}
static int rsa_sign_protected(const rsa_t *k)
{
  PKA_ModExpProtectModeInTypeDef in;
  rsa_prot_in(k, &in);
  if (HAL_PKA_ModExpProtectMode(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  HAL_PKA_ModExp_GetResult(&hpka, rsa_out);
  return 0;
}

/* ------------------------------------------------------------------ init */
static int measure_setup(void);

static int mont_param(curve_t *c)
{
  PKA_MontgomeryParamInTypeDef in = { .size = c->len, .pOp1 = c->p };
  if (HAL_PKA_MontgomeryParam(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  HAL_PKA_MontgomeryParam_GetResult(&hpka, c->mont);
  return 0;
}

int pka_init(void)
{
  HAL_NVIC_SetPriority(PKA_IRQn, 5, 0);   /* only for the interrupt-mode measurement */
  HAL_NVIC_EnableIRQ(PKA_IRQn);
  if (mont_param(&P256) || mont_param(&P384)) return -1;
  return measure_setup();
}

/* ------------------------------------------------------------------ test vectors */
void pka_kat(report_fn report)
{
  uint8_t x[MAXL], y[MAXL], sig[2 * MAXL], pub[2 * MAXL], priv[MAXL], sw[2 * MAXL];
  size_t sw_len = 0;
  int ok;

  /* P-256: RFC 6979 A.2.5, NIST CAVS CDH, OpenSSL */
  report("PKA P-256 public key d*G            RFC 6979 A.2.5",
         pka_pubkey(&P256, rfc6979_d, x, y) == 0 && !memcmp(x, rfc6979_ux, 32) && !memcmp(y, rfc6979_uy, 32));
  report("PKA ECDSA P-256 signature (fixed k) RFC 6979 A.2.5",
         pka_sign_k(&P256, rfc6979_d, rfc6979_hash, rfc6979_k, sig) == 0
         && !memcmp(sig, rfc6979_r, 32) && !memcmp(sig + 32, rfc6979_s, 32));
  memcpy(sig, rfc6979_r, 32); memcpy(sig + 32, rfc6979_s, 32);
  report("PKA ECDSA P-256 verify              RFC 6979 A.2.5", pka_verify(&P256, rfc6979_ux, rfc6979_uy, rfc6979_hash, sig) == 0);
  sig[10] ^= 0x01u;
  report("PKA ECDSA P-256 rejects a modified signature", pka_verify(&P256, rfc6979_ux, rfc6979_uy, rfc6979_hash, sig) == -2);
  report("PKA ECDSA P-256 accepts OpenSSL signature (part 1 vector)",
         pka_verify(&P256, kc_p256_pub_a, kc_p256_pub_a + 32, kc_digest256, kc_p256_sig_a) == 0);
  report("PKA ECDH P-256 shared secret        NIST CAVS CDH #0",
         pka_ecdh(&P256, cdh_d, cdh_peer_x, cdh_peer_y, x) == 0 && !memcmp(x, cdh_z, 32));
  memcpy(y, cdh_peer_y, 32); y[31] ^= 0x01u;   /* peer point moved off the curve */
  report("PKA ECDH rejects a point off the curve", pka_ecdh(&P256, cdh_d, cdh_peer_x, y, x) == -2);

  /* hardware <-> software on random keys */
  ok = trng_scalar(priv, p256_n, 32) == 0 && pka_pubkey(&P256, priv, pub, pub + 32) == 0
       && pka_sign(&P256, priv, kc_digest256, sig) == 0 && sw_ecdsa_verify(256, pub, kc_digest256, sig) == 0;
  report("PKA signature verified by X-CUBE-CRYPTOLIB (P-256)", ok);
  ok = ok && sw_ecdsa_sign(256, priv, kc_digest256, sig) == 0 && pka_verify(&P256, pub, pub + 32, kc_digest256, sig) == 0;
  report("X-CUBE-CRYPTOLIB signature verified by PKA (P-256)", ok);
  memcpy(pub, cdh_peer_x, 32); memcpy(pub + 32, cdh_peer_y, 32);
  ok = trng_scalar(priv, p256_n, 32) == 0 && pka_ecdh(&P256, priv, cdh_peer_x, cdh_peer_y, x) == 0
       && sw_ecdh(256, priv, pub, sw, &sw_len) == 0 && !memcmp(sw, x, 32);
  report("ECDH: PKA and X-CUBE-CRYPTOLIB give the same secret (P-256)", ok);

  /* P-384: OpenSSL key pair, signature and ECDH secret */
  report("PKA P-384 public key d*G            OpenSSL",
         pka_pubkey(&P384, p384_priv_a, x, y) == 0 && !memcmp(x, p384_pub_a, 48) && !memcmp(y, p384_pub_a + 48, 48));
  report("PKA ECDSA P-384 accepts OpenSSL signature",
         pka_verify(&P384, p384_pub_a, p384_pub_a + 48, p384_digest, p384_sig_a) == 0);
  memcpy(sig, p384_sig_a, 96); sig[50] ^= 0x01u;
  report("PKA ECDSA P-384 rejects a modified signature",
         pka_verify(&P384, p384_pub_a, p384_pub_a + 48, p384_digest, sig) == -2);
  report("PKA ECDH P-384 shared secret        OpenSSL",
         pka_ecdh(&P384, p384_priv_a, p384_pub_b, p384_pub_b + 48, x) == 0 && !memcmp(x, p384_shared, 48));
  ok = pka_sign(&P384, p384_priv_a, p384_digest, sig) == 0 && sw_ecdsa_verify(384, p384_pub_a, p384_digest, sig) == 0;
  report("PKA P-384 signature verified by X-CUBE-CRYPTOLIB", ok);

  /* RSA: PKCS#1 v1.5 is deterministic, so every PKA mode must give the OpenSSL signature bit for bit */
  const rsa_t *keys[2] = { &R2048, &R3072 };
  for (int i = 0; i < 2; i++) {
    const rsa_t *k = keys[i];
    int b = i ? 3072 : 2048;
    ok = rsa_verify(k, k->sig) == 0;
    report(b == 2048 ? "PKA RSA-2048 verify OpenSSL signature" : "PKA RSA-3072 verify OpenSSL signature", ok);
    ok = rsa_sign_plain(k) == 0 && !memcmp(rsa_out, k->sig, k->len);
    report(b == 2048 ? "PKA RSA-2048 sign, plain modexp = OpenSSL" : "PKA RSA-3072 sign, plain modexp = OpenSSL", ok);
    ok = rsa_sign_crt(k) == 0 && !memcmp(rsa_out, k->sig, k->len);
    report(b == 2048 ? "PKA RSA-2048 sign, CRT = OpenSSL" : "PKA RSA-3072 sign, CRT = OpenSSL", ok);
    ok = rsa_sign_protected(k) == 0 && !memcmp(rsa_out, k->sig, k->len);
    report(b == 2048 ? "PKA RSA-2048 sign, protected = OpenSSL" : "PKA RSA-3072 sign, protected = OpenSSL", ok);
  }
  {
    static uint8_t bad[256];
    memcpy(bad, rsa2048_sig, 256); bad[100] ^= 0x01u;
    report("PKA RSA-2048 rejects a modified signature", rsa_verify(&R2048, bad) == -2);
  }
  memset(priv, 0, sizeof priv);
}

/* ------------------------------------------------------------------ measured operations */
static uint8_t m_priv[MAXL], m_pub[2 * MAXL], m_sig[2 * MAXL], m_peer[2 * MAXL];
static uint8_t m4_priv[MAXL], m4_pub[2 * MAXL], m4_sig[2 * MAXL];

static int op_keypair(void) { return trng_scalar(m_priv, p256_n, 32) || pka_pubkey(&P256, m_priv, m_pub, m_pub + 32); }
static int op_sign(void)    { return pka_sign(&P256, m_priv, kc_digest256, m_sig); }
static int op_verify(void)  { return pka_verify(&P256, m_pub, m_pub + 32, kc_digest256, m_sig); }
static int op_ecdh(void)    { uint8_t s[MAXL]; return pka_ecdh(&P256, m_priv, m_peer, m_peer + 32, s); }
static int op_point_check(void) { return pka_point_check(&P256, m_peer, m_peer + 32); }
static int op_mul(void)     { uint8_t x[MAXL], y[MAXL]; return pka_mul(&P256, m_priv, m_peer, m_peer + 32, x, y); }

static int op4_keypair(void) { return trng_scalar(m4_priv, p384_n, 48) || pka_pubkey(&P384, m4_priv, m4_pub, m4_pub + 48); }
static int op4_sign(void)    { return pka_sign(&P384, m4_priv, p384_digest, m4_sig); }
static int op4_verify(void)  { return pka_verify(&P384, m4_pub, m4_pub + 48, p384_digest, m4_sig); }
static int op4_ecdh(void)    { uint8_t s[MAXL]; return pka_ecdh(&P384, m4_priv, p384_pub_b, p384_pub_b + 48, s); }

static int r2_verify(void)  { return rsa_verify(&R2048, rsa2048_sig); }
static int r2_plain(void)   { return rsa_sign_plain(&R2048); }
static int r2_crt(void)     { return rsa_sign_crt(&R2048); }
static int r2_prot(void)    { return rsa_sign_protected(&R2048); }
static int r3_verify(void)  { return rsa_verify(&R3072, rsa3072_sig); }
static int r3_plain(void)   { return rsa_sign_plain(&R3072); }
static int r3_crt(void)     { return rsa_sign_crt(&R3072); }
static int r3_prot(void)    { return rsa_sign_protected(&R3072); }

#define N 50U
#define N_MID 20U
#define N_SLOW 5U    /* RSA private-key operations: up to ~1 s each */
const op_t pka_ops[] = {
  {"ECDSA-P256", "PKA", "keypair", op_keypair, N},
  {"ECDSA-P256", "PKA", "sign", op_sign, N},
  {"ECDSA-P256", "PKA", "verify", op_verify, N},
  {"ECDH-P256", "PKA", "shared", op_ecdh, N},
  {"ECDH-P256", "PKA", "point_check", op_point_check, N},
  {"ECDH-P256", "PKA", "scalar_mul", op_mul, N},
  {"ECDSA-P384", "PKA", "keypair", op4_keypair, N_MID},
  {"ECDSA-P384", "PKA", "sign", op4_sign, N_MID},
  {"ECDSA-P384", "PKA", "verify", op4_verify, N_MID},
  {"ECDH-P384", "PKA", "shared", op4_ecdh, N_MID},
  {"RSA-2048", "PKA", "verify", r2_verify, N},
  {"RSA-2048", "PKA", "sign_plain", r2_plain, N_SLOW},
  {"RSA-2048", "PKA", "sign_crt", r2_crt, N_SLOW},
  {"RSA-2048", "PKA", "sign_protected", r2_prot, N_SLOW},
  {"RSA-3072", "PKA", "verify", r3_verify, N_MID},
  {"RSA-3072", "PKA", "sign_plain", r3_plain, N_SLOW},
  {"RSA-3072", "PKA", "sign_crt", r3_crt, N_SLOW},
  {"RSA-3072", "PKA", "sign_protected", r3_prot, N_SLOW},
};
const uint32_t pka_ops_count = sizeof pka_ops / sizeof pka_ops[0];

/* before the measurements: key pairs + signatures, and a P-256 peer public key, all made with the PKA itself */
static int measure_setup(void)
{
  uint8_t d[MAXL];
  int r = op_keypair() || op_sign() || op4_keypair() || op4_sign()
          || trng_scalar(d, p256_n, 32) || pka_pubkey(&P256, d, m_peer, m_peer + 32);
  memset(d, 0, sizeof d);
  return r;
}

/* ------------------------------------------------------------------ interrupt mode: CPU time while the PKA works
 * The operation is started with the _IT function and the CPU spins in a loop until the end-of-operation
 * callback. CPU time = start (writing the inputs to PKA RAM) + interrupt handler (incl. the HAL's check of
 * the result) + reading the result. Everything else is free for the application (or for sleep). */
static volatile int it_done;
static volatile uint32_t it_isr_cyc;

void PKA_IRQHandler(void)
{
  uint32_t t = DWT->CYCCNT;
  HAL_PKA_IRQHandler(&hpka);
  it_isr_cyc += DWT->CYCCNT - t;
}
void HAL_PKA_OperationCpltCallback(PKA_HandleTypeDef *h) { (void)h; it_done = 1; }
void HAL_PKA_ErrorCallback(PKA_HandleTypeDef *h)         { (void)h; it_done = -1; }

typedef enum { IT_P256_SIGN, IT_P256_VERIFY, IT_RSA2048_PROT } it_op_t;

static int it_run(it_op_t op, uint32_t *total, uint32_t *cpu)
{
  static uint8_t k[MAXL];
  PKA_ECDSASignInTypeDef si; PKA_ECDSAVerifInTypeDef vi; PKA_ModExpProtectModeInTypeDef ri;
  HAL_StatusTypeDef st;
  if (op == IT_P256_SIGN && trng_scalar(k, p256_n, 32)) return -1;   /* the nonce is drawn before the clock starts */

  uint32_t systick = SysTick->CTRL;
  SysTick->CTRL = systick & ~SysTick_CTRL_TICKINT_Msk;   /* only the PKA interrupt during the measurement */
  it_done = 0; it_isr_cyc = 0;
  uint32_t t0 = DWT->CYCCNT;
  switch (op) {
    case IT_P256_SIGN:    sign_in(&P256, &si, m_priv, kc_digest256, k); st = HAL_PKA_ECDSASign_IT(&hpka, &si); break;
    case IT_P256_VERIFY:  verif_in(&P256, &vi, m_pub, m_pub + 32, kc_digest256, m_sig); st = HAL_PKA_ECDSAVerif_IT(&hpka, &vi); break;
    default:              rsa_prot_in(&R2048, &ri); st = HAL_PKA_ModExpProtectMode_IT(&hpka, &ri); break;
  }
  uint32_t t1 = DWT->CYCCNT;
  while (st == HAL_OK && it_done == 0) { }              /* <- here the application would do its own work */
  uint32_t t2 = DWT->CYCCNT;
  int ok = st == HAL_OK && it_done == 1;
  if (ok) {
    if (op == IT_P256_SIGN) { PKA_ECDSASignOutTypeDef o = { .RSign = m_sig, .SSign = m_sig + 32 }; HAL_PKA_ECDSASign_GetResult(&hpka, &o, NULL); }
    else if (op == IT_P256_VERIFY) ok = HAL_PKA_ECDSAVerif_IsValidSignature(&hpka) != 0;
    else HAL_PKA_ModExp_GetResult(&hpka, rsa_out);
  }
  uint32_t t3 = DWT->CYCCNT;
  SysTick->CTRL = systick;
  *total = t3 - t0;
  *cpu = (t1 - t0) + it_isr_cyc + (t3 - t2);
  if (op == IT_RSA2048_PROT && ok) ok = !memcmp(rsa_out, rsa2048_sig, 256);
  return ok ? 0 : -1;
}

/* I,alg,op,n,median_total_cyc,median_cpu_cyc,median_total_us,median_cpu_us,cpu_free_permille,fail */
void pka_it_report(uint32_t hz)
{
  static const struct { it_op_t op; const char *alg, *name; uint32_t n; } t[] = {
    { IT_P256_SIGN, "ECDSA-P256", "sign_IT", 20 },
    { IT_P256_VERIFY, "ECDSA-P256", "verify_IT", 20 },
    { IT_RSA2048_PROT, "RSA-2048", "sign_protected_IT", 5 },
  };
  out("I,alg,op,n,total_cyc,cpu_cyc,total_us,cpu_us,cpu_free_permille,fail\r\n");
  for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
    uint32_t tot[20], cpu[20]; int fail = 0;
    for (uint32_t j = 0; j < t[i].n; j++) if (it_run(t[i].op, &tot[j], &cpu[j])) fail++;
    sort_u32(tot, t[i].n); sort_u32(cpu, t[i].n);
    uint32_t T = tot[t[i].n / 2], C = cpu[t[i].n / 2];
    out("I,"); out(t[i].alg); out(","); out(t[i].name); out(","); out_u32(t[i].n); out(",");
    out_u32(T); out(","); out_u32(C); out(","); out_us(T, hz); out(","); out_us(C, hz); out(",");
    out_u32((uint32_t)(((uint64_t)(T - C) * 1000U) / T)); out(","); out_u32((uint32_t)fail); out("\r\n");
  }
}
