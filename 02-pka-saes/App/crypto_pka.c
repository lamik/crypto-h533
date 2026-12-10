/* Crypto on MCU series, part 2: elliptic curves (P-256) on the STM32H533 PKA, via the HAL.
 *   keypair  - private key d from the TRNG, public key Q = d*G (HAL_PKA_ECCMul)
 *   sign     - ECDSA signature (HAL_PKA_ECDSASign), fresh random k for every signature
 *   verify   - ECDSA verification (HAL_PKA_ECDSAVerif)
 *   ECDH     - check that the peer's point is on the curve (HAL_PKA_PointCheck), then d*Q_peer (HAL_PKA_ECCMul)
 * The PKA works only with short Weierstrass curves (NIST P-xxx, Brainpool, secp256k1...) - no Curve25519,
 * so X25519 stays in software. All numbers are big-endian byte arrays. CubeMX initialised hpka (MX_PKA_Init). */
#include <string.h>
#include "main.h"
#include "crypto.h"
#include "kat_pka_saes_vectors.h"
#include "kat_ecdsa_vectors.h"

extern PKA_HandleTypeDef hpka;

#define TIMEOUT 1000U   /* ms - one P-256 operation takes ~10 ms */
#define LEN 32U         /* P-256: 32-byte numbers */

static uint32_t mont_r2[LEN / 4];   /* Montgomery parameter of p, needed by the point check; computed once */

/* ------------------------------------------------------------------ building blocks */
/* r = k * P (scalar multiplication on P-256). The PKA treats k as a secret (side-channel protected).
 * P must be on the curve - for points from outside call pka_point_check() first. */
static int pka_mul(const uint8_t k[LEN], const uint8_t px[LEN], const uint8_t py[LEN], uint8_t rx[LEN], uint8_t ry[LEN])
{
  PKA_ECCMulInTypeDef in = {
    .scalarMulSize = LEN, .modulusSize = LEN, .coefSign = 1U /* a = -3 */,
    .coefA = p256_abs_a, .coefB = p256_b, .modulus = p256_p, .primeOrder = p256_n,
    .pointX = px, .pointY = py, .scalarMul = k,
  };
  PKA_ECCMulOutTypeDef o = { .ptX = rx, .ptY = ry };
  if (HAL_PKA_ECCMul(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  HAL_PKA_ECCMul_GetResult(&hpka, &o);
  return 0;
}

/* 0 = the point (x, y) lies on P-256. ALWAYS check a public key received from outside:
 * a point off the curve is the classic "invalid curve" attack on ECDH, and the PKA itself
 * raises a tamper event when it gets such a point for a scalar multiplication. */
static int pka_point_check(const uint8_t x[LEN], const uint8_t y[LEN])
{
  PKA_PointCheckInTypeDef in = {
    .modulusSize = LEN, .coefSign = 1U, .coefA = p256_abs_a, .coefB = p256_b, .modulus = p256_p,
    .pointX = x, .pointY = y, .pMontgomeryParam = mont_r2,
  };
  if (HAL_PKA_PointCheck(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  return HAL_PKA_PointCheck_IsOnCurve(&hpka) ? 0 : -2;
}

/* public key from the private key: Q = d * G */
static int pka_pubkey(const uint8_t d[LEN], uint8_t qx[LEN], uint8_t qy[LEN])
{
  return pka_mul(d, p256_gx, p256_gy, qx, qy);
}

/* ECDSA signature of a 32-byte hash with nonce k. k MUST be secret, random and never reused
 * (a repeated k reveals the private key) - the RFC 6979 test vector is the only place with a fixed k. */
static int pka_sign_k(const uint8_t d[LEN], const uint8_t hash[LEN], const uint8_t k[LEN], uint8_t sig[2 * LEN])
{
  PKA_ECDSASignInTypeDef in = {
    .primeOrderSize = LEN, .modulusSize = LEN, .coefSign = 1U,
    .coef = p256_abs_a, .coefB = p256_b, .modulus = p256_p, .primeOrder = p256_n,
    .basePointX = p256_gx, .basePointY = p256_gy,
    .integer = k, .hash = hash, .privateKey = d,
  };
  PKA_ECDSASignOutTypeDef o = { .RSign = sig, .SSign = sig + LEN };
  if (HAL_PKA_ECDSASign(&hpka, &in, TIMEOUT) != HAL_OK) return -1;   /* also r = 0 or s = 0 -> error, new k */
  HAL_PKA_ECDSASign_GetResult(&hpka, &o, NULL);
  return 0;
}

static int pka_sign(const uint8_t d[LEN], const uint8_t hash[LEN], uint8_t sig[2 * LEN])
{
  uint8_t k[LEN];
  int r = -1;
  for (int tries = 0; tries < 4 && r != 0; tries++) {
    if (trng_scalar(k, p256_n, LEN)) return -1;   /* fresh random 1 <= k < n for EVERY signature */
    r = pka_sign_k(d, hash, k, sig);
  }
  memset(k, 0, sizeof k);
  return r;
}

/* 0 = valid signature */
static int pka_verify(const uint8_t qx[LEN], const uint8_t qy[LEN], const uint8_t hash[LEN], const uint8_t sig[2 * LEN])
{
  PKA_ECDSAVerifInTypeDef in = {
    .primeOrderSize = LEN, .modulusSize = LEN, .coefSign = 1U,
    .coef = p256_abs_a, .modulus = p256_p, .primeOrder = p256_n,
    .basePointX = p256_gx, .basePointY = p256_gy,
    .pPubKeyCurvePtX = qx, .pPubKeyCurvePtY = qy,
    .RSign = sig, .SSign = sig + LEN, .hash = hash,
  };
  if (HAL_PKA_ECDSAVerif(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  return HAL_PKA_ECDSAVerif_IsValidSignature(&hpka) ? 0 : -2;
}

/* ECDH: shared secret = x coordinate of d * Q_peer, after checking Q_peer */
static int pka_ecdh(const uint8_t d[LEN], const uint8_t peer_x[LEN], const uint8_t peer_y[LEN], uint8_t secret[LEN])
{
  uint8_t sy[LEN];
  int r = pka_point_check(peer_x, peer_y);
  if (r) return r;
  return pka_mul(d, peer_x, peer_y, secret, sy);
}

static int measure_setup(void);

int pka_init(void)
{
  PKA_MontgomeryParamInTypeDef in = { .size = LEN, .pOp1 = p256_p };
  if (HAL_PKA_MontgomeryParam(&hpka, &in, TIMEOUT) != HAL_OK) return -1;
  HAL_PKA_MontgomeryParam_GetResult(&hpka, mont_r2);
  return measure_setup();
}

/* ------------------------------------------------------------------ test vectors */
void pka_kat(report_fn report)
{
  uint8_t x[LEN], y[LEN], sig[2 * LEN], pub[2 * LEN], priv[LEN];

  report("PKA P-256 public key d*G            RFC 6979 A.2.5",
         pka_pubkey(rfc6979_d, x, y) == 0 && !memcmp(x, rfc6979_ux, LEN) && !memcmp(y, rfc6979_uy, LEN));

  report("PKA ECDSA P-256 signature (fixed k) RFC 6979 A.2.5",
         pka_sign_k(rfc6979_d, rfc6979_hash, rfc6979_k, sig) == 0
         && !memcmp(sig, rfc6979_r, LEN) && !memcmp(sig + LEN, rfc6979_s, LEN));

  memcpy(sig, rfc6979_r, LEN); memcpy(sig + LEN, rfc6979_s, LEN);
  report("PKA ECDSA P-256 verify              RFC 6979 A.2.5",
         pka_verify(rfc6979_ux, rfc6979_uy, rfc6979_hash, sig) == 0);
  sig[10] ^= 0x01u;
  report("PKA ECDSA P-256 rejects a modified signature", pka_verify(rfc6979_ux, rfc6979_uy, rfc6979_hash, sig) == -2);

  report("PKA ECDSA P-256 accepts OpenSSL signature (part 1 vector)",
         pka_verify(kc_p256_pub_a, kc_p256_pub_a + LEN, kc_digest256, kc_p256_sig_a) == 0);

  report("PKA ECDH P-256 shared secret        NIST CAVS CDH #0",
         pka_ecdh(cdh_d, cdh_peer_x, cdh_peer_y, x) == 0 && !memcmp(x, cdh_z, LEN));

  memcpy(y, cdh_peer_y, LEN); y[31] ^= 0x01u;   /* peer point moved off the curve */
  report("PKA ECDH rejects a point off the curve", pka_ecdh(cdh_d, cdh_peer_x, y, x) == -2);

  /* hardware <-> software: a signature from one must verify in the other, ECDH must give the same secret */
  int ok = trng_scalar(priv, p256_n, LEN) == 0 && pka_pubkey(priv, pub, pub + LEN) == 0
           && pka_sign(priv, kc_digest256, sig) == 0 && sw_ecdsa_verify_p256(pub, kc_digest256, sig) == 0;
  report("PKA signature verified by X-CUBE-CRYPTOLIB (random key)", ok);
  ok = ok && sw_ecdsa_sign_p256(priv, kc_digest256, sig) == 0 && pka_verify(pub, pub + LEN, kc_digest256, sig) == 0;
  report("X-CUBE-CRYPTOLIB signature verified by PKA (random key)", ok);

  uint8_t sw_secret[2 * LEN], peer[2 * LEN]; size_t sw_len = 0;
  memcpy(peer, cdh_peer_x, LEN); memcpy(peer + LEN, cdh_peer_y, LEN);
  ok = trng_scalar(priv, p256_n, LEN) == 0 && pka_ecdh(priv, cdh_peer_x, cdh_peer_y, x) == 0
       && sw_ecdh_p256(priv, peer, sw_secret, &sw_len) == 0 && sw_len >= LEN && !memcmp(sw_secret, x, LEN);
  report("ECDH: PKA and X-CUBE-CRYPTOLIB give the same secret", ok);
  memset(priv, 0, sizeof priv);
}

/* ------------------------------------------------------------------ measured operations */
static uint8_t m_priv[LEN], m_pub[2 * LEN], m_sig[2 * LEN], m_peer[2 * LEN];

static int op_keypair(void)
{
  return trng_scalar(m_priv, p256_n, LEN) || pka_pubkey(m_priv, m_pub, m_pub + LEN);
}
static int op_sign(void)   { return pka_sign(m_priv, kc_digest256, m_sig); }
static int op_verify(void) { return pka_verify(m_pub, m_pub + LEN, kc_digest256, m_sig); }
static int op_ecdh(void)
{
  uint8_t s[LEN];
  return pka_ecdh(m_priv, m_peer, m_peer + LEN, s);
}
static int op_point_check(void) { return pka_point_check(m_peer, m_peer + LEN); }
static int op_mul(void)
{
  uint8_t x[LEN], y[LEN];
  return pka_mul(m_priv, m_peer, m_peer + LEN, x, y);
}

#define N 50U
const op_t pka_ops[] = {
  {"ECDSA-P256", "PKA", "keypair", op_keypair, N},
  {"ECDSA-P256", "PKA", "sign", op_sign, N},
  {"ECDSA-P256", "PKA", "verify", op_verify, N},
  {"ECDH-P256", "PKA", "shared", op_ecdh, N},
  {"ECDH-P256", "PKA", "point_check", op_point_check, N},
  {"ECDH-P256", "PKA", "scalar_mul", op_mul, N},
};
const uint32_t pka_ops_count = sizeof pka_ops / sizeof pka_ops[0];

/* before the measurements: our key pair + signature, and a peer public key, all made with the PKA itself */
static int measure_setup(void)
{
  uint8_t d[LEN];
  int r = op_keypair() || op_sign() || trng_scalar(d, p256_n, LEN) || pka_pubkey(d, m_peer, m_peer + LEN);
  memset(d, 0, sizeof d);
  return r;
}
