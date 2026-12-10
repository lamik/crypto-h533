# 02 - PKA and SAES: the hardware crypto of STM32H533

Blog post (Polish): coming soon.

- **PKA** (public key accelerator) via the HAL: ECDSA P-256 key pair, signature and verification, ECDH P-256 with
  a point-on-curve check of the peer key - `App/crypto_pka.c`
- **AES and SAES** via the HAL: AES-128-GCM on both engines, SAES with the **DHUK** (derived hardware unique key),
  **wrapped key** (application key encrypted with the DHUK, unwrapped inside SAES) and **shared key**
  (the same blob unwrapped by SAES straight into the fast AES) - `App/crypto_saes.c`
- **software reference** (X-CUBE-CRYPTOLIB v5.0.0): AES-128-GCM, ECDSA/ECDH P-256 (LOWMEM and HIGHMEM), X25519 -
  `App/crypto_sw.c`
- measurement: DWT cycle counter, interrupts disabled, median of 50 runs (20 for software ECC), peak stack by
  painting - `App/app.c`
- correctness: RFC 6979 A.2.5 (ECDSA P-256 with the RFC nonce, public key), NIST CAVS ECC CDH P-256 #0, FIPS 197 C.1,
  GCM test case 4, an OpenSSL signature; negative tests (modified signature, point off the curve, flipped bit,
  modified key blob) and cross checks PKA <-> X-CUBE-CRYPTOLIB (signatures and ECDH secrets)
- project: `crypto-h533.ioc` - as part 1 + PKA + SAES

Results from the board: [`results/pka-saes-h533.txt`](results/pka-saes-h533.txt).

## Traps found on the way
- **STM32CubeMX 6.18.1 generates one handle `hcryp` for both AES and SAES** - `MX_SAES_AES_Init()` overwrites the
  AES one. `crypto_saes.c` uses its own handles `haes` and `hsaes`.
- **The PKA supports only short Weierstrass curves** (NIST P-xxx, Brainpool, secp256k1...). X25519 / Ed25519
  stay in software.
- **Check the peer's public key before ECDH** (`HAL_PKA_PointCheck`): a point off the curve is the "invalid curve"
  attack, and the PKA raises a tamper event when it gets such a point for a scalar multiplication.
- **ECDSA nonce k**: the HAL takes it from you. It must be random (TRNG), secret, 1 <= k < n, new for every signature.
- **SAES key modes**: before switching between wrapped / shared / DHUK modes, reset the SAES core (`IPRST`) and
  clear `KEIF` - otherwise the DHUK is not reloaded, SAES flags a key error and the next operation times out.
- **Shared key**: the AES engine takes the key from SAES only when its own `KEYVALID` is cleared (RM0481 39.4.14) -
  if AES already had a key, writing `KMOD = shared` silently keeps the old one. Reset AES (`IPRST`) first.
- `HAL_CRYP_Decrypt()` in GCM mode **does not verify the tag** (same as part 1) - see `gcm_decrypt()`.
- HAL timeouts use `HAL_GetTick()`: with interrupts disabled (as in our measurement) a stuck peripheral hangs
  forever instead of timing out.
- The DHUK and the wrapped blobs are different on every chip (and depend on privilege, TrustZone state and mode).
  The values printed by this example are from our board; yours will differ.
