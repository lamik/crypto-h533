# 01 - basics: four crypto building blocks on STM32H533

Blog post (Polish): [Kryptografia w mikrokontrolerze bez tajemnic: 4 klocki, które musisz znać](https://msalamon.pl/kryptografia-w-mikrokontrolerze-stm32h5/)

- **software** (X-CUBE-CRYPTOLIB v5.0.0): SHA-256, HMAC-SHA256, AES-128-GCM, ChaCha20-Poly1305, HKDF-SHA256,
  X25519, ECDSA P-256 - `App/crypto_sw.c`
- **hardware** (HAL from STM32CubeH5 1.7.0): HASH (SHA-256, HMAC), AES-128-GCM, RNG (TRNG) - `App/crypto_hw.c`
- measurement: DWT cycle counter, interrupts disabled, median of 50 runs, peak stack by painting - `App/app.c`
- correctness: FIPS 180-2, RFC 4231 TC2, GCM test case 4, RFC 5869 TC1, RFC 7748 vectors + an ECDSA signature
  from OpenSSL (TEST keys); a flipped bit in the ciphertext or signature must be rejected
- project: `crypto-h533.ioc` - HSE 24 MHz -> PLL1 250 MHz, AES/HASH/RNG, USART2 = VCP (PA2/PA3), CMake, 16 KB stack

Results from the board: [`results/basics-h533.txt`](results/basics-h533.txt), GCM decryption breakdown:
[`results/diag-gcm-h533.txt`](results/diag-gcm-h533.txt) (build with `-DCRYPTO_DIAG`).

Note: `HAL_CRYP_Decrypt()` in GCM mode **does not verify the tag** - see `hw_gcm_decrypt()`.
