# crypto-h533 - cryptography and security on STM32H5

Code for the **"Crypto on MCU"** blog series on [msalamon.pl](https://msalamon.pl) (the posts are in Polish,
the code and comments are in English).
Each part is a separate, self-contained STM32CubeMX project (CMake) for **NUCLEO-H533RE**
(STM32H533RET6, Cortex-M33 @ 250 MHz, AES, SAES, HASH, PKA, RNG, TrustZone).
Every example is checked against official test vectors and measured on the board.
The series ends with two boards, NUCLEO-C562RE (software) and NUCLEO-H533RE (hardware accelerators),
talking over a fully secured channel.

| # | Part | Folder | What's inside |
|---|---|---|---|
| 1 | [Crypto building blocks on an MCU](https://msalamon.pl/kryptografia-w-mikrokontrolerze-stm32h5/) | [`01-basics`](01-basics) | SHA-256, HMAC, AES-GCM, ChaCha20-Poly1305, HKDF, X25519, ECDSA - in software (X-CUBE-CRYPTOLIB) and in hardware (AES, HASH, RNG via the HAL) |
| 2 | [PKA and SAES: when hardware crypto pays off](https://msalamon.pl/pka-saes-stm32h5-sprzetowa-kryptografia/) | [`02-pka-saes`](02-pka-saes) | ECDSA and ECDH P-256 on the PKA, AES-GCM on SAES, hardware unique key (DHUK), wrapped and shared keys - compared with software |

New parts are added every week.

## What you need
- NUCLEO-H533RE,
- STM32CubeMX with the STM32CubeH5 package (projects made with 1.7.0), CMake + Ninja + GCC for Arm
  (e.g. from the STM32Cube for VS Code installation), STM32CubeProgrammer,
- **X-CUBE-CRYPTOLIB v5.0.0** - download it from st.com (myST account required). The library is not in this
  repository (ST license). Set `CMOX_DIR` to the `Middlewares/ST/STM32_Cryptographic` folder of the package.

## Build and run (Git Bash on Windows)
```bash
export CMOX_DIR=/c/path/to/STM32CubeExpansion_Crypto_V5.0.0/Middlewares/ST/STM32_Cryptographic
common/tools/build.sh 01-basics      # or 02-pka-saes ...
common/tools/flash.sh 01-basics          # several ST-LINKs connected: SN=<serial> common/tools/flash.sh ...
```
The board prints results on the ST-LINK virtual COM port (115200 8N1). To save them to a file:
```powershell
powershell -ExecutionPolicy Bypass -File common\tools\collect.ps1 -Part 01-basics -Name my-results -Port COM5
```
Tool paths are set in `common/tools/env.sh` (variables `STM32CUBE_BUNDLES`, `STM32_PROGRAMMER_CLI`).

## License
Author's code: MIT ([LICENSE](LICENSE)). STM32CubeMX-generated files, HAL and CMSIS: ST and Arm licenses (in their folders).
