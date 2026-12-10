# STM32Cube tools (CMake, Ninja, GCC, STM32CubeProgrammer) + path to X-CUBE-CRYPTOLIB.
# Override the defaults with environment variables if your installation is elsewhere.
B="$(cygpath -u "${STM32CUBE_BUNDLES:-$LOCALAPPDATA/stm32cube/bundles}")"
export PATH="$B/cmake/4.4.0+st.1/bin:$B/ninja/1.13.2+st.1/bin:$B/gnu-tools-for-stm32/14.3.1+st.2/bin:$PATH"
export CLI="${STM32_PROGRAMMER_CLI:-$B/programmer/2.23.0/bin/STM32_Programmer_CLI.exe}"
# Middlewares/ST/STM32_Cryptographic folder from the X-CUBE-CRYPTOLIB package (download from st.com, not in this repo)
export CMOX_DIR="${CMOX_DIR:?set CMOX_DIR to the Middlewares/ST/STM32_Cryptographic folder of X-CUBE-CRYPTOLIB}"
