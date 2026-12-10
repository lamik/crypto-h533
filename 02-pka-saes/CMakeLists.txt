cmake_minimum_required(VERSION 3.22)

#
# This file is generated only once,
# and is not re-generated if converter is called multiple times.
#
# User is free to modify the file as much as necessary
#

# Setup compiler settings
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)


# Define the build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Debug")
endif()

# Set the project name
set(CMAKE_PROJECT_NAME crypto-h533)

# Enable compile command to ease indexing with e.g. clangd
set(CMAKE_EXPORT_COMPILE_COMMANDS TRUE)

# Core project settings
project(${CMAKE_PROJECT_NAME})
message("Build type: " ${CMAKE_BUILD_TYPE})

# Enable CMake support for ASM and C languages
enable_language(C ASM)

# Create an executable object type
add_executable(${CMAKE_PROJECT_NAME})

# Add STM32CubeMX generated sources
add_subdirectory(cmake/stm32cubemx)

# Link directories setup
target_link_directories(${CMAKE_PROJECT_NAME} PRIVATE
    # Add user defined library search paths
)

# Add sources to executable
target_sources(${CMAKE_PROJECT_NAME} PRIVATE
    # Add user sources here
    App/app.c
    App/crypto_sw.c
    App/crypto_pka.c
    App/crypto_saes.c
)

# X-CUBE-CRYPTOLIB (STM32 Cryptographic Library) v5.0.0 - download it yourself from st.com (ST license, not in this repo).
# Path to Middlewares/ST/STM32_Cryptographic: -DCMOX_DIR=... or the CMOX_DIR environment variable (common/tools/env.sh)
set(CMOX_DIR "$ENV{CMOX_DIR}" CACHE PATH "STM32_Cryptographic folder from X-CUBE-CRYPTOLIB")
if(NOT EXISTS "${CMOX_DIR}/include/cmox_crypto.h")
  message(FATAL_ERROR "X-CUBE-CRYPTOLIB not found: set CMOX_DIR to the Middlewares/ST/STM32_Cryptographic folder")
endif()
target_include_directories(${CMAKE_PROJECT_NAME} PRIVATE App ${CMOX_DIR}/include)
target_link_libraries(${CMAKE_PROJECT_NAME} ${CMOX_DIR}/lib/libSTM32Cryptographic_CM33.a)
# measurements at -O2 (the last -O wins over -O0/-Os from cmake/gcc-arm-none-eabi.cmake)
target_compile_options(${CMAKE_PROJECT_NAME} PRIVATE -O2)

# Add include paths
target_include_directories(${CMAKE_PROJECT_NAME} PRIVATE
    # Add user defined include paths
)

# Add project symbols (macros)
target_compile_definitions(${CMAKE_PROJECT_NAME} PRIVATE
    # Add user defined symbols
)

# Remove wrong libob.a library dependency when using cpp files
list(REMOVE_ITEM CMAKE_C_IMPLICIT_LINK_LIBRARIES ob)

# Add linked libraries
target_link_libraries(${CMAKE_PROJECT_NAME}
    stm32cubemx

    # Add user defined libraries
)
