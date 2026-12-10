#!/usr/bin/env bash
# Builds the project of one part: common/tools/build.sh 01-basics
set -eu; cd "$(dirname "$0")/../.."; . common/tools/env.sh
P="${1:?part folder, e.g. 01-basics}"
cmake -S "$P" --preset Release >/dev/null
cmake --build "$P/build/Release" | tail -1
arm-none-eabi-size "$P"/build/Release/*.elf
