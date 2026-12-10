#!/usr/bin/env bash
# Flashes one part to the board: common/tools/flash.sh 01-basics
# With several ST-LINKs connected, pass the serial number: SN=003D00... common/tools/flash.sh 01-basics
# Flash write + verify only: no mass erase, no option bytes, no Product State change.
set -eu; cd "$(dirname "$0")/../.."; . common/tools/env.sh
P="${1:?part folder, e.g. 01-basics}"; ELF=$(ls "$P"/build/Release/*.elf | head -1)
"$CLI" -c port=SWD ${SN:+sn=$SN} mode=UR -d "$ELF" -v 2>&1 | grep -E 'Device name|File download complete|Download verified|Error' || true
