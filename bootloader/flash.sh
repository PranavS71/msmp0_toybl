#!/usr/bin/env bash
# Build and flash the bootloader over the XDS110.
#   ./flash.sh               flash bank 0 only; stored images survive
#   ./flash.sh --wipe-images also erase the storage area (slots + records)
# Never touches NONMAIN (0x41C00000): a mistake there is permanent.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release
ELF=target/thumbv6m-none-eabi/release/bootloader

COMMANDS=(-c "init" -c "reset halt")
if [[ "${1:-}" == "--wipe-images" ]]; then
    # 0x20000..0x25800 = 9 slots + floor log + active log (flashDriver.rs)
    COMMANDS+=(-c "flash erase_address 0x20000 0x5800")
fi
COMMANDS+=(-c "program $ELF verify" -c "reset run" -c "shutdown")

openocd -f board/ti/mspm0-launchpad.cfg "${COMMANDS[@]}"
