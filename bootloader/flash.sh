#!/usr/bin/env bash
# Build and flash the bootloader over the XDS110; never touches NONMAIN.
#   ./flash.sh               bank 0 only; stored images survive
#   ./flash.sh --wipe-images also erase slots + records
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release
ELF=target/thumbv6m-none-eabi/release/bootloader

COMMANDS=(-c "init" -c "reset halt")
if [[ "${1:-}" == "--wipe-images" ]]; then
    COMMANDS+=(-c "flash erase_address 0x20000 0x5800")
else
    # Forget the active image: OpenOCD's reset looks Warm, but we need bootloader mode.
    COMMANDS+=(-c "flash erase_address 0x25000 0x800")
fi
COMMANDS+=(-c "program $ELF verify" -c "reset run" -c "shutdown")

openocd -f board/ti/mspm0-launchpad.cfg "${COMMANDS[@]}"
