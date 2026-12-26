#!/usr/bin/env bash
# Assemble each test image into a raw code file (<name>.bin, max 1024 bytes),
# then sign + encrypt it into an image (<name>.tbl) with the host tool.
#
#   ./build.sh            build blink (id 0), hello (id 1), escape (id 2), version 1
#   VERSION=2 ./build.sh  same, version 2 (to test updates)
#
# Linked at 0x20206000, where the bootloader runs images; the code is
# position-independent anyway. Entry offset is 0: _start is the first
# instruction.
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-1}"
BUILD=build
mkdir -p "$BUILD"

build() {
    local name="$1" imageId="$2"
    arm-none-eabi-as -mcpu=cortex-m0plus -mthumb -o "$BUILD/$name.o" "$name.S"
    arm-none-eabi-ld -Ttext=0x20206000 -e _start -o "$BUILD/$name.elf" "$BUILD/$name.o"
    arm-none-eabi-objcopy -O binary "$BUILD/$name.elf" "$BUILD/$name.bin"
    local size
    size=$(stat -c %s "$BUILD/$name.bin")
    if (( size > 1024 )); then
        echo "$name is $size bytes, over 1024" >&2
        exit 1
    fi
    cargo run -q -p host-tool -- sign "$BUILD/$name.bin" "$imageId" "$VERSION" 0 "$BUILD/$name.tbl"
    echo "$name: $size bytes of code -> $BUILD/$name.tbl (image $imageId, version $VERSION)"
}

build blink 0
build hello 1
build escape 2
