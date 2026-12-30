@ ATTACK test image: reads bank 0 (keys). Pass: faults, back in bootloader mode.
@ Fail: the LED blinks, isolation is BROKEN.

    .syntax unified
    .cpu cortex-m0plus
    .thumb
    .text
    .global _start
_start:
    movs  r0, #0
    ldr   r1, [r0]              @ must fault here
    ldr   r0, =0x400A12B0       @ only reached if isolation failed
    movs  r1, #1
toggle:
    str   r1, [r0]
    ldr   r2, =800000
wait:
    subs  r2, r2, #1
    bne   wait
    b     toggle
    .ltorg
