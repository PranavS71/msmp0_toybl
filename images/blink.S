@ Test image: blink LED3 (PA0) forever; position-independent.

    .syntax unified
    .cpu cortex-m0plus
    .thumb
    .text
    .global _start
_start:
    ldr   r0, =0x400A12B0       @ GPIOA DOUTTGL31_0
    movs  r1, #1
toggle:
    str   r1, [r0]
    ldr   r2, =2666666          @ ~0.25 s
wait:
    subs  r2, r2, #1
    bne   wait
    b     toggle
    .ltorg
