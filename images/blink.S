@ Test image: blink LED1 (PA0) forever.
@ The bootloader already set PA0 up as an output, and the MPU gives the
@ image GPIOA, so all it does is toggle the pin.
@ Position-independent: only PC-relative loads, so it runs wherever the
@ bootloader puts it (0x20206000).

    .syntax unified
    .cpu cortex-m0plus
    .thumb
    .text
    .global _start
_start:                         @ entry offset 0
    ldr   r0, =0x400A12B0       @ GPIOA DOUTTGL31_0: writing 1s toggles pins
    movs  r1, #1                @ bit 0 = PA0
toggle:
    str   r1, [r0]
    ldr   r2, =2666666          @ 3 cycles per loop at 32 MHz: ~0.25 s
wait:
    subs  r2, r2, #1
    bne   wait
    b     toggle
    .ltorg                      @ the two constants above go here
