@ Test image: print a line over UART0 about once a second, forever.
@ The bootloader left UART0 set up at 115200 baud, and the MPU gives the
@ image UART0, so it only has to write bytes.

    .syntax unified
    .cpu cortex-m0plus
    .thumb
    .text
    .global _start
_start:
    ldr   r0, =0x40108000       @ UART0 base
    ldr   r5, =0x1108           @ STAT offset
    ldr   r6, =0x1120           @ TXDATA offset
again:
    adr   r1, message           @ PC-relative: works at any address
nextChar:
    ldrb  r2, [r1]
    cmp   r2, #0
    beq   pause
txFull:
    ldr   r3, [r0, r5]          @ STAT
    movs  r4, #0x80             @ TXFF: transmit FIFO full
    tst   r3, r4
    bne   txFull
    str   r2, [r0, r6]          @ TXDATA
    adds  r1, r1, #1
    b     nextChar
pause:
    ldr   r2, =10666666         @ ~1 s
wait:
    subs  r2, r2, #1
    bne   wait
    b     again
    .align 2
message:
    .asciz "hello from a toybl image\r\n"
    .align 2
    .ltorg
