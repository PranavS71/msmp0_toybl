/* MSPM0L2228 memory map (TI SDK: mspm0l2228.lds, mspm0l222x.h).
   NOTE: SRAM starts at 0x20200000 on this chip, not 0x20000000.

   Flash bank 1 (0x20000..0x3FFFF: slots and records) is deliberately NOT
   listed: the bootloader reaches it only through the flash driver, never
   as code or data.

   IMAGE is deliberately NOT inside RAM either, so the linker can never put
   a bootloader variable there. launch.rs owns it:
     0x20206000  1 KB  decrypted image code   (image: read + execute)
     0x20206400  3 KB  unused                 (image: no access)
     0x20207000  4 KB  image stack            (image: read + write, no execute)
   The MPU needs each region to be a power of two and aligned to its size,
   which is why the stack doesn't start straight after the code. */
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 128K  /* bank 0: bootloader + keys   */
  RAM   : ORIGIN = 0x20200000, LENGTH = 24K   /* bootloader stack and data   */
  IMAGE : ORIGIN = 0x20206000, LENGTH = 8K    /* see above                   */
}
