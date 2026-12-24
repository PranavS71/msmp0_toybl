/* MSPM0L2228 memory map (datasheet).
   Bank 1 (0x20000..0x3FFFF: slots and records) is deliberately NOT listed:
   the bootloader reaches it only through the flash driver, never as code or data. */
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 128K  /* bank 0: bootloader + public key   */
  RAM   : ORIGIN = 0x20000000, LENGTH = 24K   /* bootloader stack and variables    */
  IMAGE : ORIGIN = 0x20006000, LENGTH = 8K    /* reserved: decrypted image + its stack */
}
