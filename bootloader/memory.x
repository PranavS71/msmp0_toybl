/* MSPM0L2228 (TI SDK mspm0l2228.lds). SRAM starts at 0x20200000.
   Bank 1 (images, records) is reached only through the flash driver.
   IMAGE is kept out of RAM so no bootloader variable can land there:
     0x20206000 1K image code, 0x20207000 4K image stack (MPU-aligned). */
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 128K
  RAM   : ORIGIN = 0x20200000, LENGTH = 24K
  IMAGE : ORIGIN = 0x20206000, LENGTH = 8K
}
