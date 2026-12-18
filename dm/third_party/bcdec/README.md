Source: https://github.com/iOrange/bcdec `bcdec.h` at commit `80859ed` (version 0.985), vendored without source changes. Its precise BC4 / BC5 entry points read signed endpoints explicitly as `signed char`, which is important on ARM (Android). License in `LICENSE` (MIT or the Unlicense; the same text ends the header).

Use: the Android Vulkan backend decodes BC1–BC7 textures on the CPU with it when the device does not expose native `textureCompressionBC` (`dm/gfx/vk_android/vka_bc.h` and `vka_tex.c`). `BCDEC_STATIC` and `BCDEC_BC4BC5_PRECISE` are enabled by the wrapper. The decoded image uses an ordinary sampled Vulkan format and participates in the existing texture-cache budget. `DM_VK_BC_FALLBACK=0` disables the replacement path for comparison.

This software is available under two licenses — choose whichever you prefer. The complete notices are in `LICENSE` and at the end of `bcdec.h`.
