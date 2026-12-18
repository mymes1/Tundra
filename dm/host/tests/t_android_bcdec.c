// BC1-BC7 CPU fallback vectors (dm/gfx/vk_android/vka_bc.h).
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../gfx/vk_android/vka_bc.h"

static int fail(const char *what, unsigned got, unsigned want) {
    fprintf(stderr, "bcdec: %s: got %#x, want %#x\n", what, got, want);
    return 1;
}

static void bc1_solid(uint8_t *block, uint16_t rgb565) {
    memset(block, 0, 8);
    block[0] = (uint8_t)rgb565;
    block[1] = (uint8_t)(rgb565 >> 8);
    block[2] = block[0];
    block[3] = block[1];
}

int main(void) {
    static const struct { int nf, kind, block, bpp; } formats[] = {
        {0x41, VKA_BC1_RGB, 8, 4}, {0x42, VKA_BC1_RGBA, 8, 4}, {0x43, VKA_BC2, 16, 4},
        {0x44, VKA_BC3, 16, 4}, {0x45, VKA_BC1_RGB, 8, 4}, {0x46, VKA_BC1_RGBA, 8, 4},
        {0x47, VKA_BC2, 16, 4}, {0x48, VKA_BC3, 16, 4}, {0x49, VKA_BC4, 8, 1},
        {0x4A, VKA_BC4S, 8, 1}, {0x4B, VKA_BC5, 16, 2}, {0x4C, VKA_BC5S, 16, 2},
        {0x4D, VKA_BC7, 16, 4}, {0x4E, VKA_BC7, 16, 4}, {0x4F, VKA_BC6S, 16, 8},
        {0x50, VKA_BC6, 16, 8},
    };
    for (unsigned i = 0; i < sizeof formats / sizeof formats[0]; i++) {
        vka_bc_info f;
        if (!vka_bc_info_of(formats[i].nf, &f)) return fail("format lookup", 0, 1);
        if (f.kind != formats[i].kind) return fail("decoder kind", f.kind, formats[i].kind);
        if (f.guest_bpb != formats[i].block) return fail("block size", f.guest_bpb, formats[i].block);
        if (f.output_bpp != formats[i].bpp) return fail("output size", f.output_bpp, formats[i].bpp);
        uint8_t in[16] = {0}, out[4 * 4 * 8];
        memset(out, 0xa5, sizeof out);
        vka_bc_decode(&f, in, f.guest_bpb, 4, 4, 1, out);
    }

    // BC1: RGB565 red endpoint, all indices zero; BC1 RGB must supply opaque alpha.
    { vka_bc_info f; uint8_t in[8] = {0x00, 0xf8, 0x00, 0x00, 0, 0, 0, 0}, out[64];
      vka_bc_info_of(0x41, &f); vka_bc_decode(&f, in, 8, 4, 4, 1, out);
      if (out[0] != 255) return fail("BC1 red", out[0], 255);
      if (out[1] || out[2] || out[3] != 255) return fail("BC1 RGBA", (out[1] << 16) | (out[2] << 8) | out[3], 255); }

    // A non-multiple-of-four image clips edge blocks and keeps each depth slice at
    // its pitched source offset. The sentinels after the tightly packed output must
    // remain untouched.
    { vka_bc_info f; uint8_t in[40], out[128];
      memset(in, 0xcd, sizeof in); memset(out, 0xa5, sizeof out); vka_bc_info_of(0x41, &f);
      bc1_solid(in + 0, 0xf800); bc1_solid(in + 8, 0x07e0);
      bc1_solid(in + 20, 0x001f); bc1_solid(in + 28, 0xffff);
      vka_bc_decode(&f, in, 20, 5, 3, 2, out);
      if (out[0] != 255 || out[1] || out[2] || out[3] != 255) return fail("BC1 clipped first block", (out[1] << 16) | (out[2] << 8) | out[3], 255);
      const uint8_t *p = out + (size_t)3 * 5 * 4;
      if (p[0] || p[1] || p[2] != 255 || p[3] != 255) return fail("BC1 pitched second slice", (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3], 0x0000ffff);
      for (unsigned i = 120; i < sizeof out; i++) if (out[i] != 0xa5) return fail("BC1 clip sentinel", out[i], 0xa5); }

    // BC2: explicit four-bit alpha; BC3: alpha endpoint/index zero selects endpoint 255.
    { vka_bc_info f; uint8_t in[16] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xf8, 0x00, 0x00, 0, 0, 0, 0}, out[64];
      vka_bc_info_of(0x43, &f); vka_bc_decode(&f, in, 16, 4, 4, 1, out); if (out[3] != 255) return fail("BC2 alpha", out[3], 255);
      memset(in, 0, sizeof in); in[0] = 255; in[1] = 0; in[8] = 0; in[9] = 0xf8;
      vka_bc_info_of(0x44, &f); vka_bc_decode(&f, in, 16, 4, 4, 1, out); if (out[3] != 255) return fail("BC3 alpha", out[3], 255); }

    // BC4/5 signed endpoints exercise the ARM-safe signed-char path.
    { vka_bc_info f; uint8_t in[16] = {0x81, 0x7f, 0, 0, 0, 0, 0, 0, 0x7f, 0x81, 0, 0, 0, 0, 0, 0}, out[64];
      vka_bc_info_of(0x4A, &f); vka_bc_decode(&f, in, 8, 4, 4, 1, out); if (out[0] != 0x81) return fail("BC4 signed", out[0], 0x81);
      vka_bc_info_of(0x4C, &f); vka_bc_decode(&f, in, 16, 4, 4, 1, out); if (out[0] != 0x81 || out[1] != 0x7f) return fail("BC5 signed", (out[0] << 8) | out[1], 0x817f); }

    // BC6H writes RGB16F plus an opaque half alpha, and BC7 is at least safe to decode.
    { vka_bc_info f; uint8_t in[16] = {0}, out[128];
      vka_bc_info_of(0x4F, &f); vka_bc_decode(&f, in, 16, 4, 4, 1, out); if (out[6] != 0x00 || out[7] != 0x3c) return fail("BC6H alpha", (out[7] << 8) | out[6], 0x3c00);
      if (out[14] != 0x00 || out[15] != 0x3c) return fail("BC6H alpha texel 1", (out[15] << 8) | out[14], 0x3c00);
      for (unsigned i = 0; i < 16; i++) {
          if (out[i * 8 + 0] || out[i * 8 + 1] || out[i * 8 + 2] || out[i * 8 + 3] || out[i * 8 + 4] || out[i * 8 + 5])
              return fail("BC6H zero RGB", out[i * 8], 0);
      }
      vka_bc_info_of(0x4D, &f); vka_bc_decode(&f, in, 16, 4, 4, 1, out); }
    puts("t_android_bcdec: ok");
    return 0;
}
