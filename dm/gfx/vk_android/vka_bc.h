// CPU BC1-BC7 fallback for devices whose Vulkan feature set lacks textureCompressionBC.
// The compressed guest bytes remain NVN block data; callers deswizzle them first and
// pass one encoded block row at a time through vka_bc_decode().
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define BCDEC_STATIC
#define BCDEC_BC4BC5_PRECISE
#define BCDEC_IMPLEMENTATION
#include "../../third_party/bcdec/bcdec.h"

// Decoder kinds, kept independent of VkFormat so the decoder can be unit-tested on
// the host and the Vulkan mapping can remain in vka_tex.c.
enum {
    VKA_BC_NONE = 0,
    VKA_BC1_RGB = 1,
    VKA_BC1_RGBA = 2,
    VKA_BC2 = 3,
    VKA_BC3 = 4,
    VKA_BC4 = 5,
    VKA_BC4S = 6,
    VKA_BC5 = 7,
    VKA_BC5S = 8,
    VKA_BC6 = 9,
    VKA_BC6S = 10,
    VKA_BC7 = 11,
};

typedef struct {
    uint8_t kind;       // VKA_BC* decoder kind
    uint8_t guest_bpb;  // encoded bytes per 4x4 block: 8 or 16
    uint8_t output_bpp; // decoded bytes per texel: 1, 2, 4 or 8
} vka_bc_info;

static inline int vka_bc_info_of(int nvn_format, vka_bc_info *out) {
    vka_bc_info x = {0, 0, 0};
    switch (nvn_format) {
    case 0x41: x = (vka_bc_info){VKA_BC1_RGB, 8, 4}; break;
    case 0x42: x = (vka_bc_info){VKA_BC1_RGBA, 8, 4}; break;
    case 0x43: x = (vka_bc_info){VKA_BC2, 16, 4}; break;
    case 0x44: x = (vka_bc_info){VKA_BC3, 16, 4}; break;
    case 0x45: x = (vka_bc_info){VKA_BC1_RGB, 8, 4}; break;
    case 0x46: x = (vka_bc_info){VKA_BC1_RGBA, 8, 4}; break;
    case 0x47: x = (vka_bc_info){VKA_BC2, 16, 4}; break;
    case 0x48: x = (vka_bc_info){VKA_BC3, 16, 4}; break;
    case 0x49: x = (vka_bc_info){VKA_BC4, 8, 1}; break;
    case 0x4A: x = (vka_bc_info){VKA_BC4S, 8, 1}; break;
    case 0x4B: x = (vka_bc_info){VKA_BC5, 16, 2}; break;
    case 0x4C: x = (vka_bc_info){VKA_BC5S, 16, 2}; break;
    case 0x4D: case 0x4E: x = (vka_bc_info){VKA_BC7, 16, 4}; break;
    case 0x4F: x = (vka_bc_info){VKA_BC6S, 16, 8}; break;
    case 0x50: x = (vka_bc_info){VKA_BC6, 16, 8}; break;
    default: return 0;
    }
    if (out) *out = x;
    return 1;
}

// src contains block rows with pitch bytes between rows and pitch * block_rows
// bytes per slice. dst is tightly packed width*height*depth texels. Edge blocks
// are clipped to the requested dimensions, matching Vulkan's block image rules.
static inline void vka_bc_decode(const vka_bc_info *f, const uint8_t *src, size_t pitch,
                                  uint32_t width, uint32_t height, uint32_t depth, uint8_t *dst) {
    uint32_t bx = (width + 3) / 4, by = (height + 3) / 4;
    size_t row = (size_t)width * f->output_bpp;
    uint8_t block[16 * 8];
    for (uint32_t z = 0; z < depth; z++) for (uint32_t y = 0; y < by; y++) for (uint32_t x = 0; x < bx; x++) {
        const uint8_t *in = src + ((size_t)z * by + y) * pitch + (size_t)x * f->guest_bpb;
        switch (f->kind) {
        case VKA_BC1_RGB:
        case VKA_BC1_RGBA:
            bcdec_bc1(in, block, 16);
            if (f->kind == VKA_BC1_RGB) for (int i = 0; i < 16; i++) block[i * 4 + 3] = 255;
            break;
        case VKA_BC2: bcdec_bc2(in, block, 16); break;
        case VKA_BC3: bcdec_bc3(in, block, 16); break;
        case VKA_BC4: case VKA_BC4S: bcdec_bc4(in, block, 4, f->kind == VKA_BC4S); break;
        case VKA_BC5: case VKA_BC5S: bcdec_bc5(in, block, 8, f->kind == VKA_BC5S); break;
        case VKA_BC6: case VKA_BC6S: {
            uint16_t rgb[16 * 3];
            bcdec_bc6h_half(in, rgb, 4 * 3, f->kind == VKA_BC6S);
            for (int i = 0; i < 16; i++) {
                uint16_t alpha = 0x3c00; // half 1.0
                memcpy(block + i * 8 + 0, &rgb[i * 3 + 0], sizeof alpha);
                memcpy(block + i * 8 + 2, &rgb[i * 3 + 1], sizeof alpha);
                memcpy(block + i * 8 + 4, &rgb[i * 3 + 2], sizeof alpha);
                memcpy(block + i * 8 + 6, &alpha, sizeof alpha);
            }
            break;
        }
        case VKA_BC7: bcdec_bc7(in, block, 16); break;
        default: return;
        }
        uint32_t x0 = x * 4, y0 = y * 4;
        uint32_t cw = width - x0 < 4 ? width - x0 : 4;
        uint32_t ch = height - y0 < 4 ? height - y0 : 4;
        for (uint32_t r = 0; r < ch; r++)
            memcpy(dst + ((size_t)z * height + y0 + r) * row + (size_t)x0 * f->output_bpp,
                   block + (size_t)r * 4 * f->output_bpp, (size_t)cw * f->output_bpp);
    }
}
