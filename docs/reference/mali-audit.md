# Mali / BC texture compatibility audit

**Audit date:** 2026-12-17  
**Scope:** Tundra's Android NVN-to-Vulkan path, with a Mali-class Android device as the target.  
**Status:** source audit and partial host-validated implementation; no Android build, physical Tab A9 run, or gameplay run has been made.

## Findings before the fallback

- `dm/gfx/vk_android/vka_dev.c` creates a Vulkan 1.3 device, enables the supported core and optional features, and already probes driver ID, format lists, sparse residency, placed mappings, exported-memory aliases, queues, and memory types. The device feature query includes `textureCompressionBC`, but the native texture path previously treated a missing BC feature as an unusable format.
- `dm/gfx/vk_android/vka_tex.c` maps NVN formats `0x41` through `0x50` to Vulkan BC1 through BC7. Its normal upload path deswizzles guest block-linear storage and copies the encoded blocks directly to a compressed Vulkan image. That is correct only when the device exposes the required BC sampled/transfer features.
- The existing BC alias code is for a different problem: a shader writes BC block words through an uncompressed storage-image alias and the host copies those words back to a native BC image. It is not a decoder and must not be used as the no-BC fallback.
- `vka_fmtlist.h` and the learned-view-format table are for Vulkan-compatible image views. A decoded BC image must use its replacement uncompressed format and must not be treated as a compressed-format reinterpretation or accidentally shared with an ordinary uncompressed texture over the same guest bytes.
- `vka_guest.c` has a separate narrow decoder for guest Vulkan interception. It is not used by the NVN texture cache and does not cover the native BC1–BC7 upload path.
- The existing image-cache byte accounting and low-memory pruning account for the Vulkan image's allocation size. A CPU-decoded replacement therefore participates in the existing cache limit and eviction policy; it still consumes more memory than the encoded guest storage.

## Capability policy

The fallback is capability-driven, not vendor-name-driven:

1. `vka_dev.c` records the core feature `textureCompressionBC` and the ARM vendor identity separately. `VK_VENDOR_ID_ARM` / a Mali driver is useful telemetry, but it is not used as a proxy for BC support.
2. When `textureCompressionBC` is true, NVN BC formats keep their native Vulkan BC format and the existing upload/alias paths remain in use.
3. When it is false, `DM_VK_BC_FALLBACK` (default `1`) maps BC1–BC7 to a sampled uncompressed replacement and decodes each guest block on the CPU before the normal buffer-to-image copy. This also covers non-Mali devices that lack BC support.
4. `DM_VK_BC_FALLBACK=0` preserves the old fail-closed behavior for comparison or debugging. It does not claim that the game is compatible.
5. The fallback does not enable native BC, change readiness's `feature.textureCompressionBC` fact, or claim sparse/zero-copy behavior for the decoded image. The readiness fact continues to describe the driver's native capability.

Replacement formats are deliberately small and typed:

| Guest format | Replacement | Decoder output |
|---|---|---|
| BC1 RGB/RGBA, BC2, BC3, BC7 | `R8G8B8A8_UNORM` (with an sRGB view for the sRGB variants) | 8-bit RGBA |
| BC4 unsigned/signed | `R8_UNORM` / `R8_SNORM` | 8-bit R |
| BC5 unsigned/signed | `R8G8_UNORM` / `R8G8_SNORM` | 8-bit RG |
| BC6H unsigned/signed | `R16G16B16A16_SFLOAT` | 16-bit float RGB, alpha one |

The BC decoder is the independently portable `bcdec` 0.985 header, retained under its MIT/Unlicense notice. Signed BC4/BC5 use its precise signed-entry-point mode, including the ARM-safe signed-byte handling.

## Integration boundaries

- The original NVN descriptor remains on `vka_img.d`; only `vka_img.f` describes the Vulkan replacement. `vka_fmt` carries decoder metadata and the guest block byte size so the upload code can deswizzle encoded blocks and decode them into a second staging span.
- The fallback is disabled for the existing multithreaded, band, row, sparse, block-alias, and GPU-writeback shortcuts until those paths can represent encoded guest blocks correctly. Ordinary sparse virtual-pool BC textures are currently rejected and left unbound rather than dereferenced as dense storage. It uses the complete upload path instead of silently uploading decoded bytes with the wrong block geometry.
- Decoded BC images are not shared with ordinary uncompressed images merely because both happen to use `R8G8B8A8` or `R8G8`. Their decoder identity is part of the image-format comparison.
- The replacement image is a normal sampled transfer-destination image. It is not a native BC render target, not a compressed storage image, and not evidence that BC block writes, clears, or buffer/texture copies from a guest shader are supported on a no-BC device; those encoded-block operations fail closed.

## Validation status and risks

- Host-side validation covers decoder vectors and the format-policy decisions that can be tested without Android Vulkan.
- Linux can run syntax checks and host tests; the Android APK, a real Mali driver, the Tab A9, and Sonic Frontiers gameplay are not available in this environment.
- CPU decode expands GPU image memory by roughly 2–8x depending on the BC format. Large BC6H/BC7 arrays can still exceed an 8 GB device's budget and may evict or fail; the existing cache limit is a safety mechanism, not a compatibility guarantee.
- Filtering, shader image bindings, sRGB correctness, cache coherency, sparse placement, descriptor limits, and frame time remain device- and game-dependent. No hardware compatibility or performance claim follows from this audit.

## Re-test checklist on a Mali device

1. Run the launcher readiness check and record `gpu.vendor`, `driver.id`, `feature.textureCompressionBC`, memory facts, queue facts, and the `BC fallback` startup line.
2. Confirm a small vector for each BC family (`BC1`, `BC2`, `BC3`, `BC4`, `BC5`, `BC6H`, `BC7`) is uploaded with the expected replacement format and no native BC image is created.
3. Exercise a large BC texture and watch image-cache/eviction lines and process RSS before entering gameplay.
4. Check sRGB materials, alpha-tested materials, normal maps (BC5 signed/unsigned), and HDR/BC6H scenes for visual errors.
5. Only then test Sonic Frontiers. Its existing Switch 1 profile (`01004AD014BF0000`, v1.4.1) remains unchanged and its `bring-up` status must not be upgraded without a real run.
