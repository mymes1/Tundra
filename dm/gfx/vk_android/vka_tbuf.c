// Buffer textures (NVN_TEXTURE_TARGET_BUFFER) on the Vulkan replay. On NVN a buffer texture is a typed view of a pool's memory, read through a texture handle; the library's
// binding records say how a shader takes one:
//   - a texel buffer descriptor (UNIFORM_TEXEL_BUFFER, or STORAGE_TEXEL_BUFFER for an image slot): a VkBufferView over the placed guest memory, the segment's own buffer
//     (vka_mem.c), so it reads and writes the memory itself, in GPU order. Views are kept per (buffer, offset, range, format) and made again once a segment's buffer is
//     destroyed (vka_seg_gen); a view that goes is destroyed when the GPU is past the last fence reserved then (vka_after)
//   - a sampled image: the translator reads a 1D fetch it cannot tell from a buffer read as 2D at (x & 0x3FFF, x >> 14) (dm/third_party/ryujinx/README.md, the Mac host's
//     tbuf_as_2d), or as a 1D image. Vulkan cannot sample a buffer through an image descriptor, so the buffer is copied into an image of 16384-texel rows (or a 1D image) on
//     the GPU, from the same guest memory, outside the render pass and between full barriers: at its first use in a frame and again after a GPU write into its memory was
//     recorded since its last copy (vka_tbuf_wrote, from the texture code's write tracking, vka_tex.c gw_add), so it reads what the work before it wrote
// Unreal Engine 5 reads its per-object data in vertex shaders this way (Orbitals: the title screen's one plane read zeros and was never drawn, the background stayed black).
// Not done: a buffer texture bound as a storage image (its writes would have to go back to the memory); it reads and writes nothing (logged)
#include "vka.h"
#include "vka_tbuf_align.h"
#include "vka_tbuf_budget.h"
#include "vka_tbuf_hash.h"
#include "../nvn/nvn_dirty.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint64_t vka_frame(void);
void vka_mem_describe(uint64_t addr, char *out, size_t n);   // (vka_mem.c, diagnostics)
enum { ROW = 16384, NVIEW = 4096, NIMG = 4096 };
// The content-hash cap for the unchanged-skip (DM_VK_TBUF_HASH_MAX_KB, live, default 4096 KiB;
// 64 = the pre-Batch-1 cap, 0 = hashing off). Read per check, like DM_VK_TBUF_HASH below.
static uint64_t tbuf_hash_max(void) {
    if (!VKA_ENV("DM_VK_TBUF_HASH", 1)) return 0;
    int kb = VKA_ENV("DM_VK_TBUF_HASH_MAX_KB", 4096);
    return kb > 0 ? (uint64_t)kb << 10 : 0;
}

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static _Atomic uint64_t g_twrote_gen;
static _Atomic uint32_t g_tv_retire_gen;
static _Atomic uint8_t g_fmt_ok[256];   // bit 0: cached, bit 1: uniform texel supported, bit 2: storage texel supported
typedef struct { uint8_t init, ok; uint32_t max_w, max_h; } tbuf_lin_cap;
static tbuf_lin_cap g_lin_cap[256][2];   // [VkFormat][mutable], under g_mu: linear 2D sampled+transfer_dst capability for short timg copies (DM_VK_TBUF_LINEAR)
enum { NTCOPY = 64 };
typedef struct { uint64_t addr, range, wgen; VkFormat fmt; VkBufferView cv; uint64_t serial; } tcopy_ent;
static _Atomic uint64_t g_tview_serial;   // next texel buffer view serial (fetch_add + 1: never 0; a slot record's serial, so a reused handle still rewrites its slot)
static tcopy_ent g_tcopy[NTCOPY];
static _Atomic int g_ntcopy;
static uint64_t g_tc_lo, g_tc_hi;
typedef struct { uint32_t id, ver, sgen, rgen; int mode; uint8_t cls; VkBufferView v; uint64_t serial; } tbm_ent;
static tbm_ent g_tbm[256];
typedef struct { int id, mode; uint8_t dim; uint32_t ver; uint64_t fr, wgen; uint64_t ref_gen; int8_t res; uint64_t hash, head_hash; uint8_t hash_valid, skip_hash; } tpm_ent;   // hash/head_hash: the hash vka_tbuf_pending already computed this frame (refresh reuses it instead of hashing twice); skip_hash: pending decided no hash may run (dirty_inflight or dynamic cooldown)
enum { NTPEM = 512 };   // (256 collided during refresh_many batches)
static tpm_ent g_tpm[NTPEM];
static inline tpm_ent *tpm_slot(int id, uint8_t dim) { return &g_tpm[((uint32_t)id * 7u + dim) & (NTPEM - 1)]; }
// Replay-thread only, like g_tpm: g_tref_gen bumps at every timg refresh completion, so a cached
// res=1 can never outlive the copy that made it false (aliased ids re-prove pending after any
// refresh; writes bump wgen as before).
static uint64_t g_tref_gen;
static int g_tbuf_mode = 1;

static VkFormat tbuf_view_fmt(VkFormat fmt, uint8_t dim) {
    if (dim & DMSH_VK_DIM_SINT) return fmt;
    if (dim & DMSH_VK_DIM_UINT) {   // a uint slot (pool texel retype, atomic vars): R32-family floats/sints take their uint twin, the same memory bits
        switch (fmt) {
        case VK_FORMAT_R32_SFLOAT: case VK_FORMAT_R32_SINT: return VK_FORMAT_R32_UINT;
        case VK_FORMAT_R32G32_SFLOAT: case VK_FORMAT_R32G32_SINT: return VK_FORMAT_R32G32_UINT;
        case VK_FORMAT_R32G32B32A32_SFLOAT: case VK_FORMAT_R32G32B32A32_SINT: return VK_FORMAT_R32G32B32A32_UINT;
        default: return fmt;
        }
    }
    switch (fmt) {
    case VK_FORMAT_R32_UINT: case VK_FORMAT_R32_SINT: return VK_FORMAT_R32_SFLOAT;
    case VK_FORMAT_R32G32_UINT: case VK_FORMAT_R32G32_SINT: return VK_FORMAT_R32G32_SFLOAT;
    case VK_FORMAT_R32G32B32A32_UINT: case VK_FORMAT_R32G32B32A32_SINT: return VK_FORMAT_R32G32B32A32_SFLOAT;
    default: return fmt;
    }
}
static inline uint8_t tbuf_dim_cls(uint8_t dim) { return (uint8_t)(dim & (DMSH_VK_DIM_UINT | DMSH_VK_DIM_SINT)); }

static void tbuf_sparse_diag_locked(void);
void vka_tbuf_sub_begin(void) {
    g_tbuf_mode = VKA_ENV("DM_VK_TBUF", 1);
    pthread_mutex_lock(&g_mu);
    atomic_store_explicit(&g_ntcopy, 0, memory_order_release);
    g_tc_lo = g_tc_hi = 0;
    tbuf_sparse_diag_locked();
    pthread_mutex_unlock(&g_mu);
}
uint64_t vka_tbuf_wrote_gen(void) {
    return atomic_load_explicit(&g_twrote_gen, memory_order_acquire);
}
static int tbuf_fmt_ok(VkFormat fmt, int writes) {
    if ((uint32_t)fmt < 256u) {
        uint8_t c = atomic_load_explicit(&g_fmt_ok[(uint32_t)fmt], memory_order_acquire);
        if (c & 1u) return writes ? (c & 4u) != 0 : (c & 2u) != 0;
        VkFormatProperties fp; vk.vkGetPhysicalDeviceFormatProperties(V.pd, fmt, &fp);
        uint8_t nv = 1u
            | ((fp.bufferFeatures & VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT) ? 2u : 0u)
            | ((fp.bufferFeatures & VK_FORMAT_FEATURE_STORAGE_TEXEL_BUFFER_BIT) ? 4u : 0u);
        atomic_store_explicit(&g_fmt_ok[(uint32_t)fmt], nv, memory_order_release);
        return writes ? (nv & 4u) != 0 : (nv & 2u) != 0;
    }
    VkFormatProperties fp; vk.vkGetPhysicalDeviceFormatProperties(V.pd, fmt, &fp);
    VkFormatFeatureFlags need = writes ? VK_FORMAT_FEATURE_STORAGE_TEXEL_BUFFER_BIT : VK_FORMAT_FEATURE_UNIFORM_TEXEL_BUFFER_BIT;
    return (fp.bufferFeatures & need) != 0;
}

typedef struct { int id, format; uint64_t addr, bytes; uint32_t elems; vka_fmt f; } tb_t;
static int tb_of(int id, tb_t *t) {
    if (!vka_tex_id_buffer(id, &t->addr, &t->elems, &t->format) || !t->elems) return 0;
    if (!vka_fmt_of(t->format, &t->f)) return 0;   // (logged by vka_fmt_of)
    if (t->f.bc_dec || t->f.bw != 1 || t->f.bh != 1 || t->f.kind >= 3 || !t->f.bpb) { VRED_ONCE("buffer texture of NVN format %#x: not a plain colour format, not bound", t->format); return 0; }
    t->id = id; t->bytes = (uint64_t)t->elems * t->f.bpb;
    return 1;
}
static int not_placed(const tb_t *t, const char *as) {
    static _Atomic int n; if (atomic_fetch_add(&n, 1) < 8) { char seg[400]; vka_mem_describe(t->addr, seg, sizeof seg);
        VRED("buffer texture ID %d (%u elements, format %#x) at %#llx: its %llu bytes are not in placed guest memory, it is not bound as a %s (%s)", t->id, t->elems, t->format,
             (unsigned long long)t->addr, (unsigned long long)t->bytes, as, seg); }
    return 0;
}

// ---------- Texel buffer views ----------
typedef struct { VkBuffer buf; VkDeviceSize off, range; VkFormat fmt; VkBufferView v; uint64_t last, serial; } tview;
static tview g_v[NVIEW]; static int g_nv; static uint32_t g_vgen;
static int16_t g_vhead[NVIEW], g_vnext[NVIEW];   // 1-based slot indices (0 = empty)
static uint32_t view_h(VkBuffer buf, VkDeviceSize off, VkDeviceSize range, VkFormat fmt) {
    uint64_t h = (uint64_t)(uintptr_t)buf ^ (off * 0x9e3779b97f4a7c15ull) ^ (range << 16) ^ (uint64_t)(uint32_t)fmt;
    return (uint32_t)((h * 0x9e3779b97f4a7c15ull) >> 52) & (NVIEW - 1);
}
static void view_unlink(int slot) {
    uint32_t b = view_h(g_v[slot].buf, g_v[slot].off, g_v[slot].range, g_v[slot].fmt);
    for (int16_t *p = &g_vhead[b]; *p; p = &g_vnext[*p - 1]) if (*p == slot + 1) { *p = g_vnext[slot]; g_vnext[slot] = 0; return; }
}
static void view_link(int slot) {
    uint32_t b = view_h(g_v[slot].buf, g_v[slot].off, g_v[slot].range, g_v[slot].fmt);
    g_vnext[slot] = g_vhead[b]; g_vhead[b] = (int16_t)(slot + 1);
}
static void destroy_view(void *a) { vk.vkDestroyBufferView(V.dev, (VkBufferView)a, NULL); }
static void retire_view(VkBufferView v) { if (v) vka_after(vka_fence_last(), destroy_view, (void *)v); }
// DM_VK_TBUF (live; A/B): 1 (default) binds buffer textures as above, 2 leaves the storage texel buffers unbound (shaders read buffer textures but write none), 0 binds none (as before)
static int tbuf_mode(void) { return g_tbuf_mode; }
VkBufferView vka_tbuf_view_ex(int id, int writes, uint8_t dim, uint64_t *out_serial, VkFormat *out_orig_fmt, VkFormat *out_view_fmt) {
    if (out_serial) *out_serial = 0;
    if (out_orig_fmt) *out_orig_fmt = VK_FORMAT_UNDEFINED;
    if (out_view_fmt) *out_view_fmt = VK_FORMAT_UNDEFINED;
    int mode = tbuf_mode(); if (!mode || (writes && mode == 2)) return VK_NULL_HANDLE;
    uint32_t ver = 0, sgen = 0, rgen = 0; uint8_t cls = tbuf_dim_cls(dim);
    tbm_ent *bm = NULL;
    if (!writes && mode == 1 && id > 0) {
        ver = vka_tex_id_ver(id);
        sgen = atomic_load_explicit(&vka_seg_gen, memory_order_acquire);
        rgen = atomic_load_explicit(&g_tv_retire_gen, memory_order_acquire);
        bm = &g_tbm[(uint32_t)id & 255u];
        if (bm->id == (uint32_t)id && bm->ver == ver && bm->sgen == sgen && bm->rgen == rgen && bm->mode == mode && bm->cls == cls && bm->v) {
            if (out_serial) *out_serial = bm->serial;
            return bm->v;
        }
    }
    tb_t t; if (!tb_of(id, &t)) return VK_NULL_HANDLE;
    uint64_t max = V.props.limits.maxTexelBufferElements, n = t.elems < max ? t.elems : max;
    if (n < t.elems) { static _Atomic int k; if (atomic_fetch_add(&k, 1) < 4) VRED("buffer texture ID %d: %u elements, the device's texel buffers hold %llu: the rest reads as zero", id, t.elems, (unsigned long long)max); }
    VkDeviceSize range = (VkDeviceSize)n * t.f.bpb, off = 0; VkBuffer buf = VK_NULL_HANDLE;
    if (vka_addr_run(t.addr, range, &buf, &off) < range) { not_placed(&t, "texel buffer"); return VK_NULL_HANDLE; }
    VkFormat fmt = tbuf_view_fmt(t.f.vk, dim);   // (an sRGB format's raw twin: a texel buffer has no sRGB decode; integer buffers in float slots take their float twin)
    if (out_orig_fmt) *out_orig_fmt = t.f.vk;
    if (out_view_fmt) *out_view_fmt = fmt;
    if (!tbuf_fmt_ok(fmt, writes)) {
        static _Atomic int k; if (atomic_fetch_add(&k, 1) < 8)
            VRED("buffer texture ID %d: VkFormat %d is not a %s texel buffer format on this device: not bound", id, fmt, writes ? "storage" : "uniform");
        return VK_NULL_HANDLE;
    }
    VkDeviceSize al = V.props.limits.minTexelBufferOffsetAlignment;
    if (al > 1 && off % al) {
        // A view must start at a multiple of the device's alignment, which NVN does not require of a buffer texture's pool offset. A read-only one small enough to
        // snapshot is copied into aligned scratch (host visible and coherent, so no copy is recorded and this works with a render pass open); its bytes are those the
        // CPU wrote before this draw, as with the Metal tbuf_shadow. A write through a copied view could not go back to guest memory, so it stays unbound.
        if (vka_tbuf_copy(writes, range, off, (uint32_t)al)) {
            uint64_t wgen = atomic_load_explicit(&g_twrote_gen, memory_order_acquire);
            int nt = atomic_load_explicit(&g_ntcopy, memory_order_acquire);
            for (int i = 0; i < nt; i++) {
                if (g_tcopy[i].range == range && g_tcopy[i].addr == t.addr && g_tcopy[i].fmt == fmt && g_tcopy[i].wgen == wgen && g_tcopy[i].cv) {
                    if (out_serial) *out_serial = g_tcopy[i].serial;
                    return g_tcopy[i].cv;
                }
            }
            vka_span sp;
            if (vka_scratch(range, al > 16 ? al : 16, &sp) &&
                (vka_tex_gw_read(t.addr, range, sp.ptr) || vka_cpu_read(t.addr, sp.ptr, (size_t)range))) {
                VkBufferViewCreateInfo si = {VK_STRUCTURE_TYPE_BUFFER_VIEW_CREATE_INFO, .buffer = sp.buf, .format = fmt, .offset = sp.off, .range = range};
                VkBufferView cv = VK_NULL_HANDLE;
                if (!vk.vkCreateBufferView(V.dev, &si, NULL, &cv)) {
                    vka_after(vka_fence_last() + 1, destroy_view, (void *)(uintptr_t)cv);
                    pthread_mutex_lock(&g_mu);
                    int ntc = atomic_load_explicit(&g_ntcopy, memory_order_relaxed);
                    static int rr;
                    int slot = ntc < NTCOPY ? ntc : (rr++ & (NTCOPY - 1));
                    uint64_t cser = atomic_fetch_add_explicit(&g_tview_serial, 1, memory_order_relaxed) + 1;
                    g_tcopy[slot] = (tcopy_ent){t.addr, (uint64_t)range, atomic_load_explicit(&g_twrote_gen, memory_order_acquire), fmt, cv, cser};
                    if (ntc < NTCOPY) atomic_store_explicit(&g_ntcopy, ntc + 1, memory_order_release);
                    uint64_t hi = t.addr + (uint64_t)range;
                    if (!g_tc_hi || t.addr < g_tc_lo) g_tc_lo = t.addr;
                    if (hi > g_tc_hi) g_tc_hi = hi;
                    pthread_mutex_unlock(&g_mu);
                    if (out_serial) *out_serial = cser;
                    return cv;
                }
            }
        }
        static _Atomic int k; if (atomic_fetch_add(&k, 1) < 8)
            VRED("buffer texture ID %d at %#llx: offset %#llx in its segment is not a multiple of the device's texel buffer alignment %llu: not bound", id, (unsigned long long)t.addr, (unsigned long long)off, (unsigned long long)al);
        return VK_NULL_HANDLE;
    }
    if (writes) vka_tex_gw_opaque(t.addr, range);   // the shader may store into the memory: images over it are uploaded again (vka_tex.c)
    uint64_t now = vka_frame();
    pthread_mutex_lock(&g_mu);
    uint32_t gen = atomic_load(&vka_seg_gen);
    if (gen != g_vgen) {
        for (int i = 0; i < g_nv; i++) retire_view(g_v[i].v);
        g_nv = 0; memset(g_vhead, 0, sizeof g_vhead); g_vgen = gen;
        atomic_fetch_add_explicit(&g_tv_retire_gen, 1, memory_order_release);
    }
    for (int i = g_vhead[view_h(buf, off, range, fmt)]; i; i = g_vnext[i - 1]) {
        tview *tv = &g_v[i - 1];
        if (tv->buf == buf && tv->off == off && tv->range == range && tv->fmt == fmt) {
            tv->last = now; VkBufferView v = tv->v; uint64_t vser = tv->serial;
            uint32_t rg = atomic_load_explicit(&g_tv_retire_gen, memory_order_acquire);
            pthread_mutex_unlock(&g_mu);
            if (bm && v && gen == sgen) *bm = (tbm_ent){(uint32_t)id, ver, sgen, rg, mode, cls, v, vser};
            if (out_serial) *out_serial = vser;
            return v;
        }
    }
    VkBufferViewCreateInfo ci = {VK_STRUCTURE_TYPE_BUFFER_VIEW_CREATE_INFO, .buffer = buf, .format = fmt, .offset = off, .range = range};
    VkBufferView v = VK_NULL_HANDLE; VkResult r = vk.vkCreateBufferView(V.dev, &ci, NULL, &v);
    if (r) { pthread_mutex_unlock(&g_mu); static _Atomic int k; if (atomic_fetch_add(&k, 1) < 8) VRED("buffer texture ID %d: vkCreateBufferView (VkFormat %d, %llu bytes) failed (%d): not bound", id, fmt, (unsigned long long)range, r); return VK_NULL_HANDLE; }
    int slot = g_nv < NVIEW ? g_nv++ : 0;
    if (slot == 0 && g_nv == NVIEW) {
        for (int i = 1; i < NVIEW; i++) if (g_v[i].last < g_v[slot].last) slot = i;
        view_unlink(slot); retire_view(g_v[slot].v);
        atomic_fetch_add_explicit(&g_tv_retire_gen, 1, memory_order_release);
    }
    uint64_t vser = atomic_fetch_add_explicit(&g_tview_serial, 1, memory_order_relaxed) + 1;
    g_v[slot] = (tview){buf, off, range, fmt, v, now, vser};
    view_link(slot);
    static int noted; if (!noted++) VLOG("buffer textures: bound as texel buffers over guest memory (first: texture ID %d, %u elements, VkFormat %d)", id, t.elems, fmt);
    uint32_t rg = atomic_load_explicit(&g_tv_retire_gen, memory_order_acquire);
    pthread_mutex_unlock(&g_mu);
    if (bm && v && gen == sgen) *bm = (tbm_ent){(uint32_t)id, ver, sgen, rg, mode, cls, v, vser};
    if (out_serial) *out_serial = vser;
    return v;
}
VkBufferView vka_tbuf_view(int id, int writes, uint8_t dim) { return vka_tbuf_view_ex(id, writes, dim, NULL, NULL, NULL); }
// A shared 16-byte R32_UINT texel buffer view over a scratch buffer that lives as long as the device: written into a pool
// texel slot (binding 3) whose texture ID no longer has a texel use, so a pooled write names a harmless view (the pool set's
// layout carries no null-descriptor flag, so VK_NULL_HANDLE is not writable there). Made once, never destroyed (like the other
// statics); NULL if it could not be made, and the caller then leaves the slot as it is. Its own mutex: callers hold g_tmu, under
// which g_mu is never taken here.
static pthread_mutex_t g_null_mu = PTHREAD_MUTEX_INITIALIZER;
static VkBufferView g_null_tbv; static VkBuffer g_null_tbuf; static VkDeviceMemory g_null_tbmem; static int g_null_tried;
VkBufferView vka_tbuf_null_view(void) {
    pthread_mutex_lock(&g_null_mu);
    if (g_null_tried) { VkBufferView v = g_null_tbv; pthread_mutex_unlock(&g_null_mu); return v; }
    g_null_tried = 1;
    VkBufferCreateInfo bi = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = 16, .usage = VK_BUFFER_USAGE_STORAGE_TEXEL_BUFFER_BIT | VK_BUFFER_USAGE_UNIFORM_TEXEL_BUFFER_BIT, .sharingMode = VK_SHARING_MODE_EXCLUSIVE};
    VkResult r = vk.vkCreateBuffer(V.dev, &bi, NULL, &g_null_tbuf);
    int hostvis = 0;
    if (!r) {
        VkMemoryRequirements mr; vk.vkGetBufferMemoryRequirements(V.dev, g_null_tbuf, &mr);
        uint32_t ty = vka_mem_type(mr.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, 0);
        hostvis = ty != UINT32_MAX;
        if (ty == UINT32_MAX) ty = vka_mem_type(mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, 0);
        if (ty == UINT32_MAX) ty = vka_mem_type(mr.memoryTypeBits, 0, 0);
        VkMemoryAllocateInfo ai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = mr.size, .memoryTypeIndex = ty};
        r = ty == UINT32_MAX ? VK_ERROR_OUT_OF_DEVICE_MEMORY : vk.vkAllocateMemory(V.dev, &ai, NULL, &g_null_tbmem);
        if (!r) r = vk.vkBindBufferMemory(V.dev, g_null_tbuf, g_null_tbmem, 0);
        if (!r && hostvis) { void *p = NULL; if (!vk.vkMapMemory(V.dev, g_null_tbmem, 0, 16, 0, &p) && p) { memset(p, 0, 16); vk.vkUnmapMemory(V.dev, g_null_tbmem); } }
    }
    if (!r) {
        VkBufferViewCreateInfo vi = {VK_STRUCTURE_TYPE_BUFFER_VIEW_CREATE_INFO, .buffer = g_null_tbuf, .format = VK_FORMAT_R32_UINT, .offset = 0, .range = 16};
        r = vk.vkCreateBufferView(V.dev, &vi, NULL, &g_null_tbv);
    }
    if (r) {
        if (g_null_tbv) vk.vkDestroyBufferView(V.dev, g_null_tbv, NULL);
        if (g_null_tbuf) vk.vkDestroyBuffer(V.dev, g_null_tbuf, NULL);
        if (g_null_tbmem) vk.vkFreeMemory(V.dev, g_null_tbmem, NULL);
        g_null_tbv = VK_NULL_HANDLE; g_null_tbuf = VK_NULL_HANDLE; g_null_tbmem = VK_NULL_HANDLE;
    }
    VkBufferView v = g_null_tbv;
    pthread_mutex_unlock(&g_null_mu);
    return v;
}

// ---------- Images of buffer textures ----------
typedef struct { uint64_t addr, bytes, last, copied_frame, hash, last_copied, srefreshes, dirty_stamp; uint32_t elems, w, h, last_nruns; int id, format, is2d, laid, dirty, hash_ok, sparse, need_clear; VkFormat vfmt; VkImage img; VkDeviceMemory mem; VkImageView v; uint64_t serial, alloc_bytes; uint64_t head_hash, dirty_fence; uint8_t dyn_streak, dyn_cool, in_tex_pool, linear; uint64_t dyn_fr; } timg;   // head_hash/dirty_fence: the last copy's head hash and the fence its dirtying write was recorded under (vka_tbuf_hash.h skip); dyn_*: adaptive hash-backoff state (vka_tbuf_hash.h, under g_mu); in_tex_pool: 1 once bound into Set 1 binding 0 (TEX_POOL); linear: 1 if VK_IMAGE_TILING_LINEAR
static timg g_i[NIMG]; static _Atomic int g_ni, g_nsparse;
static _Atomic uint64_t g_timg_serial = 1;      // next timg serial (tagged with the top bit when made: never a vka_img serial in the bindless slot record)
static _Atomic uint64_t g_tbuf_cached_bytes;    // timg bytes live in g_i (drops at eviction enqueue, before the GPU fence: the budget loop must not over-evict)
static _Atomic uint64_t g_tbuf_live_bytes;      // timg bytes whose VkDeviceMemory is allocated (drops in destroy_img)
static _Atomic int g_tbuf_live_n;
uint64_t vka_tbuf_bytes(int *n) { if (n) *n = atomic_load_explicit(&g_tbuf_live_n, memory_order_relaxed); return atomic_load_explicit(&g_tbuf_live_bytes, memory_order_relaxed); }
static uint64_t g_tb_phys_alias, g_tb_last_fr;
static uint64_t g_tb_copied, g_tb_skip_clean, g_tb_skip_dirty, g_tb_fast_reject, g_tb_stat_fr;   // refresh/skip accounting (300-frame VLOG in vka_tbuf_pending)
static uint64_t g_tb_evicted, g_tb_dyn_cool, g_tb_recycled;   // evictions (g_mu, in tbuf_evict_locked), dynamic-cooldown bypasses, and recycle-pool hits, same accounting
// Per-reason copy triggers at vka_tbuf_pending's `return 1` exits (Batch 2 diagnostics for Batch 3,
// zero behavior change; relaxed plain increments on the same cold paths as the counters above):
// no_timg (no cached copy yet), hash_off_or_zero (!hash_ok, incl. never-laid and dirty-with-hashing-off),
// over_cap (bytes > DM_VK_TBUF_HASH_MAX_KB), dirty_inflight (dirty && done < dirty_fence),
// gw_unhashable (vka_tex_gw_hash rc==0: a pending opaque write refuses the hash),
// hash_mismatch (rc==1 && h != old_hash, plus a matched hash that lost the recheck race at the relock),
// sparse_dirty (a sparse timg's pages were CPU-written since its copy).
static uint64_t g_tb_no_timg, g_tb_hash_off, g_tb_over_cap, g_tb_dirty_inflight, g_tb_gw_unhashable, g_tb_hash_mismatch, g_tb_sparse_dirty;
static void tbuf_sparse_diag_locked(void) {
    static int on = -1; if (on < 0) on = VKA_ENV("DM_VK_VPOOL_DIAG", 0) != 0;
    if (!on || !atomic_load_explicit(&g_nsparse, memory_order_relaxed)) return;
    uint64_t fr = vka_frame();
    if (!g_tb_last_fr) { g_tb_last_fr = fr ? fr : 1; return; }
    if (fr < g_tb_last_fr + 300) return;
    g_tb_last_fr = fr;
    int ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
    for (int i = 0; i < ni; i++) if (g_i[i].sparse)
        VLOG("tbuf sparse diag (f%llu): ID %d addr=%#llx refreshes=%llu last_runs=%u mapped=%.1f/%.1f MiB phys_alias_writes=%llu",
             (unsigned long long)fr, g_i[i].id, (unsigned long long)g_i[i].addr, (unsigned long long)g_i[i].srefreshes,
             g_i[i].last_nruns, g_i[i].last_copied / 1048576.0, g_i[i].bytes / 1048576.0, (unsigned long long)g_tb_phys_alias);
    g_tb_phys_alias = 0;
}
static int16_t g_ihead[NIMG], g_inext[NIMG];   // 1-based slot indices (0 = empty)
static uint64_t g_i_lo, g_i_hi;                // address span of cached images, for fast rejection in vka_tbuf_wrote
static uint32_t img_h(uint64_t addr, uint32_t elems, int format, int is2d, VkFormat vfmt) {
    uint64_t h = addr ^ ((uint64_t)elems << 32) ^ ((uint64_t)(uint32_t)format << 1) ^ (uint64_t)(is2d != 0) ^ ((uint64_t)(uint32_t)vfmt << 17);
    return (uint32_t)((h * 0x9e3779b97f4a7c15ull) >> 52) & (NIMG - 1);
}
static void img_unlink(int slot) {
    uint32_t b = img_h(g_i[slot].addr, g_i[slot].elems, g_i[slot].format, g_i[slot].is2d, g_i[slot].vfmt);
    for (int16_t *p = &g_ihead[b]; *p; p = &g_inext[*p - 1]) if (*p == slot + 1) { *p = g_inext[slot]; g_inext[slot] = 0; return; }
}
static void img_link(int slot) {
    uint32_t b = img_h(g_i[slot].addr, g_i[slot].elems, g_i[slot].format, g_i[slot].is2d, g_i[slot].vfmt);
    g_inext[slot] = g_ihead[b]; g_ihead[b] = (int16_t)(slot + 1);
    uint64_t lo = g_i[slot].addr, hi = lo + g_i[slot].bytes;
    if (!g_i_hi || lo < g_i_lo) g_i_lo = lo;
    if (hi > g_i_hi) g_i_hi = hi;
}
// Content hashes come from vka_tex_gw_hash (vka_tex.c, vka_tbuf_hash.h mixer): streaming, any size
// under DM_VK_TBUF_HASH_MAX_KB, with a first+last-64B head hash for fast rejection. Must be called
// WITHOUT g_mu held (it takes g_tmu, and gw_add calls vka_tbuf_wrote under g_tmu).
void vka_tbuf_wrote(uint64_t addr, uint64_t n) {
    int ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
    int ntc = atomic_load_explicit(&g_ntcopy, memory_order_relaxed);
    if (!ni && !ntc) return;
    pthread_mutex_lock(&g_mu);
    int hit = 0;
    uint64_t dfence = vka_fence_last() + 1;   // the submission this write was recorded under (its fence lands at commit; +1 as elsewhere)
    if (g_i_hi && addr < g_i_hi && g_i_lo < addr + n) {
        ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
        for (int i = 0; i < ni; i++) if (addr < g_i[i].addr + g_i[i].bytes && g_i[i].addr < addr + n) { g_i[i].dirty = 1; if (dfence > g_i[i].dirty_fence) g_i[i].dirty_fence = dfence; hit = 1; }   // hash_ok stays: x->hash still describes the image's contents; the skip checks the fence (DM_VK_TBUF_HASH_DIRTY)
    }
    if (atomic_load_explicit(&g_nsparse, memory_order_relaxed)) {
        ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
        for (int i = 0; i < ni; i++) if (g_i[i].sparse && !(addr < g_i[i].addr + g_i[i].bytes && g_i[i].addr < addr + n)) {
            if (vka_vmap_overlaps_phys(addr, n, g_i[i].addr, g_i[i].addr + g_i[i].bytes)) {
                g_i[i].dirty = 1; if (dfence > g_i[i].dirty_fence) g_i[i].dirty_fence = dfence; hit = 1; g_tb_phys_alias++;
            }
        }
    }
    if (g_tc_hi && addr < g_tc_hi && g_tc_lo < addr + n) {
        ntc = atomic_load_explicit(&g_ntcopy, memory_order_relaxed);
        for (int i = 0; i < ntc; i++) if (g_tcopy[i].range && addr < g_tcopy[i].addr + g_tcopy[i].range && g_tcopy[i].addr < addr + n) { g_tcopy[i].range = 0; hit = 1; }
    }
    if (hit) atomic_fetch_add_explicit(&g_twrote_gen, 1, memory_order_release);
    pthread_mutex_unlock(&g_mu);
}
// Guest spans installed in Set 1 binding 3 (pool texel buffers, vka_tex.c write_tex), keyed by texture ID: a dispatch that
// writes through them dirties only the sampled copies over these spans (vka_tbuf_wrote_pool, from vka_draw.c), not every
// cached timg. Bounded table, ring-overwritten past 256 distinct IDs (then the overflow fallback dirties all, for
// correctness). Entries are removed by vka_tbuf_pool_untrack when the slot is cleared (vka_tex_prepare), never by segment
// generation: vka_seg_gen moves on unrelated pool frees, and these spans are long-lived. Own mutex, never nested with g_tmu
// or g_mu (the strict g_tmu/g_mu non-nesting invariant).
enum { NPOOLSPAN = 1024 };
typedef struct { int id; uint64_t addr, bytes; } poolspan;
typedef struct { uint64_t lo, hi; } ps_range;
static pthread_mutex_t g_ps_mu = PTHREAD_MUTEX_INITIALIZER;
static poolspan g_poolspans[NPOOLSPAN]; static int g_poolspans_n, g_poolspans_overflow, g_poolspans_rr;
static _Atomic int g_pool_tbuf_dirty;
static int ps_cmp(const void *a, const void *b) {
    uint64_t la = ((const ps_range *)a)->lo, lb = ((const ps_range *)b)->lo;
    return la < lb ? -1 : la > lb ? 1 : 0;
}
static int ps_merge(const poolspan *spans, int n, ps_range *out) {
    int m = 0;
    for (int i = 0; i < n; i++) {
        if (!spans[i].bytes) continue;
        uint64_t lo = spans[i].addr, hi = lo + spans[i].bytes;
        if (hi < lo) hi = ~0ull;
        out[m++] = (ps_range){lo, hi};
    }
    if (m <= 1) return m;
    qsort(out, (size_t)m, sizeof out[0], ps_cmp);
    int k = 0;
    for (int i = 1; i < m; i++) {
        if (out[i].lo <= out[k].hi) { if (out[i].hi > out[k].hi) out[k].hi = out[i].hi; }
        else out[++k] = out[i];
    }
    return k + 1;
}
static inline int ps_overlaps(const ps_range *r, int nr, uint64_t a, uint64_t b) {
    int lo = 0, hi = nr;
    while (lo < hi) {
        int mid = (lo + hi) >> 1;
        if (r[mid].hi <= a) lo = mid + 1;
        else hi = mid;
    }
    return lo < nr && r[lo].lo < b;
}
void vka_tbuf_pool_track(int id, uint64_t addr, uint64_t bytes) {
    if (!id || !addr || !bytes) return;
    pthread_mutex_lock(&g_ps_mu);
    for (int i = 0; i < g_poolspans_n; i++) if (g_poolspans[i].id == id) { g_poolspans[i].addr = addr; g_poolspans[i].bytes = bytes; pthread_mutex_unlock(&g_ps_mu); return; }
    if (g_poolspans_n < NPOOLSPAN) g_poolspans[g_poolspans_n++] = (poolspan){id, addr, bytes};
    else { g_poolspans[g_poolspans_rr & (NPOOLSPAN - 1)] = (poolspan){id, addr, bytes}; g_poolspans_rr++; g_poolspans_overflow = 1; }
    pthread_mutex_unlock(&g_ps_mu);
}
void vka_tbuf_pool_untrack(int id) {
    if (!id) return;
    pthread_mutex_lock(&g_ps_mu);
    for (int i = 0; i < g_poolspans_n; i++) if (g_poolspans[i].id == id) { g_poolspans[i] = g_poolspans[--g_poolspans_n]; break; }
    pthread_mutex_unlock(&g_ps_mu);
}
static void tbuf_wrote_pool_spans(const poolspan *spans, int n, int ovf) {
    if (!n && !ovf) return;
    int ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
    int ntc = atomic_load_explicit(&g_ntcopy, memory_order_relaxed);
    if (!ni && !ntc) return;
    ps_range merged[NPOOLSPAN]; int nm = 0;
    if (!ovf) {
        nm = ps_merge(spans, n, merged);
        if (!nm) return;
    }
    uint64_t s_lo = ovf ? 0 : merged[0].lo, s_hi = ovf ? ~0ull : merged[nm - 1].hi;
    pthread_mutex_lock(&g_mu);
    int hit = 0, pool_hit = 0;
    uint64_t dfence = vka_fence_last() + 1;
    if (g_i_hi && (ovf || (s_lo < g_i_hi && g_i_lo < s_hi))) {
        ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
        for (int i = 0; i < ni; i++) {
            timg *x = &g_i[i];
            if (!x->img) continue;
            uint64_t xa = x->addr, xe = xa + x->bytes;
            if (ovf || (xa < s_hi && s_lo < xe && ps_overlaps(merged, nm, xa, xe))) {
                x->dirty = 1;
                if (dfence > x->dirty_fence) x->dirty_fence = dfence;
                hit = 1;
                if (x->in_tex_pool && !x->sparse) pool_hit = 1;
            }
        }
    }
    if (!ovf && atomic_load_explicit(&g_nsparse, memory_order_relaxed)) {
        ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
        for (int i = 0; i < ni; i++) {
            timg *x = &g_i[i];
            if (!x->img || !x->sparse) continue;
            uint64_t xa = x->addr, xe = xa + x->bytes;
            if (xa < s_hi && s_lo < xe && ps_overlaps(merged, nm, xa, xe)) continue;
            for (int k = 0; k < nm; k++) {
                if (vka_vmap_overlaps_phys(merged[k].lo, merged[k].hi - merged[k].lo, xa, xe)) {
                    x->dirty = 1;
                    if (dfence > x->dirty_fence) x->dirty_fence = dfence;
                    hit = 1;
                    g_tb_phys_alias++;
                    break;
                }
            }
        }
    }
    if (g_tc_hi && (ovf || (s_lo < g_tc_hi && g_tc_lo < s_hi))) {
        ntc = atomic_load_explicit(&g_ntcopy, memory_order_relaxed);
        for (int i = 0; i < ntc; i++) {
            if (!g_tcopy[i].range) continue;
            uint64_t ta = g_tcopy[i].addr, te = ta + g_tcopy[i].range;
            if (ovf || (ta < s_hi && s_lo < te && ps_overlaps(merged, nm, ta, te))) { g_tcopy[i].range = 0; hit = 1; }
        }
    }
    if (hit) atomic_fetch_add_explicit(&g_twrote_gen, 1, memory_order_release);
    pthread_mutex_unlock(&g_mu);
    if (pool_hit) atomic_store_explicit(&g_pool_tbuf_dirty, 1, memory_order_release);
}
void vka_tbuf_wrote_pool(void) {
    poolspan spans[NPOOLSPAN]; int n, ovf;
    pthread_mutex_lock(&g_ps_mu);
    n = g_poolspans_n; ovf = g_poolspans_overflow;
    if (!ovf && n) memcpy(spans, g_poolspans, (size_t)n * sizeof spans[0]);
    pthread_mutex_unlock(&g_ps_mu);
    tbuf_wrote_pool_spans(spans, n, ovf);
}
void vka_tbuf_wrote_pool_words(const uint32_t *words, int nw) {
    poolspan spans[NPOOLSPAN]; int n, ovf;
    pthread_mutex_lock(&g_ps_mu);
    n = g_poolspans_n; ovf = g_poolspans_overflow;
    if (!ovf && n) memcpy(spans, g_poolspans, (size_t)n * sizeof spans[0]);
    pthread_mutex_unlock(&g_ps_mu);
    if (!n && !ovf) return;
    if (ovf || !words || nw <= 0) { tbuf_wrote_pool_spans(spans, n, ovf); return; }
    enum { HT = 2048 };
    uint16_t ht[HT];
    memset(ht, 0, sizeof ht);
    for (int i = 0; i < n; i++) {
        uint32_t slot = ((uint32_t)spans[i].id * 2654435761u) >> 21;
        while (ht[slot]) slot = (slot + 1) & (HT - 1);
        ht[slot] = (uint16_t)(i + 1);
    }
    uint8_t seen[NPOOLSPAN];
    memset(seen, 0, (size_t)n);
    poolspan matched[NPOOLSPAN]; int nm = 0;
    for (int w = 0; w < nw; w++) {
        uint32_t tid = words[w] & 0xFFFFFu;
        if (!tid) continue;
        uint32_t slot = (tid * 2654435761u) >> 21;
        while (ht[slot]) {
            int idx = ht[slot] - 1;
            if ((uint32_t)spans[idx].id == tid) {
                if (!seen[idx]) { seen[idx] = 1; matched[nm++] = spans[idx]; }
                break;
            }
            slot = (slot + 1) & (HT - 1);
        }
    }
    if (!nm) { tbuf_wrote_pool_spans(spans, n, 0); return; }   // no UBO match: sound fallback to all tracked spans
    static int nnoted;
    if (!nnoted++) VLOG("buffer textures: narrowed IMG_POOL write to %d/%d tracked span(s) via compute UBOs (DM_VK_TBUF_POOL_NARROW=0 off)", nm, n);
    tbuf_wrote_pool_spans(matched, nm, 0);
}
int vka_tbuf_pool_dirty(void) {
    return VKA_ENV("DM_VK_TBUF_POOL_SYNC", 1) && atomic_load_explicit(&g_pool_tbuf_dirty, memory_order_acquire) != 0;
}
void vka_tbuf_vmap(uint64_t addr, uint64_t n, int unmap) {
    if (!n) return;
    int ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
    if (!ni) return;
    pthread_mutex_lock(&g_mu);
    int hit = 0;
    if (g_i_hi && addr < g_i_hi && g_i_lo < addr + n) {
        ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
        uint64_t dfence = vka_fence_last() + 1;
        for (int i = 0; i < ni; i++) if (addr < g_i[i].addr + g_i[i].bytes && g_i[i].addr < addr + n) {
            g_i[i].dirty = 1; if (dfence > g_i[i].dirty_fence) g_i[i].dirty_fence = dfence;
            if (unmap) g_i[i].need_clear = 1;
            hit = 1;
        }
    }
    if (hit) atomic_fetch_add_explicit(&g_twrote_gen, 1, memory_order_release);
    pthread_mutex_unlock(&g_mu);
}
// Bounded recycle pool for fence-retired timgs (DM_VK_TBUF_RECYCLE_MB, live, default 64 MiB, 0 = off):
// avoids repeating vkCreateImage + vkAllocateMemory + vkFreeMemory on KGSL when tbufs thrash over budget.
// Leaf mutex g_rec_mu (never nests g_mu or g_tmu); entries stay counted in g_tbuf_live_bytes/n until freed.
enum { NREC = 128 };
typedef struct { uint32_t w, h; int format, is2d, laid; uint8_t linear; VkFormat vfmt; VkImage img; VkDeviceMemory mem; VkImageView v; uint64_t alloc_bytes; } trec;
static pthread_mutex_t g_rec_mu = PTHREAD_MUTEX_INITIALIZER;
static trec g_rec[NREC];
static int g_rec_n;
static uint64_t g_rec_bytes;
static void trec_free_one(const trec *e) {
    if (e->v) vk.vkDestroyImageView(V.dev, e->v, NULL);
    if (e->img) vk.vkDestroyImage(V.dev, e->img, NULL);
    if (e->mem) vk.vkFreeMemory(V.dev, e->mem, NULL);
    if (e->alloc_bytes) { atomic_fetch_sub_explicit(&g_tbuf_live_bytes, e->alloc_bytes, memory_order_relaxed); atomic_fetch_sub_explicit(&g_tbuf_live_n, 1, memory_order_relaxed); }
}
static int tbuf_recycle_drain(void) {
    trec drop[NREC]; int nd = 0;
    pthread_mutex_lock(&g_rec_mu);
    nd = g_rec_n;
    if (nd) { memcpy(drop, g_rec, (size_t)nd * sizeof drop[0]); g_rec_n = 0; g_rec_bytes = 0; }
    pthread_mutex_unlock(&g_rec_mu);
    for (int i = 0; i < nd; i++) trec_free_one(&drop[i]);
    return nd;
}
static int tbuf_recycle_pop(int format, VkFormat vfmt, int is2d, uint32_t w, uint32_t h, uint8_t linear, trec *out) {
    pthread_mutex_lock(&g_rec_mu);
    for (int i = g_rec_n - 1; i >= 0; i--) {
        if (g_rec[i].w == w && g_rec[i].h == h && g_rec[i].is2d == is2d && g_rec[i].format == format && g_rec[i].vfmt == vfmt && g_rec[i].linear == linear) {
            *out = g_rec[i];
            g_rec_bytes -= out->alloc_bytes;
            if (i < g_rec_n - 1) memmove(&g_rec[i], &g_rec[i + 1], (size_t)(g_rec_n - 1 - i) * sizeof g_rec[0]);
            g_rec_n--;
            pthread_mutex_unlock(&g_rec_mu);
            return 1;
        }
    }
    pthread_mutex_unlock(&g_rec_mu);
    return 0;
}
static void destroy_img(void *a) {
    timg *x = a;
    int cap_mb = VKA_ENV("DM_VK_TBUF_RECYCLE_MB", 64);
    uint64_t cap = cap_mb > 0 ? (uint64_t)(uint32_t)cap_mb << 20 : 0;
    if (cap && x->img && x->mem && x->v && x->alloc_bytes && x->alloc_bytes <= cap) {
        trec drop[NREC]; int nd = 0;
        pthread_mutex_lock(&g_rec_mu);
        while (g_rec_n > 0 && (g_rec_n >= NREC || g_rec_bytes + x->alloc_bytes > cap)) {
            drop[nd++] = g_rec[0];
            g_rec_bytes -= g_rec[0].alloc_bytes;
            if (g_rec_n > 1) memmove(&g_rec[0], &g_rec[1], (size_t)(g_rec_n - 1) * sizeof g_rec[0]);
            g_rec_n--;
        }
        g_rec[g_rec_n++] = (trec){x->w, x->h, x->format, x->is2d, x->laid, x->linear, x->vfmt, x->img, x->mem, x->v, x->alloc_bytes};
        g_rec_bytes += x->alloc_bytes;
        pthread_mutex_unlock(&g_rec_mu);
        for (int i = 0; i < nd; i++) trec_free_one(&drop[i]);
        free(x);
        return;
    }
    if (x->v) vk.vkDestroyImageView(V.dev, x->v, NULL);
    if (x->img) vk.vkDestroyImage(V.dev, x->img, NULL);
    if (x->mem) vk.vkFreeMemory(V.dev, x->mem, NULL);
    if (x->alloc_bytes) { atomic_fetch_sub_explicit(&g_tbuf_live_bytes, x->alloc_bytes, memory_order_relaxed); atomic_fetch_sub_explicit(&g_tbuf_live_n, 1, memory_order_relaxed); }   // (a make that failed keeps alloc_bytes 0: its counters were never added)
    free(x);
}
// Two-phase retirement (the bindless slots in vka_tex.c may still name an evicted timg's view, and only vka_tex.c may
// null them, under g_tmu, which is never held with g_mu): eviction unlinks the timg and queues a copy here; the next
// vka_tex_prepare takes the queue, nulls the slots, and only then finishes it (destroy after the next fence, +1).
static vka_tbuf_retire *g_retire; static int g_retire_n, g_retire_cap;   // (under g_mu; payload: a malloc'd timg copy)
static int tbuf_evict_locked(int slot) {   // (g_mu held): move g_i[slot] to the retire queue and clear the slot; 0 = could not (kept)
    if (g_retire_n == g_retire_cap) {
        int nc = g_retire_cap ? g_retire_cap * 2 : 16;
        vka_tbuf_retire *np = realloc(g_retire, (size_t)nc * sizeof *np);
        if (!np) return 0;   // (kept: destroying a view a bindless slot may name would be a use-after-free; leaking the slot is not an option either)
        g_retire = np; g_retire_cap = nc;
    }
    timg *c = malloc(sizeof *c); if (!c) return 0;
    *c = g_i[slot];
    img_unlink(slot);
    if (c->alloc_bytes) atomic_fetch_sub_explicit(&g_tbuf_cached_bytes, c->alloc_bytes, memory_order_relaxed);   // (the budget stops over-evicting before the fence)
    if (c->sparse) atomic_fetch_sub_explicit(&g_nsparse, 1, memory_order_relaxed);   // (vka_tbuf_wrote stops scanning for sparse physical aliases once none are left)
    g_retire[g_retire_n++] = (vka_tbuf_retire){c->v, c->serial, c};
    g_tb_evicted++;
    atomic_fetch_add_explicit(&g_twrote_gen, 1, memory_order_release);   // (both memos key on it — vka_tbuf_pending's g_tpm and stage_writes' write memo: neither may serve the retired view)
    memset(&g_i[slot], 0, sizeof g_i[slot]);
    return 1;
}
static void tbuf_span_locked(void) {   // (g_mu held): recompute g_i_lo/g_i_hi over the live entries (img_link only ever widens them)
    int ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
    uint64_t lo = 0, hi = 0;
    for (int i = 0; i < ni; i++) {
        if (!g_i[i].img) continue;
        uint64_t a = g_i[i].addr, b = a + g_i[i].bytes;
        if (!hi || a < lo) lo = a;
        if (b > hi) hi = b;
    }
    g_i_lo = lo; g_i_hi = hi;
}
static uint64_t g_pick_last[NIMG], g_pick_bytes[NIMG];   // (under g_mu: scratch arrays for vktb_pick_victim)
static int tbuf_pick_age_locked(uint64_t cur_frame, uint64_t min_age) {   // (g_mu held)
    int ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
    for (int i = 0; i < ni; i++) { g_pick_last[i] = g_i[i].last; g_pick_bytes[i] = g_i[i].alloc_bytes; }
    return vktb_pick_victim_min_age(g_pick_last, g_pick_bytes, ni, cur_frame, min_age);
}
static int tbuf_pick_locked(uint64_t cur_frame, int allow_ws) {   // (g_mu held)
    return tbuf_pick_age_locked(cur_frame, allow_ws ? 0 : (uint64_t)VKTB_MIN_AGE);
}
static void tbuf_evict_until_age_locked(uint64_t cur_frame, uint64_t min_age, uint64_t target) {   // (g_mu held)
    int evicted = 0;
    while (atomic_load_explicit(&g_tbuf_cached_bytes, memory_order_relaxed) > target) {
        int s = tbuf_pick_age_locked(cur_frame, min_age);
        if (s < 0 || !tbuf_evict_locked(s)) break;
        evicted = 1;
    }
    if (evicted) tbuf_span_locked();
}
static void tbuf_evict_until_locked(uint64_t cur_frame, int allow_ws, uint64_t target) {   // (g_mu held)
    tbuf_evict_until_age_locked(cur_frame, allow_ws ? 0 : (uint64_t)VKTB_MIN_AGE, target);
}
static uint64_t g_tbuf_mem_total; static int g_tbuf_mem_known;   // (under g_mu: MemTotal, read once)
static uint64_t tbuf_budget_locked(void) {   // (g_mu held)
    uint64_t ovr = vktb_budget_override_mb(VKA_ENV("DM_VK_TBUF_BUDGET_MB", 0));   // (live: > 0 overrides the RAM-class budget; the VKA_ENV slow path is atomic-only while nothing changed, taken here per its own contract)
    if (ovr) return ovr;
    if (!g_tbuf_mem_known) {
        g_tbuf_mem_known = 1;
        FILE *f = fopen("/proc/meminfo", "r");
        if (f) { char line[128]; while (fgets(line, sizeof line, f)) if (!strncmp(line, "MemTotal:", 9)) { g_tbuf_mem_total = strtoull(line + 9, NULL, 10) << 10; break; } fclose(f); }
    }
    return vktb_budget_bytes(g_tbuf_mem_total);
}
void vka_tbuf_prune_idle(uint64_t cur_frame, int urgent) {
    if (urgent) tbuf_recycle_drain();
    pthread_mutex_lock(&g_mu);
    uint64_t budget = tbuf_budget_locked(), hard_cap = budget * 2;
    tbuf_evict_until_locked(cur_frame, 0, urgent ? 0 : budget);   // (idle only: the working set stays, as the image cache's policy keeps it)
    if (!urgent && atomic_load_explicit(&g_tbuf_cached_bytes, memory_order_relaxed) > hard_cap)
        tbuf_evict_until_age_locked(cur_frame, 2, hard_cap);   // hard cap (2x budget): reclaim transient 2..29-frame-old copies before tbuf can OOM, keeping active working set (age <= 1)
    pthread_mutex_unlock(&g_mu);
}
int vka_tbuf_take_retired(vka_tbuf_retire **out) {
    if (!out) return 0;
    pthread_mutex_lock(&g_mu);
    *out = g_retire; int n = g_retire_n;
    g_retire = NULL; g_retire_n = g_retire_cap = 0;
    pthread_mutex_unlock(&g_mu);
    return n;
}
void vka_tbuf_finish_retired(vka_tbuf_retire *list, int n) {
    if (!list) return;
    for (int i = 0; i < n; i++) if (list[i].payload) vka_after(vka_fence_last() + 1, destroy_img, list[i].payload);   // (+1: the submission being recorded at finish time may still name the view)
    free(list);
}
// The image shapes a buffer texture can be read as: 2D (rows of ROW texels) or 1D, no array, multisample or depth compare
static int shape(uint8_t dim, int *is2d) {
    if (dim & (DMSH_VK_DIM_ARRAY | DMSH_VK_DIM_MS | DMSH_VK_DIM_DEPTH)) return 0;
    int d = dim & DMSH_VK_DIM_MASK;
    if (d == 0 || d == 1) { *is2d = d == 1; return 1; }
    return 0;
}
static timg *img_find(const tb_t *t, int is2d, VkFormat vfmt) {   // (g_mu held)
    for (int i = g_ihead[img_h(t->addr, t->elems, t->format, is2d, vfmt)]; i; i = g_inext[i - 1]) {
        timg *x = &g_i[i - 1];
        if (x->addr == t->addr && x->elems == t->elems && x->format == t->format && x->is2d == is2d && x->vfmt == vfmt) return x;
    }
    return NULL;
}
// Stamp the sampled-image copies of buffer textures ids as used at cur_frame, so the idle prune cannot take a
// copy the GPU read through the pool while its image looked idle (its stamp lags the PFB readback by frames).
// ids are resolved without g_mu (tb_of and vka_tex_id_class_rec take g_tmu, never held with g_mu; the class
// gives the pool slot's 2D shape and view format, as write_tex computes them) in bounded chunks, then stamped
// under one g_mu hold per chunk. An id with no copy (or whose copy went) is a no-op here.
void vka_tbuf_touch_recs(const vka_tbuf_touch_rec *recs, int n, uint64_t cur_frame) {
    if (!recs || n <= 0 || !cur_frame) return;
    int pool_flt = VKA_ENV("DM_VK_POOL_TBUF_FLOAT", 1) != 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < n; i++) {
        vka_fmt f;
        if (!recs[i].elems || !vka_fmt_of(recs[i].format, &f) || f.bc_dec || f.bw != 1 || f.bh != 1 || f.kind >= 3 || !f.bpb) continue;
        uint8_t dim = pool_flt ? 1u : (uint8_t)(1 | (f.kind == 2 ? DMSH_VK_DIM_SINT : f.kind == 1 ? DMSH_VK_DIM_UINT : 0));
        VkFormat vfmt = tbuf_view_fmt(f.view, dim);
        tb_t t = {.addr = recs[i].addr, .elems = recs[i].elems, .format = recs[i].format};
        timg *x = img_find(&t, 1, vfmt);
        if (x && x->last < cur_frame) x->last = cur_frame;
    }
    pthread_mutex_unlock(&g_mu);
}
void vka_tbuf_touch_ids(const int *ids, int n, uint64_t cur_frame) {
    if (!ids || n <= 0 || !cur_frame) return;
    enum { TOUCH_CHUNK = 64 };
    typedef struct { tb_t t; VkFormat vfmt; } touch_ent;
    for (int base = 0; base < n; base += TOUCH_CHUNK) {
        int cn = n - base < TOUCH_CHUNK ? n - base : TOUCH_CHUNK, ne = 0;
        touch_ent ent[TOUCH_CHUNK];
        int pool_flt = VKA_ENV("DM_VK_POOL_TBUF_FLOAT", 1) != 0;
        for (int i = 0; i < cn; i++) {
            tb_t t;
            if (!tb_of(ids[base + i], &t)) continue;
            int cls = vka_tex_id_class_rec(ids[base + i]);
            uint8_t dim = pool_flt ? 1u : (uint8_t)(1 | (cls == 2 ? DMSH_VK_DIM_SINT : cls == 1 ? DMSH_VK_DIM_UINT : 0));
            ent[ne].t = t; ent[ne].vfmt = tbuf_view_fmt(t.f.view, dim); ne++;
        }
        if (!ne) continue;
        pthread_mutex_lock(&g_mu);
        for (int i = 0; i < ne; i++) {
            timg *x = img_find(&ent[i].t, 1, ent[i].vfmt);
            if (x && x->last < cur_frame) x->last = cur_frame;
        }
        pthread_mutex_unlock(&g_mu);
    }
}
static int tbuf_linear_ok_locked(VkFormat fmt, VkFormat vfmt, uint32_t w, uint32_t h) {   // (g_mu held)
    int mut = fmt != vfmt;
    if ((uint32_t)fmt >= 256u) return 0;
    tbuf_lin_cap *c = &g_lin_cap[(uint32_t)fmt][mut];
    if (!c->init) {
        c->init = 1;
        VkFormatFeatureFlags need = VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_TRANSFER_DST_BIT;
        VkFormatProperties fp; vk.vkGetPhysicalDeviceFormatProperties(V.pd, fmt, &fp);
        int ok = (fp.linearTilingFeatures & need) == need;
        if (ok && mut) {
            VkFormatProperties vp; vk.vkGetPhysicalDeviceFormatProperties(V.pd, vfmt, &vp);
            ok = (vp.linearTilingFeatures & VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT) != 0;
        }
        if (ok) {
            VkImageFormatProperties ip;
            VkResult r = vk.vkGetPhysicalDeviceImageFormatProperties(V.pd, fmt, VK_IMAGE_TYPE_2D, VK_IMAGE_TILING_LINEAR,
                             VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT,
                             mut ? VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT : 0, &ip);
            if (r == VK_SUCCESS) { c->ok = 1; c->max_w = ip.maxExtent.width; c->max_h = ip.maxExtent.height; }
        }
    }
    return c->ok && w <= c->max_w && h <= c->max_h;
}
static timg *img_make(const tb_t *t, int is2d, VkFormat vfmt) {   // (g_mu held)
    uint32_t w, h;
    if (is2d) {
        w = t->elems < ROW ? t->elems : ROW; h = (t->elems + ROW - 1) / ROW;
        if (w > V.props.limits.maxImageDimension2D || h > V.props.limits.maxImageDimension2D) { VRED_ONCE("buffer texture of %u elements read as 2D rows of %d: larger than the device's 2D images, not bound", t->elems, ROW); return NULL; }
    } else {
        w = t->elems; h = 1;
        if (w > V.props.limits.maxImageDimension1D) { w = V.props.limits.maxImageDimension1D; VRED_ONCE("buffer texture of %u elements read as a 1D image: only its first %u (the device's 1D images)", t->elems, w); }
    }
    // Evict idle copies before allocating when the new one would pass the byte budget, and if still past
    // the 2x hard cap reclaim transient copies (age >= 2) while keeping the active working set (age <= 1).
    uint64_t cur = vka_frame() + 1, budget = tbuf_budget_locked(), hard_cap = budget * 2, est = (uint64_t)w * h * t->f.bpb;
    if (atomic_load_explicit(&g_tbuf_cached_bytes, memory_order_relaxed) + est > budget) tbuf_evict_until_locked(cur, 0, budget >= est ? budget - est : 0);
    if (atomic_load_explicit(&g_tbuf_cached_bytes, memory_order_relaxed) + est > hard_cap) tbuf_evict_until_age_locked(cur, 2, hard_cap >= est ? hard_cap - est : 0);
    int ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
    int slot = -1, fresh = 0;
    for (int i = 0; i < ni; i++) if (!g_i[i].img && !g_i[i].alloc_bytes) { slot = i; break; }   // a slot an eviction emptied
    if (slot < 0 && ni < NIMG) { slot = ni; fresh = 1; }
    if (slot < 0) {
        int v = tbuf_pick_locked(cur, 1);
        if (v < 0 || !tbuf_evict_locked(v)) return NULL;   // (no slot to take: the caller leaves it unbound this submission)
        tbuf_span_locked();
        slot = v;
    }
    int use_lin = is2d && h < 32 && VKA_ENV("DM_VK_TBUF_LINEAR", 1) && tbuf_linear_ok_locked(t->f.vk, vfmt, w, h);
    timg x = {t->addr, t->bytes, 0, 0, 0, 0, 0, 0, t->elems, w, h, 0, t->id, t->format, is2d, 0, 1, 0, 0, 0, vfmt, VK_NULL_HANDLE, VK_NULL_HANDLE, VK_NULL_HANDLE, 0, 0, 0, 0, 0, 0, 0, (uint8_t)(use_lin != 0), 0};   // (head_hash, dirty_fence, dyn_streak, dyn_cool, in_tex_pool, linear, dyn_fr)
    trec rec;
    if (tbuf_recycle_pop(t->format, vfmt, is2d, w, h, (uint8_t)(use_lin != 0), &rec)) {
        x.img = rec.img; x.mem = rec.mem; x.v = rec.v; x.laid = rec.laid; x.alloc_bytes = rec.alloc_bytes;
        x.serial = (1ULL << 63) | atomic_fetch_add_explicit(&g_timg_serial, 1, memory_order_relaxed);
        if (fresh) atomic_store_explicit(&g_ni, ni + 1, memory_order_release);
        g_i[slot] = x;
        img_link(slot);
        atomic_fetch_add_explicit(&g_tbuf_cached_bytes, rec.alloc_bytes, memory_order_relaxed);   // (g_tbuf_live_bytes/n already include recycled entries)
        g_tb_recycled++;
        return &g_i[slot];
    }
    VkImageCreateInfo ci = {VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, .flags = t->f.vk != vfmt ? VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT : 0, .imageType = is2d ? VK_IMAGE_TYPE_2D : VK_IMAGE_TYPE_1D,
                            .format = t->f.vk, .extent = {w, h, 1}, .mipLevels = 1, .arrayLayers = 1, .samples = VK_SAMPLE_COUNT_1_BIT, .tiling = use_lin ? VK_IMAGE_TILING_LINEAR : VK_IMAGE_TILING_OPTIMAL,
                            .usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_TRANSFER_DST_BIT, .sharingMode = VK_SHARING_MODE_EXCLUSIVE, .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED};
    uint64_t alloc_size = 0;
    VkResult r = vk.vkCreateImage(V.dev, &ci, NULL, &x.img);
    if (r && use_lin) { use_lin = 0; x.linear = 0; ci.tiling = VK_IMAGE_TILING_OPTIMAL; r = vk.vkCreateImage(V.dev, &ci, NULL, &x.img); }
    if (!r) {
        VkMemoryRequirements mr; vk.vkGetImageMemoryRequirements(V.dev, x.img, &mr); alloc_size = mr.size;
        uint32_t ty = vka_mem_type(mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, 0); if (ty == UINT32_MAX) ty = vka_mem_type(mr.memoryTypeBits, 0, 0);
        VkMemoryAllocateInfo ai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = mr.size, .memoryTypeIndex = ty};
        r = ty == UINT32_MAX ? VK_ERROR_OUT_OF_DEVICE_MEMORY : vk.vkAllocateMemory(V.dev, &ai, NULL, &x.mem);
        if (r == VK_ERROR_OUT_OF_DEVICE_MEMORY && ty != UINT32_MAX && tbuf_recycle_drain() > 0) r = vk.vkAllocateMemory(V.dev, &ai, NULL, &x.mem);
        if (!r) r = vk.vkBindImageMemory(V.dev, x.img, x.mem, 0);
    }
    if (!r) {
        VkImageViewCreateInfo vi = {VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, .image = x.img, .viewType = is2d ? VK_IMAGE_VIEW_TYPE_2D : VK_IMAGE_VIEW_TYPE_1D, .format = vfmt,
                                    .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
        r = vk.vkCreateImageView(V.dev, &vi, NULL, &x.v);
    }
    if (!r && use_lin) {
        static int lin_noted;
        if (!lin_noted++) VLOG("buffer textures: using VK_IMAGE_TILING_LINEAR for short 2D copies (first: %ux%u, alloc %llu B vs est %llu B; DM_VK_TBUF_LINEAR=0 off)",
                               w, h, (unsigned long long)alloc_size, (unsigned long long)est);
    }
    if (r) {
        if (r == VK_ERROR_OUT_OF_DEVICE_MEMORY) { tbuf_recycle_drain(); vka_tex_oom_need(alloc_size); tbuf_evict_until_locked(cur, 0, 0); }   // (vka_tex_oom_need is atomic only: no lock nested under g_mu; the idle copies go to the retire queue, their memory back after the slots are nulled and the fence passes)
        static _Atomic int k; if (atomic_fetch_add(&k, 1) < 8) VRED("buffer texture ID %d (%u elements, VkFormat %d): its %s image %ux%u could not be made (%d): not bound", t->id, t->elems, t->f.vk, is2d ? "2D" : "1D", w, h, r);
        if (x.v) vk.vkDestroyImageView(V.dev, x.v, NULL);   // (directly, no malloc'd copy: an OOM here must not leak the partial handles if malloc fails too; alloc_bytes is still 0, the live counters were never added)
        if (x.img) vk.vkDestroyImage(V.dev, x.img, NULL);
        if (x.mem) vk.vkFreeMemory(V.dev, x.mem, NULL);
        return NULL;
    }
    x.serial = (1ULL << 63) | atomic_fetch_add_explicit(&g_timg_serial, 1, memory_order_relaxed);
    x.alloc_bytes = alloc_size;
    if (fresh) atomic_store_explicit(&g_ni, ni + 1, memory_order_release);
    g_i[slot] = x;
    img_link(slot);
    atomic_fetch_add_explicit(&g_tbuf_cached_bytes, alloc_size, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_tbuf_live_bytes, alloc_size, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_tbuf_live_n, 1, memory_order_relaxed);
    vka_mem_grew(alloc_size);   // (its stats reads are the lock-free *_nolock atomics/plain reads and vka_tbuf_bytes: it takes neither g_mu nor g_tmu)
    return &g_i[slot];
}
static void tpm_store_ex(tpm_ent *pm, int id, uint8_t dim, int mode, uint32_t ver, uint64_t fr, uint64_t wgen, int res, uint64_t hash, uint64_t head_hash, int hash_valid, int skip_hash) {
    *pm = (tpm_ent){id, mode, dim, ver, fr, wgen, g_tref_gen, (int8_t)res, hash, head_hash, (uint8_t)(hash_valid != 0), (uint8_t)(skip_hash != 0)};
}
static void tpm_store(tpm_ent *pm, int id, uint8_t dim, int mode, uint32_t ver, uint64_t fr, uint64_t wgen, int res) {
    tpm_store_ex(pm, id, dim, mode, ver, fr, wgen, res, 0, 0, 0, 0);
}
// The memo entry refresh may reuse this frame: same id/dim/mode/ver/frame/write/ref generations and a
// pending-1 verdict. (Read on the replay thread only, like the memo itself; g_tref_gen has not moved since.)
static const tpm_ent *tpm_reuse(int id, uint8_t dim, int mode, uint32_t ver, uint64_t fr, uint64_t wgen) {
    const tpm_ent *pm = tpm_slot(id, dim);
    return pm->id == id && pm->dim == dim && pm->mode == mode && pm->ver == ver && pm->fr == fr && pm->wgen == wgen && pm->ref_gen == g_tref_gen && pm->res == 1 ? pm : NULL;
}
// A cached copy's dirtying write is still in flight (its fence has not landed): hashing its guest bytes now
// may read pre-write RAM, and the copy below would store a hash that does not describe the image, so refresh
// skips the hash then (the post-lock guard in refresh/refresh_many discards a hash the same way, kept).
static int tbuf_dirty_inflight(const tb_t *t, int is2d, VkFormat vfmt) {
    pthread_mutex_lock(&g_mu);
    timg *x = img_find(t, is2d, vfmt);
    int r = x && x->dirty && vka_done() < x->dirty_fence;
    pthread_mutex_unlock(&g_mu);
    return r;
}
// Persist one dyn-decide step's decremented cooldown (vka_tbuf_hash.h), re-found under g_mu: it may have
// been evicted across unlock, in which case there is nothing to persist (a fresh copy starts at 0).
static void tbuf_dyn_tick_persist(const tb_t *t, int is2d, VkFormat vfmt, uint8_t cool, uint64_t last_fr) {
    pthread_mutex_lock(&g_mu);
    timg *x = img_find(t, is2d, vfmt);
    if (x) { x->dyn_cool = cool; x->dyn_fr = last_fr; }
    pthread_mutex_unlock(&g_mu);
}
// One changed hash check: bump the streak (saturating) and, at the trigger, arm the cooldown. Returns 1
// when a cooldown was armed (the memo then stores skip_hash with no reusable hash).
static int tbuf_dyn_mismatch(const tb_t *t, int is2d, VkFormat vfmt, int adapt_on, uint64_t fr) {
    if (!vktb_dyn_eligible(t->bytes, adapt_on)) return 0;
    pthread_mutex_lock(&g_mu);
    timg *x = img_find(t, is2d, vfmt);
    int enter = 0;
    if (x) {
        x->dyn_streak = vktb_dyn_streak_add(x->dyn_streak);
        if (x->dyn_streak >= VKTB_DYN_STREAK_TRIG) { x->dyn_cool = vktb_dyn_cooldown(x->dyn_streak); x->dyn_fr = fr; enter = 1; }
    }
    pthread_mutex_unlock(&g_mu);
    return enter;
}
int vka_tbuf_pending(int id, uint8_t dim) {
    if (!vka_tex_id_is_buffer(id)) return 0;
    int mode = tbuf_mode();
    if (!mode) return 0;
    uint32_t ver = vka_tex_id_ver(id);
    uint64_t fr = vka_frame() + 1, wgen = atomic_load_explicit(&g_twrote_gen, memory_order_acquire);   // (+1: never 0, so frame 0 copies are distinguished from uncopied)
    if (fr >= g_tb_stat_fr + 300) {   // the refresh/skip accounting, every 300 frames
        g_tb_stat_fr = fr;
        if (g_tb_copied | g_tb_skip_clean | g_tb_skip_dirty | g_tb_fast_reject | g_tb_no_timg | g_tb_hash_off | g_tb_over_cap | g_tb_dirty_inflight | g_tb_gw_unhashable | g_tb_hash_mismatch | g_tb_sparse_dirty | g_tb_evicted | g_tb_dyn_cool | g_tb_recycled) VLOG("tbuf refreshes: %llu copied, %llu skipped (clean %llu, dirty %llu, fast-reject %llu; DM_VK_TBUF_HASH_MAX_KB/DM_VK_TBUF_HASH_DIRTY/DM_VK_TBUF_BATCH) [copy reasons: no_timg %llu, hash_off_or_zero %llu, over_cap %llu, dirty_inflight %llu, gw_unhashable %llu, hash_mismatch %llu, sparse_dirty %llu, evicted %llu, recycled %llu, dyn_cool %llu]", (unsigned long long)g_tb_copied, (unsigned long long)(g_tb_skip_clean + g_tb_skip_dirty), (unsigned long long)g_tb_skip_clean, (unsigned long long)g_tb_skip_dirty, (unsigned long long)g_tb_fast_reject, (unsigned long long)g_tb_no_timg, (unsigned long long)g_tb_hash_off, (unsigned long long)g_tb_over_cap, (unsigned long long)g_tb_dirty_inflight, (unsigned long long)g_tb_gw_unhashable, (unsigned long long)g_tb_hash_mismatch, (unsigned long long)g_tb_sparse_dirty, (unsigned long long)g_tb_evicted, (unsigned long long)g_tb_recycled, (unsigned long long)g_tb_dyn_cool);
        g_tb_copied = g_tb_skip_clean = g_tb_skip_dirty = g_tb_fast_reject = 0;
        g_tb_no_timg = g_tb_hash_off = g_tb_over_cap = g_tb_dirty_inflight = g_tb_gw_unhashable = g_tb_hash_mismatch = g_tb_sparse_dirty = 0;
        g_tb_evicted = g_tb_dyn_cool = g_tb_recycled = 0;
    }
    tpm_ent *pm = tpm_slot(id, dim);
    if (pm->id == id && pm->dim == dim && pm->mode == mode && pm->ver == ver && pm->fr == fr && pm->wgen == wgen && pm->ref_gen == g_tref_gen) return pm->res;
    tb_t t; int is2d;
    if (!shape(dim, &is2d) || !tb_of(id, &t)) return 0;
    VkFormat vfmt = tbuf_view_fmt(t.f.view, dim);
    pthread_mutex_lock(&g_mu);
    timg *x = img_find(&t, is2d, vfmt);
    if (!x) { g_tb_no_timg++; tpm_store(pm, id, dim, mode, ver, fr, wgen, 1); pthread_mutex_unlock(&g_mu); return 1; }
    if ((x->copied_frame == fr || (x->sparse && x->copied_frame)) && !x->dirty) {
        if (x->sparse && x->copied_frame != fr) {
            uint64_t dnow = nvn_dirty_now(), dstamp = x->dirty_stamp;
            if (dstamp && dnow != dstamp) {
                pthread_mutex_unlock(&g_mu);
                if (vka_vmap_any_dirty(t.addr, t.addr + t.bytes, dstamp)) { g_tb_sparse_dirty++; tpm_store(pm, id, dim, mode, ver, fr, wgen, 1); return 1; }
                pthread_mutex_lock(&g_mu);
                x = img_find(&t, is2d, vfmt);
                if (!x || x->dirty) { g_tb_sparse_dirty++; tpm_store(pm, id, dim, mode, ver, fr, wgen, 1); pthread_mutex_unlock(&g_mu); return 1; }   // became dirty (or vanished) across the recheck: counted with sparse_dirty
                if (x->dirty_stamp == dstamp) x->dirty_stamp = dnow;
            }
            x->copied_frame = fr;
        }
        x->last = fr;   // (a hit is a use: stage_writes may serve its write memo and skip vka_tbuf_image_view, which also stamps last — without this an active sparse copy looks idle to the prune)
        pthread_mutex_unlock(&g_mu);
        tpm_store(pm, id, dim, mode, ver, fr, wgen, 0);
        return 0;
    }
    // Skip the per-frame GPU copy (and any render-pass break it forces) when the bytes provably match the
    // copy in the image: clean expiry by hash equality, and — DM_VK_TBUF_HASH_DIRTY — a dirty copy whose
    // write has landed (vktb_can_skip_refresh's fence rule; the hash itself refuses pending opaques).
    int t_dirty = x->dirty, t_laid = x->laid, t_hok = x->hash_ok;
    uint64_t dfr = x->dirty_fence, old_hash = x->hash, old_head = x->head_hash;
    uint8_t t_dyn_cool = x->dyn_cool; uint64_t t_dyn_fr = x->dyn_fr;
    pthread_mutex_unlock(&g_mu);
    int dyn_adapt = VKA_ENV("DM_VK_TBUF_HASH_ADAPT", 1) != 0;
    if (vktb_dyn_eligible(t.bytes, dyn_adapt)) {
        uint8_t dcool = t_dyn_cool; uint64_t dlast = t_dyn_fr;
        int dyn_dec = vktb_dyn_decide(t.bytes, dyn_adapt, &dcool, &dlast, fr);
        if (dyn_dec != VKTB_DYN_HASH) {   // cooling (skip this frame's hash) or the probe frame (refresh re-baselines)
            tbuf_dyn_tick_persist(&t, is2d, vfmt, dcool, dlast);
            g_tb_dyn_cool++;
            tpm_store_ex(pm, id, dim, mode, ver, fr, wgen, 1, 0, 0, 0, dyn_dec == VKTB_DYN_SKIP_HASH);
            return 1;
        }
    }
    uint64_t hcap = tbuf_hash_max(), done = vka_done();   // one fence snapshot for the gate and its reason counter below
    uint64_t pend_hash = 0, pend_head = 0; int pend_valid = 0, pend_skip = 0;   // for the memo below: refresh reuses a hash computed here instead of hashing twice (unless a dynamic cooldown starts, or none ran / it was refused)
    if (vktb_can_skip_refresh(t_dirty, dfr, done, t_laid, t_hok, t.bytes, hcap, VKA_ENV("DM_VK_TBUF_HASH_DIRTY", 1) != 0)) {
        uint64_t h = 0, hh = 0;
        int rc = vka_tex_gw_hash(t.addr, t.bytes, &h, &hh, old_head, t.bytes > 4096);
        if (rc < 0) {   // head mismatch proves the bytes changed: a dynamic-buffer mismatch (no full hash to reuse)
            g_tb_fast_reject++;
            if (tbuf_dyn_mismatch(&t, is2d, vfmt, dyn_adapt, fr)) pend_skip = 1;
        }
        else if (rc == 1 && h == old_hash) {
            pend_hash = h; pend_head = hh; pend_valid = 1;   // (kept for the memo if the recheck below loses its race; refresh then reuses this hash — its memo key still carries this frame's wgen, so a write that raced us invalidates it there)
            pthread_mutex_lock(&g_mu);
            x = img_find(&t, is2d, vfmt);
            if (x && x->laid && x->hash_ok && x->hash == old_hash && atomic_load_explicit(&g_twrote_gen, memory_order_acquire) == wgen && (!x->dirty || vka_done() >= x->dirty_fence)) {
                if (x->dirty) g_tb_skip_dirty++; else g_tb_skip_clean++;
                x->dirty = 0; x->copied_frame = fr; x->last = fr;
                x->dyn_streak = 0; x->dyn_cool = 0;   // unchanged bytes end any dynamic streak (hash match)
                pthread_mutex_unlock(&g_mu);
                tpm_store(pm, id, dim, mode, ver, fr, wgen, 0);
                return 0;
            }
            pthread_mutex_unlock(&g_mu);
            g_tb_hash_mismatch++;   // the hash matched but the recheck raced a write/eviction: counted here (the copy trigger is the moved state, not the bytes; not a dynamic mismatch — the bytes matched)
        }
        else if (rc == 0) g_tb_gw_unhashable++;
        else {   // rc == 1 && h != old_hash: bytes changed somewhere past the head
            g_tb_hash_mismatch++;
            pend_hash = h; pend_head = hh; pend_valid = 1;
            if (tbuf_dyn_mismatch(&t, is2d, vfmt, dyn_adapt, fr)) { pend_skip = 1; pend_valid = 0; }   // entering cooldown: refresh must not reuse (it must not hash either — see skip_hash)
        }
    } else if (t_dirty && done < dfr) { g_tb_dirty_inflight++; pend_skip = 1; }   // in flight: no hash here, and none in refresh either (it would read pre-write RAM and be discarded there)
    else if (t.bytes > hcap) g_tb_over_cap++;
    else g_tb_hash_off++;   // !hash_ok or !laid (never laid implies no stored hash), or dirty with DM_VK_TBUF_HASH_DIRTY=0
    tpm_store_ex(pm, id, dim, mode, ver, fr, wgen, 1, pend_hash, pend_head, pend_valid, pend_skip);   // memoize pending-1: make_images' real run re-checks immediately (same draw, no refresh in between) and hits this without re-hashing; any refresh bumps g_tref_gen, any write bumps wgen
    return 1;
}
// Reusable 64-byte-aligned device-local staging buffer for unaligned vkCmdCopyBufferToImage buffer-texture copies
// (DM_VK_TBUF_ALIGN64, default 1): UE4's FGlobalDynamicReadBuffer sub-allocates ~1 MiB Niagara buffers at 8/16/32-byte
// offsets inside a slab, which Turnip Adreno 650 corrupts on 16384-wide 2D copies. Staging through a 1D vkCmdCopyBuffer
// (offset 0, 100% aligned) fixes the blit with one bounded <= 4 MiB allocation (safe on 8 GB RAM).
typedef struct { VkBuffer buf; VkDeviceMemory mem; } tbuf_align_retire;
static void destroy_align_buf(void *a) {
    tbuf_align_retire *r = a;
    if (r->buf) vk.vkDestroyBuffer(V.dev, r->buf, NULL);
    if (r->mem) vk.vkFreeMemory(V.dev, r->mem, NULL);
    free(r);
}
static VkBuffer g_align_buf;
static VkDeviceMemory g_align_mem;
static uint64_t g_align_cap;
static VkBuffer tbuf_align_ensure_locked(uint64_t need) {   // (g_mu held)
    if (need <= g_align_cap && g_align_buf) return g_align_buf;
    if (need > VKA_TBUF_B2I_ALIGN_MAX) return VK_NULL_HANDLE;
    uint64_t sz = g_align_cap ? g_align_cap : (1u << 20);
    while (sz < need) sz <<= 1;
    if (sz > VKA_TBUF_B2I_ALIGN_MAX) sz = VKA_TBUF_B2I_ALIGN_MAX;
    VkBufferCreateInfo bi = {VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = sz,
                             .usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT,
                             .sharingMode = VK_SHARING_MODE_EXCLUSIVE};
    VkBuffer nb = VK_NULL_HANDLE; VkDeviceMemory nm = VK_NULL_HANDLE;
    VkResult r = vk.vkCreateBuffer(V.dev, &bi, NULL, &nb);
    if (!r) {
        VkMemoryRequirements mr; vk.vkGetBufferMemoryRequirements(V.dev, nb, &mr);
        uint32_t ty = vka_mem_type(mr.memoryTypeBits, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, 0);
        if (ty == UINT32_MAX) ty = vka_mem_type(mr.memoryTypeBits, 0, 0);
        VkMemoryAllocateInfo ai = {VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = mr.size, .memoryTypeIndex = ty};
        r = ty == UINT32_MAX ? VK_ERROR_OUT_OF_DEVICE_MEMORY : vk.vkAllocateMemory(V.dev, &ai, NULL, &nm);
        if (!r) r = vk.vkBindBufferMemory(V.dev, nb, nm, 0);
    }
    if (r) {
        if (nb) vk.vkDestroyBuffer(V.dev, nb, NULL);
        if (nm) vk.vkFreeMemory(V.dev, nm, NULL);
        return VK_NULL_HANDLE;
    }
    if (g_align_buf || g_align_mem) {
        tbuf_align_retire *old = malloc(sizeof *old);
        if (old) { *old = (tbuf_align_retire){g_align_buf, g_align_mem}; vka_after(vka_fence_last() + 1, destroy_align_buf, old); }
        else { if (g_align_buf) vk.vkDestroyBuffer(V.dev, g_align_buf, NULL); if (g_align_mem) vk.vkFreeMemory(V.dev, g_align_mem, NULL); }
    }
    g_align_buf = nb; g_align_mem = nm; g_align_cap = sz;
    return g_align_buf;
}
static void tbuf_emit_b2i_locked(VkCommandBuffer cb, int id, VkBuffer buf, VkDeviceSize off, uint64_t bytes, const timg *x, const tb_t *t, int is2d) {   // (g_mu held)
    VkBuffer src_buf = buf;
    VkDeviceSize src_off = off;
    if (VKA_ENV("DM_VK_TBUF_ALIGN64", 1) && vka_tbuf_b2i_align(bytes, (uint64_t)off, (uint64_t)V.props.limits.optimalBufferCopyOffsetAlignment)) {
        VkBuffer ab = tbuf_align_ensure_locked(bytes);
        if (ab) {
            VkMemoryBarrier pre = {VK_STRUCTURE_TYPE_MEMORY_BARRIER, .srcAccessMask = VK_ACCESS_TRANSFER_READ_BIT, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT};
            vk.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 1, &pre, 0, NULL, 0, NULL);
            VkBufferCopy bc = {off, 0, bytes};
            vk.vkCmdCopyBuffer(cb, buf, ab, 1, &bc);
            VkMemoryBarrier mid = {VK_STRUCTURE_TYPE_MEMORY_BARRIER, .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT};
            vk.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 1, &mid, 0, NULL, 0, NULL);
            src_buf = ab; src_off = 0;
            static int anoted;
            if (!anoted++) VLOG("buffer textures: unaligned 2D/1D copy staged to 64-byte aligned buffer (first: texture ID %d, off %#llx, %llu bytes; DM_VK_TBUF_ALIGN64=0 off)",
                                id, (unsigned long long)off, (unsigned long long)bytes);
        }
    }
    VkBufferImageCopy rg[2]; uint32_t nr = 0;
    if (is2d) {
        uint32_t full = t->elems / ROW, rem = t->elems % ROW;
        if (full) rg[nr++] = (VkBufferImageCopy){src_off, ROW, full, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {ROW, full, 1}};
        if (rem) rg[nr++] = (VkBufferImageCopy){src_off + (VkDeviceSize)full * ROW * t->f.bpb, rem, 1, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, (int32_t)full, 0}, {rem, 1, 1}};
    } else rg[nr++] = (VkBufferImageCopy){src_off, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, 0, 0}, {x->w, 1, 1}};
    vk.vkCmdCopyBufferToImage(cb, src_buf, x->img, VK_IMAGE_LAYOUT_GENERAL, nr, rg);
}
void vka_tbuf_refresh(int id, uint8_t dim, VkCommandBuffer cb) {
    tb_t t; int is2d;
    if (!cb || !tb_of(id, &t)) return;
    if (!shape(dim, &is2d)) { VRED_ONCE("buffer texture ID %d read as an image of shape %#x (not 1D or 2D): not bound", id, dim); return; }
    VkFormat vfmt = tbuf_view_fmt(t.f.view, dim);
    uint64_t h = 0, hh = 0, hmax = tbuf_hash_max();
    int hok = 0;
    const tpm_ent *pm = tpm_reuse(id, dim, tbuf_mode(), vka_tex_id_ver(id), vka_frame() + 1, atomic_load_explicit(&g_twrote_gen, memory_order_acquire));
    if (pm && pm->skip_hash) hok = 0;   // pending already decided: no hash this frame (dirty in flight, or dynamic cooldown) — hashing again would be discarded by the guard below anyway
    else if (pm && pm->hash_valid && t.bytes <= hmax) { h = pm->hash; hh = pm->head_hash; hok = 1; }   // pending hashed these bytes moments ago: reuse it, no second full hash
    else if (t.bytes <= hmax && !tbuf_dirty_inflight(&t, is2d, vfmt)) hok = vka_tex_gw_hash(t.addr, t.bytes, &h, &hh, 0, 0) == 1;   // 0 when over the cap, hashing is off, a dirty write is in flight, or a pending opaque write prevents hashing (the copy below still reads the landed bytes)
    pthread_mutex_lock(&g_mu);
    timg *x = img_find(&t, is2d, vfmt); if (!x) x = img_make(&t, is2d, vfmt);
    uint64_t fr = vka_frame() + 1;   // (+1: never 0)
    if (!x || (x->copied_frame == fr && !x->dirty)) { pthread_mutex_unlock(&g_mu); return; }
    if (x->dirty && vka_done() < x->dirty_fence) { hok = 0; h = 0; hh = 0; }   // DM_VK_TBUF_HASH_DIRTY safety: binding-3 pool writes (vka_tbuf_wrote_pool) create no gw entry, so the CPU hash above may have read pre-write RAM while the GPU write is in flight — never store a hash that does not describe the image (the copy itself still reads the landed bytes)
    int cpu_inc = 0; uint64_t old_stamp = 0;
    if (x->sparse && x->copied_frame && !x->dirty) {
        uint64_t dnow = nvn_dirty_now();
        if (x->dirty_stamp && dnow == x->dirty_stamp) { x->copied_frame = fr; pthread_mutex_unlock(&g_mu); return; }
        cpu_inc = x->dirty_stamp != 0;
        old_stamp = x->dirty_stamp;
    }
    uint64_t n = is2d ? t.elems : x->w, bytes = n * t.f.bpb;
    VkBuffer buf = VK_NULL_HANDLE; VkDeviceSize off = 0;
    if (vka_addr_run(t.addr, bytes, &buf, &off) == bytes) {
        if (off % t.f.bpb) {
            pthread_mutex_unlock(&g_mu); static _Atomic int k; if (atomic_fetch_add(&k, 1) < 8)
                VRED("buffer texture ID %d at %#llx: offset %#llx in its segment is not a multiple of its texel size (%u): not copied into its image", id, (unsigned long long)t.addr, (unsigned long long)off, t.f.bpb);
            return;
        }
        vka_barrier(cb);   // the work recorded before (stores into the memory) before the copy reads it
        if (!x->laid) {
            VkImageMemoryBarrier b = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .srcAccessMask = 0, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
                                      .newLayout = VK_IMAGE_LAYOUT_GENERAL, .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .image = x->img,
                                      .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
            vk.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b);
            x->laid = 1;
        }
        tbuf_emit_b2i_locked(cb, id, buf, off, bytes, x, &t, is2d);
        vka_barrier(cb);   // the copy before the reads
        x->copied_frame = fr; x->dirty = 0; x->need_clear = 0; x->last = fr; x->hash = h; x->head_hash = hh; x->hash_ok = hok; g_tb_copied++; g_tref_gen++;   // any cached pending-1 memo is stale now
        static int noted; if (!noted++) VLOG("buffer textures: read as %s images, copied from guest memory on the GPU at their first use in a frame and after GPU writes (first: texture ID %d, %u elements, VkFormat %d)",
                                             is2d ? "2D (16384-texel rows)" : "1D", id, t.elems, t.f.vk);
        pthread_mutex_unlock(&g_mu);
        return;
    }
    // Multi-run path for fragmented / sparse virtual-pool buffer textures: copy every mapped run in [t.addr, t.addr + bytes)
    // (or only CPU-dirty runs when refreshing an already-copied sparse timg after CPU streaming writes into already-mapped pages)
    uint64_t end = t.addr + bytes, rlo = 0, rlen = 0, paddr = 0;
    if (!vka_addr_next_phys(t.addr, end, &rlo, &rlen, &buf, &off, &paddr)) {
        pthread_mutex_unlock(&g_mu); not_placed(&t, "sampled image"); return;
    }
    if (!x->sparse) { x->sparse = 1; atomic_fetch_add_explicit(&g_nsparse, 1, memory_order_relaxed); }
    x->id = id;
    uint64_t new_stamp = nvn_dirty_now();
    int did_bar = 0;
    if (!x->laid) {
        vka_barrier(cb); did_bar = 1;
        VkImageMemoryBarrier b = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .srcAccessMask = 0, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
                                  .newLayout = VK_IMAGE_LAYOUT_GENERAL, .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .image = x->img,
                                  .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
        vk.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b);
        x->laid = 1;
        x->need_clear = 1;
        cpu_inc = 0;
    }
    if (x->need_clear) {
        if (!did_bar) { vka_barrier(cb); did_bar = 1; }
        VkClearColorValue zero = {{0}};
        VkImageSubresourceRange sr = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
        vk.vkCmdClearColorImage(cb, x->img, VK_IMAGE_LAYOUT_GENERAL, &zero, 1, &sr);
        VkImageMemoryBarrier cb2 = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
                                    .oldLayout = VK_IMAGE_LAYOUT_GENERAL, .newLayout = VK_IMAGE_LAYOUT_GENERAL, .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
                                    .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .image = x->img, .subresourceRange = sr};
        vk.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &cb2);
        x->need_clear = 0;
        cpu_inc = 0;
    }
    typedef struct { uint64_t addr, len; } pr_span;
    pr_span pr_stk[64]; pr_span *pr = pr_stk; uint32_t npr = 0, cpr = 64;
    uint32_t bpb = t.f.bpb, nruns = 0; uint64_t copied = 0;
    for (uint64_t cur = rlo; cur < end && vka_addr_next_phys(cur, end, &rlo, &rlen, &buf, &off, &paddr); ) {
        cur = rlo + rlen;
        if (cpu_inc && paddr && !nvn_dirty_since((const void *)(uintptr_t)paddr, (size_t)rlen, old_stamp)) continue;
        uint64_t pr_a = paddr, pr_n = rlen;
        uint64_t rel0 = rlo - t.addr;
        uint64_t adj = (bpb - (rel0 % bpb)) % bpb;
        if (adj >= rlen) continue;
        rel0 += adj; off += adj; rlen -= adj;
        rlen -= (rlen % bpb);
        if (!rlen || (off % bpb)) continue;
        if (!did_bar) { vka_barrier(cb); did_bar = 1; }
        uint32_t t0 = (uint32_t)(rel0 / bpb), cnt = (uint32_t)(rlen / bpb);
        VkBufferImageCopy rg[3]; uint32_t nr = 0;
        if (is2d) {
            uint32_t col0 = t0 % ROW;
            if (col0) {
                uint32_t row0 = t0 / ROW, take = ROW - col0;
                if (take > cnt) take = cnt;
                rg[nr++] = (VkBufferImageCopy){off, take, 1, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {(int32_t)col0, (int32_t)row0, 0}, {take, 1, 1}};
                off += (VkDeviceSize)take * bpb; t0 += take; cnt -= take;
            }
            if (cnt >= ROW) {
                uint32_t full = cnt / ROW, row = t0 / ROW;
                rg[nr++] = (VkBufferImageCopy){off, ROW, full, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, (int32_t)row, 0}, {ROW, full, 1}};
                off += (VkDeviceSize)full * ROW * bpb; t0 += full * ROW; cnt -= full * ROW;
            }
            if (cnt) {
                uint32_t row = t0 / ROW;
                rg[nr++] = (VkBufferImageCopy){off, cnt, 1, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {0, (int32_t)row, 0}, {cnt, 1, 1}};
            }
        } else {
            rg[nr++] = (VkBufferImageCopy){off, 0, 0, {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1}, {(int32_t)t0, 0, 0}, {cnt, 1, 1}};
        }
        if (nr) {
            vk.vkCmdCopyBufferToImage(cb, buf, x->img, VK_IMAGE_LAYOUT_GENERAL, nr, rg); nruns++; copied += rlen;
            if (pr_a && pr_n) {
                if (npr == cpr) {
                    uint32_t nc = cpr * 2;
                    pr_span *np = pr == pr_stk ? malloc(nc * sizeof *np) : realloc(pr, nc * sizeof *np);
                    if (np) { if (pr == pr_stk) memcpy(np, pr_stk, npr * sizeof *np); pr = np; cpr = nc; }
                }
                if (npr < cpr) pr[npr++] = (pr_span){pr_a, pr_n};
            }
        }
    }
    if (did_bar) vka_barrier(cb);   // all copies before shader reads
    x->copied_frame = fr; x->dirty = 0; x->last = fr; x->hash = 0; x->head_hash = 0; x->hash_ok = 0; x->dirty_stamp = new_stamp;   // sparse copies carry no content hash (their dirty stamp is the proof)
    if (nruns) { x->last_nruns = nruns; x->last_copied = copied; x->srefreshes++; g_tb_copied++; g_tref_gen++; }
    static int snoted; if (nruns && !snoted++) VLOG("buffer textures: sparse/fragmented virtual-pool copy (%s image; first: texture ID %d, %u runs, %.1f / %.1f MiB mapped)",
                                                    is2d ? "2D" : "1D", id, nruns, copied / 1048576.0, bytes / 1048576.0);
    pthread_mutex_unlock(&g_mu);
    // Write-protect the copied backing physical runs outside g_mu so future CPU streaming writes into already-mapped pages are caught via nvn_dirty_since
    for (uint32_t k = 0; k < npr; k++) nvn_dirty_protect((const void *)(uintptr_t)pr[k].addr, (size_t)pr[k].len);
    if (pr != pr_stk) free(pr);
}
// DM_VK_TBUF_BATCH (live, default 1): refresh several buffer textures with one pre-barrier and one
// post-barrier instead of two full barriers per copy (the copies are independent images; the barriers
// only order them against the work before and the reads after). Contiguous single-run timgs batch;
// sparse/multi-run ones and every degenerate case fall back to vka_tbuf_refresh one by one.
void vka_tbuf_refresh_many(const int *ids, const uint8_t *dims, int n, VkCommandBuffer cb) {
    if (!cb || n <= 0) return;
    if (!VKA_ENV("DM_VK_TBUF_BATCH", 1) || n == 1 || n > 64) { for (int i = 0; i < n; i++) vka_tbuf_refresh(ids[i], dims[i], cb); return; }
    typedef struct { int id; uint8_t dim; tb_t t; int is2d; VkFormat vfmt; uint64_t h, hh; int hok; timg *x; uint64_t bytes; VkBuffer buf; VkDeviceSize off; } rment;
    rment ent[64];
    int fb_ids[64];
    uint8_t fb_dims[64];
    int ne = 0, nfb = 0;
    const int pmode = tbuf_mode();   // the memo snapshot comes from this pre-lock loop: no copy has bumped g_tref_gen yet, so pending's hashes are still reusable here
    const uint64_t pfr = vka_frame() + 1, pwgen = atomic_load_explicit(&g_twrote_gen, memory_order_acquire), phmax = tbuf_hash_max();
    for (int i = 0; i < n; i++) {
        int id = ids[i];
        uint8_t dim = dims[i];
        int dup = 0;
        for (int j = 0; j < ne; j++) if (ent[j].id == id && ent[j].dim == dim) { dup = 1; break; }
        if (dup) continue;
        rment *e = &ent[ne];
        memset(e, 0, sizeof *e);
        e->id = id;
        e->dim = dim;
        if (!shape(dim, &e->is2d) || !tb_of(id, &e->t)) continue;   // refresh would refuse it too (logged there for shape)
        e->vfmt = tbuf_view_fmt(e->t.f.view, dim);
        const tpm_ent *pm = tpm_reuse(id, dim, pmode, vka_tex_id_ver(id), pfr, pwgen);
        if (pm && pm->skip_hash) e->hok = 0;   // pending decided: no hash this frame (dirty in flight, or dynamic cooldown)
        else if (pm && pm->hash_valid && e->t.bytes <= phmax) { e->h = pm->hash; e->hh = pm->head_hash; e->hok = 1; }   // pending's hash of these bytes, reused: no second full hash
        else if (e->t.bytes <= phmax && !tbuf_dirty_inflight(&e->t, e->is2d, e->vfmt)) e->hok = vka_tex_gw_hash(e->t.addr, e->t.bytes, &e->h, &e->hh, 0, 0) == 1;
        ne++;
    }
    uint64_t fr = vka_frame() + 1;
    int ncontig = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < ne; i++) {
        rment *e = &ent[i];
        timg *x = img_find(&e->t, e->is2d, e->vfmt);
        if (!x) x = img_make(&e->t, e->is2d, e->vfmt);
        if (!x || (x->copied_frame == fr && !x->dirty)) continue;   // made/being-made elsewhere, or already current this frame
        uint64_t bytes = (e->is2d ? e->t.elems : x->w) * e->t.f.bpb;
        VkBuffer buf;
        VkDeviceSize off = 0;
        if (x->sparse || vka_addr_run(e->t.addr, bytes, &buf, &off) != bytes || (e->t.f.bpb && off % e->t.f.bpb)) { fb_ids[nfb] = e->id; fb_dims[nfb] = e->dim; nfb++; continue; }
        e->x = x;
        e->bytes = bytes;
        e->buf = buf;
        e->off = off;
        ncontig++;
    }
    if (ncontig < 2) {   // nothing to batch: refresh the collected set one by one (fallbacks are a subset of ent[])
        pthread_mutex_unlock(&g_mu);
        for (int i = 0; i < ne; i++) vka_tbuf_refresh(ent[i].id, ent[i].dim, cb);
        return;
    }
    vka_barrier(cb);   // the work recorded before (stores into the memory) before the copies read it
    for (int i = 0; i < ne; i++) {
        rment *e = &ent[i];
        if (!e->x) continue;
        timg *x = img_find(&e->t, e->is2d, e->vfmt);
        if (x != e->x || (x->copied_frame == fr && !x->dirty)) {   // evicted/reused or refreshed meanwhile: the single path re-finds it
            fb_ids[nfb] = e->id; fb_dims[nfb] = e->dim; nfb++;
            continue;
        }
        if (!x->laid) {
            VkImageMemoryBarrier b = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .srcAccessMask = 0, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
                                      .newLayout = VK_IMAGE_LAYOUT_GENERAL, .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .image = x->img,
                                      .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
            vk.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b);
            x->laid = 1;
        }
        tbuf_emit_b2i_locked(cb, e->id, e->buf, e->off, e->bytes, x, &e->t, e->is2d);
        if (x->dirty && vka_done() < x->dirty_fence) { e->hok = 0; e->h = 0; e->hh = 0; }   // same in-flight guard as vka_tbuf_refresh: never store a hash that does not describe the image
        x->copied_frame = fr; x->dirty = 0; x->need_clear = 0; x->last = fr; x->hash = e->h; x->head_hash = e->hh; x->hash_ok = e->hok;
        g_tb_copied++; g_tref_gen++;
    }
    vka_barrier(cb);   // the copies before the reads
    pthread_mutex_unlock(&g_mu);
    for (int i = 0; i < nfb; i++) vka_tbuf_refresh(fb_ids[i], fb_dims[i], cb);
}
// DM_VK_TBUF_POOL_SYNC (live, default 1): refresh dirty sampled buffer-texture copies (timg) overlapping
// Set 1 binding 3 (IMG_POOL) writable spans before a subsequent shader reads them through Set 1 binding 0
// (TEX_POOL) in the same submission (e.g. UE4 Niagara 4-pass RadixSort chaining IMG_POOL writes -> TEX_POOL reads).
void vka_tbuf_refresh_pool_dirty(VkCommandBuffer cb) {
    if (!cb || !VKA_ENV("DM_VK_TBUF_POOL_SYNC", 1)) return;
    if (!atomic_exchange_explicit(&g_pool_tbuf_dirty, 0, memory_order_acq_rel)) return;
    poolspan spans[NPOOLSPAN]; int nsp, ovf;
    pthread_mutex_lock(&g_ps_mu);
    nsp = g_poolspans_n; ovf = g_poolspans_overflow;
    if (!ovf && nsp) memcpy(spans, g_poolspans, (size_t)nsp * sizeof spans[0]);
    pthread_mutex_unlock(&g_ps_mu);
    if (!nsp && !ovf) return;
    ps_range merged[NPOOLSPAN]; int nm = 0;
    if (!ovf) {
        nm = ps_merge(spans, nsp, merged);
        if (!nm) return;
    }
    uint64_t s_lo = ovf ? 0 : merged[0].lo, s_hi = ovf ? ~0ull : merged[nm - 1].hi;
    uint64_t fr = vka_frame() + 1;
    int did = 0;
    pthread_mutex_lock(&g_mu);
    int ni = atomic_load_explicit(&g_ni, memory_order_relaxed);
    for (int i = 0; i < ni; i++) {
        timg *x = &g_i[i];
        if (!x->img || !x->dirty || !x->in_tex_pool || x->sparse) continue;
        int hit = ovf || (x->addr < s_hi && s_lo < x->addr + x->bytes && ps_overlaps(merged, nm, x->addr, x->addr + x->bytes));
        if (!hit) continue;
        vka_fmt f; if (!vka_fmt_of(x->format, &f) || !f.bpb) continue;
        uint64_t n = x->is2d ? x->elems : x->w, bytes = n * f.bpb;
        VkBuffer buf = VK_NULL_HANDLE; VkDeviceSize off = 0;
        if (!bytes || vka_addr_run(x->addr, bytes, &buf, &off) != bytes || (off % f.bpb)) continue;
        if (!did) vka_barrier(cb);   // wait for preceding IMG_POOL shader writes before reading guest memory
        if (!x->laid) {
            VkImageMemoryBarrier b = {VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .srcAccessMask = 0, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
                                      .newLayout = VK_IMAGE_LAYOUT_GENERAL, .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .image = x->img,
                                      .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
            vk.vkCmdPipelineBarrier(cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b);
            x->laid = 1;
        }
        tb_t t = {.id = x->id, .format = x->format, .addr = x->addr, .bytes = bytes, .elems = x->elems, .f = f};
        tbuf_emit_b2i_locked(cb, x->id, buf, off, bytes, x, &t, x->is2d);
        x->copied_frame = fr; x->dirty = 0; x->need_clear = 0; x->last = fr;
        x->hash = 0; x->head_hash = 0; x->hash_ok = 0;   // GPU write is in flight: never stamp a CPU hash
        g_tb_copied++; g_tref_gen++;
        did++;
    }
    if (did) {
        vka_barrier(cb);   // make refreshed TEX_POOL copies visible to subsequent shader reads
        static int pnoted;
        if (!pnoted++) VLOG("buffer textures: refreshed %d dirty TEX_POOL buffer copy(ies) after IMG_POOL write (DM_VK_TBUF_POOL_SYNC=0 off)", did);
    }
    pthread_mutex_unlock(&g_mu);
}
VkImageView vka_tbuf_image_view_ex(int id, uint8_t dim, uint64_t *serial_out) {
    if (serial_out) *serial_out = 0;
    tb_t t; int is2d;
    if (!shape(dim, &is2d) || !tb_of(id, &t)) return VK_NULL_HANDLE;
    VkFormat vfmt = tbuf_view_fmt(t.f.view, dim);
    pthread_mutex_lock(&g_mu);
    timg *x = img_find(&t, is2d, vfmt); VkImageView v = VK_NULL_HANDLE;
    if (x && x->copied_frame) { x->last = vka_frame() + 1; v = x->v; if (serial_out) { *serial_out = x->serial; x->in_tex_pool = 1; } }
    pthread_mutex_unlock(&g_mu);
    return v;
}
VkImageView vka_tbuf_image_view(int id, uint8_t dim) { return vka_tbuf_image_view_ex(id, dim, NULL); }
// DM_VK_TEX_PEEK (vka_draw.c): the cached sampled-image state of buffer texture id read as shape dim, so a peek line can say
// whether its image was ever refreshed, by which path (sparse marks the multi-run copy; the contiguous copy leaves
// last_nruns/last_copied at 0), and whether the whole range is one run in its segment now.
void vka_tbuf_peek_info(int id, uint8_t dim, char *buf, size_t n) {
    tb_t t; int is2d;
    if (!tb_of(id, &t)) { snprintf(buf, n, "timg: not a buffer texture"); return; }
    if (!shape(dim, &is2d)) { snprintf(buf, n, "timg: shape %#x is not 1D/2D", dim); return; }
    VkFormat vfmt = tbuf_view_fmt(t.f.view, dim);
    VkBuffer rb = VK_NULL_HANDLE; VkDeviceSize roff = 0;
    int run_eq = vka_addr_run(t.addr, t.bytes, &rb, &roff) == t.bytes;
    pthread_mutex_lock(&g_mu);
    timg *x = img_find(&t, is2d, vfmt);
    if (!x) snprintf(buf, n, "timg none (addr %#llx elems %u fmt %#x bytes %llu vfmt %d 2d %d run_eq_bytes %d)", (unsigned long long)t.addr, t.elems, t.format,
                      (unsigned long long)t.bytes, (int)vfmt, is2d, run_eq);
    else snprintf(buf, n, "timg sparse %d copied_frame %llu dirty %d laid %d hash_ok %d %ux%u vfmt %d last_nruns %u last_copied %llu/bytes %llu run_eq_bytes %d",
                  x->sparse, (unsigned long long)x->copied_frame, x->dirty, x->laid, x->hash_ok, x->w, x->h, (int)x->vfmt, x->last_nruns,
                  (unsigned long long)x->last_copied, (unsigned long long)t.bytes, run_eq);
    pthread_mutex_unlock(&g_mu);
}
