package dev.nxnative.android;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * NSP/XCI package-tree reader. A plain NCA is still read exactly as before;
 * an ordinary retail NCA3 is additionally opened through a decrypting view
 * backed by the same Nup.Source. Application-patch NCAs are opened over the
 * matching base Program RomFS through the BKTR relocation/subsection tables.
 * The TOC is synthetic, but file extents keep a small read plan, so ExeFS,
 * RomFS and control files are decrypted on demand rather than unpacked into
 * temporary storage.
 */
final class Nsp {
    private Nsp() {}

    static final class Built {
        byte[] toc;
        List<Nup.Pkg> packages = new ArrayList<>();
        List<FilePlan> files = new ArrayList<>();
        BaseData baseData;
        long dirs, fileCount, poolOff, poolSize;
    }

    /** One file in a PFS0 or HFS0. off is relative to view; view is null only for Xci's raw entries before build normalises them. */
    static final class Ent {
        String name;
        long off, size;
        View view;
    }

    /** The source view used while parsing and later by a synthetic NUP read plan. */
    interface View {
        long size();
        void read(Nup.Source source, long off, byte[] out, int at, int n) throws IOException;
        default boolean encrypted() { return false; }
    }

    /** A view of the original container at an absolute source offset. */
    static final class RawView implements View {
        final long base, length;
        RawView(long base, long length) { this.base = base; this.length = length; }
        @Override public long size() { return length; }
        @Override public void read(Nup.Source source, long off, byte[] out, int at, int n) throws IOException {
            bounds(off, n, length, "raw source");
            source.read(base + off, out, at, n);
        }
    }

    /** A section view. Its parent is normally the raw container view. */
    static final class SectionView implements View {
        final View parent;
        final long base, length, physicalBase;
        final int crypt;
        final boolean encryptedHeader;
        final byte[] key, sectionCtr;

        SectionView(View parent, long base, long length, long physicalBase, int crypt, boolean encryptedHeader, byte[] key, byte[] sectionCtr) {
            this.parent = parent; this.base = base; this.length = length; this.physicalBase = physicalBase;
            this.crypt = crypt; this.encryptedHeader = encryptedHeader;
            this.key = key == null ? null : key.clone();
            this.sectionCtr = sectionCtr == null ? null : sectionCtr.clone();
        }

        @Override public long size() { return length; }
        @Override public boolean encrypted() { return encryptedHeader || crypt != NcaCrypto.NONE || parent.encrypted(); }

        @Override public void read(Nup.Source source, long off, byte[] out, int at, int n) throws IOException {
            bounds(off, n, length, "NCA section");
            if (n == 0) return;
            if (crypt == NcaCrypto.NONE) {
                parent.read(source, base + off, out, at, n);
                return;
            }
            if (crypt == NcaCrypto.BKTR)
                throw new NcaCrypto.Failure(Nsp.BASE_REQUIRED, "BKTR/patch relocation sections must be opened with their matching base RomFS");
            if (crypt == NcaCrypto.CTR) {
                byte[] raw = new byte[n];
                parent.read(source, base + off, raw, 0, n);
                byte[] plain = NcaCrypto.ctr(key, sectionCtr, physicalBase + off, raw);
                System.arraycopy(plain, 0, out, at, n);
                return;
            }
            if (crypt != NcaCrypto.XTS)
                throw new NcaCrypto.Failure(Nsp.CRYPTO_UNSUPPORTED, "NCA section encryption type " + crypt + " is not supported");
            long first = off & ~(NcaCrypto.SECTOR - 1L);
            long end = (off + n + NcaCrypto.SECTOR - 1L) & ~(NcaCrypto.SECTOR - 1L);
            if (end > length) end = length;
            long take = end - first;
            if (take <= 0 || (take % NcaCrypto.SECTOR) != 0) throw new IOException("NCA XTS range is not sector aligned");
            if (take > Integer.MAX_VALUE) throw new IOException("NCA XTS read is too large");
            byte[] raw = new byte[(int) take];
            parent.read(source, base + first, raw, 0, raw.length);
            byte[] plain = NcaCrypto.xtsDecrypt(key, raw, first / NcaCrypto.SECTOR);
            System.arraycopy(plain, (int) (off - first), out, at, n);
        }
    }

    /** The plan for one synthetic NUP file record. */
    static final class FilePlan {
        final View view; final long off, size;
        FilePlan(View view, long off, long size) { this.view = view; this.off = off; this.size = size; }
        boolean encrypted() { return view.encrypted(); }
        void read(Nup.Source source, long at, byte[] out, int outAt, int n) throws IOException {
            bounds(at, n, size, "NCA file");
            view.read(source, off + at, out, outAt, n);
        }
    }

    /** The base Program RomFS section retained for a later application patch. */
    static final class BaseData {
        final View section;
        final long fsOff, fsSize, titleId;
        BaseData(View section, long fsOff, long fsSize, long titleId) {
            this.section = section; this.fsOff = fsOff; this.fsSize = fsSize; this.titleId = titleId;
        }
    }

    /** A base section that can read from its own container when the patch lives in another NSP. */
    static final class BaseSpec {
        final Nup owner;
        final BaseData data;
        BaseSpec(Nup owner, BaseData data) { this.owner = owner; this.data = data; }
        BaseSpec(Nup owner, View section, long fsOff, long fsSize, long titleId) {
            this.owner = owner; this.data = new BaseData(section, fsOff, fsSize, titleId);
        }
        long size() { return data.section.size(); }
        void read(Nup.Source patchSource, long sectionOffset, byte[] out, int at, int n) throws IOException {
            need(sectionOffset >= data.fsOff && n >= 0 && sectionOffset <= data.fsOff + data.fsSize
                            && n <= data.fsOff + data.fsSize - sectionOffset,
                    "BKTR base source range is outside the selected base RomFS section");
            // BaseData.section is the decrypted whole-NCA-section view, not
            // an already-offset level-6 view. BKTR address_source is likewise
            // section-relative, so the IVFC offset is retained here rather
            // than subtracted; the bounds above keep the read in the base's
            // level-6 RomFS image.
            if (owner == null) {
                data.section.read(patchSource, sectionOffset, out, at, n);
            } else {
                try (Nup.Source baseSource = Nup.source(owner.file)) {
                    data.section.read(baseSource, sectionOffset, out, at, n);
                }
            }
        }
    }

    private static final class Sec {
        View view, raw, ordinary;
        long fsOff, fsSize, physicalBase;
        byte[] key, sectionCtr;
        int crypt;
        boolean romfs, pfs;
    }

    private static final class Nca {
        int contentType;
        long titleId;
        final List<Sec> sections = new ArrayList<>();
    }

    private static final class Reloc {
        final long virt, phys;
        final boolean patch;
        Reloc(long virt, long phys, boolean patch) { this.virt = virt; this.phys = phys; this.patch = patch; }
    }

    private static final class Subsection {
        final long phys;
        final int generation;
        Subsection(long phys, int generation) { this.phys = phys; this.generation = generation; }
    }

    /**
     * BKTR's two bucket trees.  The bucket headers have their own bounds; the
     * NCA section may contain padding or newer authenticated data after them,
     * so parsing never assumes either table ends at the next header or at the
     * end of the media section.
     */
    private static final class BktrTables {
        final long virtualSize;
        final List<Reloc> relocations;
        final List<Subsection> subsections;
        final long physicalSentinel;

        BktrTables(long virtualSize, List<Reloc> relocations, List<Subsection> subsections, long physicalSentinel) {
            this.virtualSize = virtualSize; this.relocations = relocations; this.subsections = subsections;
            this.physicalSentinel = physicalSentinel;
        }
    }

    /** The virtual section which combines a BKTR patch with the selected base section. */
    private static final class BktrView implements View {
        final View patchRaw;
        final BaseSpec base;
        final BktrTables tables;
        final long patchPhysicalBase;
        final byte[] key, sectionCtr;

        BktrView(View patchRaw, BaseSpec base, BktrTables tables, long patchPhysicalBase, byte[] key, byte[] sectionCtr) {
            this.patchRaw = patchRaw; this.base = base; this.tables = tables; this.patchPhysicalBase = patchPhysicalBase;
            this.key = key == null ? null : key.clone(); this.sectionCtr = sectionCtr == null ? null : sectionCtr.clone();
        }

        @Override public long size() { return tables.virtualSize; }
        @Override public boolean encrypted() { return key != null || patchRaw.encrypted() || base != null && base.data.section.encrypted(); }

        @Override public void read(Nup.Source source, long off, byte[] out, int at, int n) throws IOException {
            bounds(off, n, size(), "BKTR virtual section");
            int done = 0;
            while (done < n) {
                long virt = off + done;
                int ri = floorRelocation(tables.relocations, virt);
                Reloc r = tables.relocations.get(ri);
                long nextVirt = ri + 1 < tables.relocations.size() ? tables.relocations.get(ri + 1).virt : tables.virtualSize;
                need(nextVirt > virt, "BKTR relocation has an empty virtual range");
                int take = (int) Math.min((long) (n - done), nextVirt - virt);
                long phys = r.phys + (virt - r.virt);
                if (!r.patch) {
                    need(base != null, "BKTR data refers to the base game, but no matching base RomFS was supplied");
                    // Relocation address_source is relative to the NCA
                    // section. BaseSpec keeps the selected base as a whole
                    // section view, so its IVFC level-6 offset remains part
                    // of this address (a level-6-only view would subtract it
                    // before reading).
                    long baseEnd = base.data.fsOff + base.data.fsSize;
                    need(phys >= base.data.fsOff && phys <= baseEnd && take <= baseEnd - phys,
                            "BKTR base source range is outside the selected base RomFS section");
                    base.read(source, phys, out, at + done, take);
                } else {
                    need(phys >= 0 && phys < tables.physicalSentinel,
                            "BKTR patch source range reaches the relocation metadata");
                    int si = floorSubsection(tables.subsections, phys);
                    Subsection s = tables.subsections.get(si);
                    long nextPhys = si + 1 < tables.subsections.size() ? tables.subsections.get(si + 1).phys : tables.physicalSentinel;
                    need(nextPhys > phys, "BKTR subsection has an empty physical range");
                    take = (int) Math.min((long) take, nextPhys - phys);
                    readPatch(source, phys, s.generation, out, at + done, take);
                }
                done += take;
            }
        }

        private void readPatch(Nup.Source source, long phys, int generation, byte[] out, int at, int n) throws IOException {
            need(phys >= 0 && phys <= patchRaw.size() && n <= patchRaw.size() - phys, "BKTR patch source range is outside the update section");
            if (key == null) {
                patchRaw.read(source, phys, out, at, n);
                return;
            }
            long aligned = phys & ~0x0fL;
            int skip = (int) (phys - aligned);
            byte[] raw = new byte[skip + n];
            patchRaw.read(source, aligned, raw, 0, raw.length);
            byte[] plain = NcaCrypto.bktrCtr(key, sectionCtr, generation, patchPhysicalBase + aligned, raw);
            System.arraycopy(plain, skip, out, at, n);
        }

        private static int floorRelocation(List<Reloc> es, long value) throws IOException {
            int low = 0, high = es.size() - 1, found = -1;
            while (low <= high) {
                int mid = (low + high) >>> 1;
                if (es.get(mid).virt <= value) { found = mid; low = mid + 1; }
                else high = mid - 1;
            }
            if (found < 0) throw new IOException("BKTR virtual offset 0x" + Long.toHexString(value) + " has no relocation entry");
            return found;
        }

        private static int floorSubsection(List<Subsection> es, long value) throws IOException {
            int low = 0, high = es.size() - 1, found = -1;
            while (low <= high) {
                int mid = (low + high) >>> 1;
                if (es.get(mid).phys <= value) { found = mid; low = mid + 1; }
                else high = mid - 1;
            }
            if (found < 0) throw new IOException("BKTR physical offset 0x" + Long.toHexString(value) + " has no subsection entry");
            return found;
        }
    }

    private static final class Kid {
        final boolean file; final int id; final byte[] name;
        Kid(boolean file, int id, byte[] name) { this.file = file; this.id = id; this.name = name; }
    }

    private static final class B {
        final List<long[]> dirs = new ArrayList<>();    // name offset, name length, first child slot, child count
        final List<long[]> files = new ArrayList<>();   // name offset, name length, size, placeholder extent offset
        final List<Long> kids = new ArrayList<>();
        final List<FilePlan> plans = new ArrayList<>();
        final java.io.ByteArrayOutputStream pool = new java.io.ByteArrayOutputStream();
        long name(byte[] n) { long at = pool.size(); pool.write(n, 0, n.length); return at; }
        int file(byte[] name, View view, long off, long size) {
            int i = files.size();
            files.add(new long[] {this.name(name), name.length, size, 0});
            plans.add(new FilePlan(view, off, size));
            return i;
        }
    }

    private static final long FILE = 1L << 40;

    private static void need(boolean ok, String what) throws IOException { if (!ok) throw new IOException(what); }
    private static void bounds(long off, long n, long size, String what) throws IOException {
        need(off >= 0 && n >= 0 && off <= size && n <= size - off, what + ": read outside its bounds");
    }

    /**
     * An NSP this app cannot use, with a player-facing sentence in plain and a
     * technical detail in the IOException message.
     */
    static class Refused extends IOException {
        private static final long serialVersionUID = 1L;
        final String plain;
        Refused(String plain, String detail) { super(detail); this.plain = plain; }
        Refused(String plain, String detail, Throwable cause) { super(detail, cause); this.plain = plain; }
    }

    static final String ENCRYPTED = "This container contains encrypted retail NCAs. Import your own prod.keys in Settings › Switch keys, then open the container again.";
    static final String CRYPTO_UNSUPPORTED = NcaCrypto.CRYPTO_UNSUPPORTED;
    static final String KEYS_MISSING = SwitchKeys.KEYS_MISSING;
    static final String KEYS_WRONG = SwitchKeys.KEYS_WRONG;
    static final String NOT_NSP = "This file is not an NSP (it has no NSP header), although its name ends in .nsp. It may be another kind of file, or a download that did not finish.";
    static final String CUT_OFF = "This NSP is incomplete or damaged (the file ends too early or its tables are wrong). Copy or download it again, and check the file's size.";
    static final String DLC_ONLY = "This NSP holds only DLC, no game. Add the game's own NSP (or .nup); the DLC is found beside it when they are in the same folder.";
    static final String NOT_PACKAGE = "This is not an NSP Box package: it has no content metadata. Only a complete game snapshot or DLC package is read.";
    static final String PATCH = "This NSP is an update patch, not a complete game. Select its matching base game first so the app can apply the BKTR RomFS delta.";
    static final String BASE_REQUIRED = "This update needs its matching base game. Pick the base game first, then choose this update NSP.";
    static final String CONTROL = "This encrypted container's control NCA could not be read. Import the matching prod.keys and title key, or use a dump with decrypted control content.";

    private static byte[] rd(View r, Nup.Source source, long off, long n, String what) throws IOException {
        need(off >= 0 && n >= 0 && off <= r.size() && n <= r.size() - off && n < Integer.MAX_VALUE - 16, what + ": a read outside the file");
        byte[] b = new byte[(int) n];
        r.read(source, off, b, 0, b.length);
        return b;
    }

    private static long u32(byte[] b, int o) { return Nup.u32(b, o); }
    private static long u64(byte[] b, int o) { return Nup.u64(b, o); }

    /** The entries of a PFS0 view. Offsets are relative to that view. */
    private static List<Ent> pfs(View r, Nup.Source source, long base, long size, String what) throws IOException {
        need(size >= 0x10, what + ": not a PFS0");
        byte[] h = rd(r, source, base, 0x10, what);
        if (!(h[0] == 'P' && h[1] == 'F' && h[2] == 'S' && h[3] == '0') && r.encrypted())
            throw new Refused(KEYS_WRONG, what + ": prod.keys did not decrypt a PFS0 section");
        need(h[0] == 'P' && h[1] == 'F' && h[2] == 'S' && h[3] == '0', what + ": not a PFS0");
        long n = u32(h, 4), ss = u32(h, 8);
        need(n <= (1 << 20) && 0x10 + 0x18 * n + ss <= size, what + ": the PFS0 header is cut off");
        byte[] t = rd(r, source, base + 0x10, 0x18 * n + ss, what);
        long data = base + 0x10 + 0x18 * n + ss;
        List<Ent> out = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            long off = u64(t, 0x18 * i), sz = u64(t, 0x18 * i + 8), no = u32(t, 0x18 * i + 16);
            need(no < ss && off <= size - (data - base) && sz <= size - (data - base) - off, what + ": entry " + i + " is outside the PFS0");
            int s = (int) (0x18 * n + no), e = s;
            while (e < t.length && t[e] != 0) e++;
            String name = new String(t, s, e - s, StandardCharsets.UTF_8);
            need(!name.isEmpty() && name.indexOf('/') < 0 && name.indexOf('\0') < 0, what + ": entry " + i + " has a bad name");
            Ent en = new Ent(); en.name = name; en.off = data + off; en.size = sz; en.view = r; out.add(en);
        }
        return out;
    }

    private static BktrTables parseBktr(View ordinary, Nup.Source source, long sectionSize,
                                         long relocationOffset, long relocationSize,
                                         long subsectionOffset, long subsectionSize,
                                         byte[] sectionCtr, String name) throws IOException {
        final long bucketSize = 0x4000L;
        need(relocationOffset >= 0 && relocationSize >= bucketSize && relocationOffset <= sectionSize
                        && relocationSize <= sectionSize - relocationOffset,
                name + ": BKTR relocation table is outside the section");
        need(subsectionOffset >= 0 && subsectionSize >= bucketSize && subsectionOffset <= sectionSize
                        && subsectionSize <= sectionSize - subsectionOffset,
                name + ": BKTR subsection table is outside the section");

        byte[] rh = rd(ordinary, source, relocationOffset, bucketSize, name + ": BKTR relocation block");
        long relocationBuckets = u32(rh, 4), virtualSize = u64(rh, 8);
        need(relocationBuckets > 0 && relocationBuckets <= 0x7fe && virtualSize > 0,
                name + ": BKTR relocation bucket count or virtual size is invalid");
        long relocationNeed = bucketSize + bucketSize * relocationBuckets;
        need(relocationNeed >= bucketSize && relocationNeed <= relocationSize,
                name + ": BKTR relocation buckets exceed their table");
        List<Reloc> relocations = new ArrayList<>();
        long previousBucket = -1;
        for (int i = 0; i < (int) relocationBuckets; i++) {
            long bucketVirtual = u64(rh, 0x10 + 8 * i);
            need(bucketVirtual >= 0 && bucketVirtual >= previousBucket && bucketVirtual < virtualSize,
                    name + ": BKTR relocation bucket offsets are not ordered");
            previousBucket = bucketVirtual;
            byte[] bucket = rd(ordinary, source, relocationOffset + bucketSize * (i + 1), bucketSize,
                    name + ": BKTR relocation bucket " + i);
            long count = u32(bucket, 4);
            need(count <= (bucketSize - 0x10) / 0x14,
                    name + ": BKTR relocation bucket " + i + " has too many entries");
            long last = -1;
            for (int j = 0; j < (int) count; j++) {
                int at = 0x10 + 0x14 * j;
                long virt = u64(bucket, at), phys = u64(bucket, at + 8);
                need(virt < virtualSize && virt > last,
                        name + ": BKTR relocation entries are not ordered");
                long selector = u32(bucket, at + 0x10);
                need(selector == 0 || selector == 1,
                        name + ": BKTR relocation entry has an invalid source selector");
                relocations.add(new Reloc(virt, phys, selector != 0));
                last = virt;
            }
        }
        relocations.sort((a, b) -> Long.compare(a.virt, b.virt));
        need(!relocations.isEmpty() && relocations.get(0).virt == 0,
                name + ": BKTR relocation table does not cover virtual offset zero");
        for (int i = 1; i < relocations.size(); i++)
            need(relocations.get(i - 1).virt < relocations.get(i).virt,
                    name + ": BKTR relocation entries overlap");

        byte[] sh = rd(ordinary, source, subsectionOffset, bucketSize, name + ": BKTR subsection block");
        long subsectionBuckets = u32(sh, 4);
        need(subsectionBuckets > 0 && subsectionBuckets <= 0x7fe,
                name + ": BKTR subsection bucket count is invalid");
        long subsectionNeed = bucketSize + bucketSize * subsectionBuckets;
        need(subsectionNeed >= bucketSize && subsectionNeed <= subsectionSize,
                name + ": BKTR subsection buckets exceed their table");
        List<Subsection> subsections = new ArrayList<>();
        long previousPhysicalBucket = -1;
        for (int i = 0; i < (int) subsectionBuckets; i++) {
            long bucketPhysical = u64(sh, 0x10 + 8 * i);
            need(bucketPhysical >= 0 && bucketPhysical >= previousPhysicalBucket && bucketPhysical <= sectionSize,
                    name + ": BKTR subsection bucket offsets are not ordered");
            previousPhysicalBucket = bucketPhysical;
            byte[] bucket = rd(ordinary, source, subsectionOffset + bucketSize * (i + 1), bucketSize,
                    name + ": BKTR subsection bucket " + i);
            long count = u32(bucket, 4);
            need(count <= (bucketSize - 0x10) / 0x10,
                    name + ": BKTR subsection bucket " + i + " has too many entries");
            long last = -1;
            for (int j = 0; j < (int) count; j++) {
                int at = 0x10 + 0x10 * j;
                long phys = u64(bucket, at);
                need(phys >= 0 && phys <= sectionSize && phys > last,
                        name + ": BKTR subsection entries are not ordered");
                subsections.add(new Subsection(phys, (int) u32(bucket, at + 0x0c)));
                last = phys;
            }
        }
        subsections.sort((a, b) -> Long.compare(a.phys, b.phys));
        // The patch image ends where the relocation table begins.  The last
        // sentinel is intentionally independent of subsection_header.total_size:
        // that field describes the physical image, not the table's location,
        // and newer NCAs do not keep those values in a fixed relationship.
        long physicalSentinel = relocationOffset;
        need(physicalSentinel > 0 && physicalSentinel <= sectionSize,
                name + ": BKTR patch image has no valid end");
        for (int i = 1; i < subsections.size(); i++)
            need(subsections.get(i - 1).phys < subsections.get(i).phys,
                    name + ": BKTR subsection entries overlap");
        if (subsections.isEmpty() || subsections.get(subsections.size() - 1).phys < physicalSentinel) {
            int generation = sectionCtr == null || sectionCtr.length < 4
                    ? 0 : (sectionCtr[0] & 0xff) | (sectionCtr[1] & 0xff) << 8
                    | (sectionCtr[2] & 0xff) << 16 | (sectionCtr[3] & 0xff) << 24;
            subsections.add(new Subsection(physicalSentinel, generation));
        } else {
            need(subsections.get(subsections.size() - 1).phys == physicalSentinel,
                    name + ": BKTR subsection table extends into its own metadata");
        }
        return new BktrTables(virtualSize, relocations, subsections, physicalSentinel);
    }

    /** Read and decrypt an NCA3 header, then create section views. */
    private static Nca nca(View raw, Nup.Source source, Ent n, String name, SwitchKeys.KeySet keys, BaseSpec patchBase) throws IOException {
        need(n.size >= 0xC00, name + ": shorter than an NCA header");
        byte[] encrypted = rd(n.view, source, n.off, 0xC00, name);
        byte[] h = encrypted;
        if (magic(encrypted, 0x200, "NCA2")) throw new Refused(CRYPTO_UNSUPPORTED, name + ": NCA2 content is not supported; use an NCA3 dump");
        boolean plain = magic(encrypted, 0x200, "NCA3");
        boolean encryptedHeader = !plain;
        if (!plain) {
            if (keys == null) {
                SwitchKeys.Error bad = SwitchKeys.failure();
                if (bad != null) throw new Refused(bad.plain, name + ": " + bad.getMessage(), bad);
                throw new Refused(ENCRYPTED, name + ": the NCA header is encrypted and no prod.keys is imported");
            }
            try {
                h = NcaCrypto.xtsDecrypt(NcaCrypto.headerKey(keys), encrypted, 0);
            } catch (SwitchKeys.Error | NcaCrypto.Failure e) {
                throw new Refused(e instanceof SwitchKeys.Error ? ((SwitchKeys.Error) e).plain : ((NcaCrypto.Failure) e).plain,
                        name + ": " + e.getMessage(), e);
            }
            if (magic(h, 0x200, "NCA2")) throw new Refused(CRYPTO_UNSUPPORTED, name + ": decrypted NCA2 content is not supported; use an NCA3 dump");
            if (!magic(h, 0x200, "NCA3")) throw new Refused(KEYS_WRONG, name + ": prod.keys did not produce an NCA3 header");
        }
        int ctype = h[0x205] & 0xff;
        long titleId = u64(h, 0x210);
        // NCA header: crypto_type/kaek_ind are at 0x206/0x207; crypto_type2 is at 0x220.
        int crypto = Math.max(h[0x206] & 0xff, h[0x220] & 0xff);
        if (crypto != 0) crypto--;
        byte[] rights = Arrays.copyOfRange(h, 0x230, 0x240);
        boolean hasRights = false, encryptedSection = false;
        for (byte b : rights) if (b != 0) { hasRights = true; break; }
        for (int i = 0; i < 4; i++) {
            long st = u32(h, 0x240 + 16 * i), en = u32(h, 0x244 + 16 * i);
            if (st != 0 || en != 0) encryptedSection |= (h[0x400 + 0x200 * i + 4] & 0xff) != NcaCrypto.NONE;
        }

        byte[] xts = null, ctr = null;
        if (encryptedSection && hasRights) {
            if (keys == null) {
                SwitchKeys.Error bad = SwitchKeys.failure();
                throw new Refused(bad == null ? KEYS_MISSING : bad.plain,
                        name + ": rights ID " + hex(rights) + " needs the imported prod.keys and a matching title key", bad);
            }
            String rid = hex(rights);
            // title.keys stores the title key wrapped by titlekek_<revision>. Accept its bare rights-ID spelling as well as
            // the explicit names used by a few key export tools; prod.keys itself normally has no per-title entry.
            byte[] wrapped = keys.get(rid);
            if (wrapped == null) wrapped = keys.get("titlekey_" + rid);
            if (wrapped == null) wrapped = keys.get("title_key_" + rid);
            if (wrapped == null) throw new Refused(SwitchKeys.TITLE_KEY_MISSING, name + ": no title key for rights ID " + rid + " is present");
            if (wrapped.length != 16) throw new SwitchKeys.Error(SwitchKeys.KEYS_MALFORMED, "title key for rights ID " + rid + " is not 16 bytes");
            try { ctr = NcaCrypto.ecbDecrypt(NcaCrypto.titleKek(keys, crypto), wrapped); }
            catch (SwitchKeys.Error | NcaCrypto.Failure e) {
                throw new Refused(e instanceof SwitchKeys.Error ? ((SwitchKeys.Error) e).plain : ((NcaCrypto.Failure) e).plain,
                        name + ": " + e.getMessage(), e);
            }
        } else if (encryptedSection && keys != null) {
            byte[] kaek = NcaCrypto.keyArea(keys, h, crypto, h[0x207] & 0xff);
            byte[] dec = NcaCrypto.ecbDecrypt(kaek, Arrays.copyOfRange(h, 0x300, 0x340));
            xts = Arrays.copyOfRange(dec, 0, 32);
            ctr = Arrays.copyOfRange(dec, 32, 48);
        }

        Nca out = new Nca(); out.contentType = ctype; out.titleId = titleId;
        for (int i = 0; i < 4; i++) {
            long st = u32(h, 0x240 + 16 * i), en = u32(h, 0x244 + 16 * i);
            if (st == 0 && en == 0) continue;
            need(st >= 6 && en > st && en * 512 <= n.size, name + ": section " + i + " is outside the NCA");
            int fh = 0x400 + 0x200 * i, fs = h[fh + 2] & 0xff, ht = h[fh + 3] & 0xff, enc = h[fh + 4] & 0xff;
            long span = (en - st) * 512, physical = n.off + st * 512;
            byte[] sectionCtr = Arrays.copyOfRange(h, fh + 0x140, fh + 0x148);
            byte[] key = enc == NcaCrypto.XTS ? xts : (enc == NcaCrypto.CTR || enc == NcaCrypto.BKTR) ? ctr : null;
            if (enc != NcaCrypto.NONE) {
                if (enc != NcaCrypto.XTS && enc != NcaCrypto.CTR && enc != NcaCrypto.BKTR)
                    throw new Refused(CRYPTO_UNSUPPORTED, name + ": section " + i + " uses encryption type " + enc);
                if (key == null) {
                    SwitchKeys.Error bad = SwitchKeys.failure();
                    throw new Refused(bad == null ? KEYS_MISSING : bad.plain, name + ": section " + i + " is encrypted but its content key is unavailable", bad);
                }
            }
            Sec s = new Sec();
            s.physicalBase = st * 512;
            s.crypt = enc;
            s.key = key == null ? null : key.clone();
            s.sectionCtr = sectionCtr.clone();
            // BKTR's tables use the ordinary section AES-CTR stream.  Its
            // patched ranges are decrypted later with their subsection
            // generation by BktrView; keep a raw view for those reads.
            s.raw = new SectionView(n.view, physical, span, s.physicalBase, NcaCrypto.NONE, false, null, null);
            s.ordinary = enc == NcaCrypto.BKTR
                    ? new SectionView(n.view, physical, span, s.physicalBase, NcaCrypto.CTR, encryptedHeader, key, sectionCtr)
                    : new SectionView(n.view, physical, span, s.physicalBase, enc, encryptedHeader, key, sectionCtr);
            s.view = s.ordinary;
            if (ht == 2 && fs == 1) {
                long o = u64(h, fh + 0x40), z = u64(h, fh + 0x48);
                need(o <= span && z <= span - o, name + ": section " + i + ": the PFS0 is outside it");
                s.fsOff = o; s.fsSize = z; s.pfs = true;
            } else if (ht == 3 && fs == 0) {
                need(magic(h, fh + 8, "IVFC"), name + ": section " + i + ": no IVFC header");
                long lv = u32(h, fh + 0x14);
                need(lv >= 3 && lv <= 7, name + ": section " + i + ": " + lv + " IVFC levels");
                int at = fh + 0x18 + 24 * (int) (lv - 2);
                long o = u64(h, at), z = u64(h, at + 8);
                need(o <= span && z <= span - o, name + ": section " + i + ": the RomFS is outside it");
                s.fsOff = o; s.fsSize = z; s.romfs = true;
            } else throw new Refused(CRYPTO_UNSUPPORTED, name + ": section " + i + ": filesystem " + fs + " with hash " + ht + " is not supported");
            if (enc == NcaCrypto.BKTR) {
                if (!s.romfs) throw new Refused(CRYPTO_UNSUPPORTED, name + ": BKTR is only supported on a RomFS section");
                if (patchBase == null || patchBase.data == null)
                    throw new Refused(BASE_REQUIRED, name + ": this BKTR update needs the matching base game's RomFS");
                need(magic(h, fh + 0x110, "BKTR") && magic(h, fh + 0x130, "BKTR"),
                        name + ": BKTR patch-info headers have no BKTR magic");
                BktrTables tables = parseBktr(s.ordinary, source, span,
                        u64(h, fh + 0x100), u64(h, fh + 0x108),
                        u64(h, fh + 0x120), u64(h, fh + 0x128), sectionCtr, name);
                need(s.fsOff <= tables.virtualSize && s.fsSize <= tables.virtualSize - s.fsOff,
                        name + ": BKTR virtual section is smaller than its RomFS level");
                s.view = new BktrView(s.raw, patchBase, tables, s.physicalBase, key, sectionCtr);
            }
            out.sections.add(s);
        }
        return out;
    }

    private static boolean magic(byte[] b, int at, String s) {
        if (at < 0 || at + s.length() > b.length) return false;
        for (int i = 0; i < s.length(); i++) if (b[at + i] != (byte) s.charAt(i)) return false;
        return true;
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) s.append(String.format(Locale.ROOT, "%02x", x & 0xff));
        return s.toString();
    }

    private static final Comparator<Kid> BY_NAME = (a, b) -> {
        int n = Math.min(a.name.length, b.name.length);
        for (int i = 0; i < n; i++) { int c = (a.name[i] & 0xff) - (b.name[i] & 0xff); if (c != 0) return c; }
        return a.name.length - b.name.length;
    };

    private static final class Walk {
        View view; byte[] dt, ft; long size, base, data, dleft, fleft; B b;
    }

    private static int walk(Walk w, int d, byte[] nm, int depth) throws IOException {
        need(depth <= 255, "RomFS nested too deep");
        B b = w.b; int me = b.dirs.size();
        b.dirs.add(new long[] {b.name(nm), nm.length, 0, 0});
        List<Kid> kids = new ArrayList<>();
        for (long c = u32(w.dt, d + 8); c != 0xffffffffL; ) {
            need(w.dleft-- > 0 && c + 0x18 <= w.dt.length, "bad or cyclic RomFS directory");
            long nl = u32(w.dt, (int) c + 20), sib = u32(w.dt, (int) c + 4);
            need(nl <= w.dt.length - c - 0x18, "RomFS directory name out of bounds");
            byte[] name = Arrays.copyOfRange(w.dt, (int) c + 0x18, (int) (c + 0x18 + nl));
            kids.add(new Kid(false, walk(w, (int) c, name, depth + 1), name)); c = sib;
        }
        for (long c = u32(w.dt, d + 12); c != 0xffffffffL; ) {
            need(w.fleft-- > 0 && c + 0x20 <= w.ft.length, "bad or cyclic RomFS file");
            int ci = (int) c;
            long fo = u64(w.ft, ci + 8), sz = u64(w.ft, ci + 16), sib = u32(w.ft, ci + 4), nl = u32(w.ft, ci + 28);
            need(nl <= w.ft.length - c - 0x20 && fo <= w.size - w.data && sz <= w.size - w.data - fo, "RomFS file out of bounds");
            byte[] name = Arrays.copyOfRange(w.ft, ci + 0x20, (int) (c + 0x20 + nl));
            int f = b.file(name, w.view, w.base + w.data + fo, sz);
            kids.add(new Kid(true, f, name)); c = sib;
        }
        for (Kid k : kids) {
            String s = new String(k.name, StandardCharsets.UTF_8);
            need(k.name.length > 0 && k.name.length <= 0x300 && s.indexOf('/') < 0 && s.indexOf('\0') < 0 && !s.equals(".") && !s.equals(".."), "a RomFS name that is not a plain file name");
        }
        kids.sort(BY_NAME);
        for (int i = 1; i < kids.size(); i++) need(BY_NAME.compare(kids.get(i - 1), kids.get(i)) != 0, "a RomFS name twice in a directory");
        long[] rec = b.dirs.get(me); rec[2] = b.kids.size(); rec[3] = kids.size();
        for (Kid k : kids) b.kids.add(k.file ? FILE | k.id : (long) k.id);
        return me;
    }

    private static int romfs(Nup.Source source, B b, Sec s, String what) throws IOException {
        need(s.fsSize >= 0x50, what + ": RomFS too short");
        byte[] h = rd(s.view, source, s.fsOff, 0x50, what);
        if (u64(h, 0) != 0x50 && s.view.encrypted()) throw new Refused(KEYS_WRONG, what + ": prod.keys did not decrypt a RomFS section");
        need(u64(h, 0) == 0x50, what + ": bad RomFS header");
        long dt = u64(h, 0x18), ds = u64(h, 0x20), ft = u64(h, 0x38), fs = u64(h, 0x40), data = u64(h, 0x48);
        need(dt <= s.fsSize && ds <= s.fsSize - dt && ft <= s.fsSize && fs <= s.fsSize - ft && data <= s.fsSize, what + ": RomFS tables out of bounds");
        Walk w = new Walk(); w.view = s.view; w.base = s.fsOff; w.dt = rd(s.view, source, s.fsOff + dt, ds, what); w.ft = rd(s.view, source, s.fsOff + ft, fs, what);
        w.size = s.fsSize; w.data = data; w.dleft = ds / 0x18 + 1; w.fleft = fs / 0x20 + 1; w.b = b;
        return walk(w, 0, new byte[0], 0);
    }

    private static int exefs(Nup.Source source, B b, Sec s, String what) throws IOException {
        List<Ent> es = pfs(s.view, source, s.fsOff, s.fsSize, what);
        List<Kid> kids = new ArrayList<>(); int me = b.dirs.size();
        byte[] en = "exefs".getBytes(StandardCharsets.UTF_8); b.dirs.add(new long[] {b.name(en), en.length, 0, 0});
        for (Ent e : es) { byte[] nm = e.name.getBytes(StandardCharsets.UTF_8); need(nm.length <= 0x300, what + ": a bad ExeFS file name"); int f = b.file(nm, e.view, e.off, e.size); kids.add(new Kid(true, f, nm)); }
        kids.sort(BY_NAME); for (int i = 1; i < kids.size(); i++) need(BY_NAME.compare(kids.get(i - 1), kids.get(i)) != 0, what + ": an ExeFS file twice");
        long[] rec = b.dirs.get(me); rec[2] = b.kids.size(); rec[3] = kids.size(); for (Kid k : kids) b.kids.add(FILE | k.id);
        return me;
    }

    static Built build(Nup.Source source, String name) throws IOException { return build(source, name, SwitchKeys.current(), null); }

    static Built build(Nup.Source source, String name, SwitchKeys.KeySet keys) throws IOException { return build(source, name, keys, null); }

    static Built build(Nup.Source source, String name, SwitchKeys.KeySet keys, Nup base) throws IOException {
        try { return build0(source, name, new RawView(0, source.size), pfs(new RawView(0, source.size), source, 0, source.size, name), keys, base == null ? null : base.baseSpec); }
        catch (Refused e) { throw e; }
        catch (SwitchKeys.Error | NcaCrypto.Failure e) { throw new Refused(e instanceof SwitchKeys.Error ? ((SwitchKeys.Error) e).plain : ((NcaCrypto.Failure) e).plain, name + ": " + e.getMessage(), e); }
        catch (java.io.EOFException | RuntimeException e) { throw new Refused(CUT_OFF, name + ": " + e, e); }
        catch (IOException e) { throw new Refused(CUT_OFF, e.getMessage(), e); }
    }

    static Built buildEntries(Nup.Source source, String name, List<Ent> entries) throws IOException { return buildEntries(source, name, entries, SwitchKeys.current(), null); }

    static Built buildEntries(Nup.Source source, String name, List<Ent> entries, SwitchKeys.KeySet keys) throws IOException { return buildEntries(source, name, entries, keys, null); }

    static Built buildEntries(Nup.Source source, String name, List<Ent> entries, SwitchKeys.KeySet keys, Nup base) throws IOException {
        try {
            View raw = new RawView(0, source.size);
            for (Ent e : entries) if (e.view == null) e.view = raw;
            return build0(source, name, raw, entries, keys, base == null ? null : base.baseSpec);
        } catch (Refused e) { throw e; }
        catch (SwitchKeys.Error | NcaCrypto.Failure e) { throw new Refused(e instanceof SwitchKeys.Error ? ((SwitchKeys.Error) e).plain : ((NcaCrypto.Failure) e).plain, name + ": " + e.getMessage(), e); }
        catch (java.io.EOFException | RuntimeException e) { throw new Refused(CUT_OFF, name + ": " + e, e); }
        catch (IOException e) { throw new Refused(CUT_OFF, e.getMessage(), e); }
    }

    private static Built build0(Nup.Source source, String name, View raw, List<Ent> ents, SwitchKeys.KeySet keys, BaseSpec externalBase) throws IOException {
        B b = new B(); Built out = new Built();
        BaseSpec localBase = externalBase;
        List<long[]> rec = new ArrayList<>(); // title ID, version, root, romfs, kind, flags, exefs
        List<Ent> metas = new ArrayList<>(); for (Ent e : ents) if (e.name.endsWith(".cnmt.nca")) metas.add(e);
        if (metas.isEmpty()) throw new Refused(NOT_PACKAGE, name + ": no metadata NCA (*.cnmt.nca)");
        metas.sort((a, c) -> a.name.compareTo(c.name));
        for (Ent m : metas) {
            Nca mn = nca(raw, source, m, m.name, keys, null);
            need(mn.contentType == 1 && !mn.sections.isEmpty() && mn.sections.get(0).pfs, m.name + ": not a metadata NCA");
            Sec ms = mn.sections.get(0); List<Ent> cn = pfs(ms.view, source, ms.fsOff, ms.fsSize, m.name);
            need(cn.size() == 1 && cn.get(0).size >= 0x30 && cn.get(0).size <= (1 << 20), m.name + ": expected one .cnmt");
            byte[] c = rd(cn.get(0).view, source, cn.get(0).off, cn.get(0).size, m.name);
            long id = u64(c, 0), ver = u32(c, 8);
            int typ = c[12] & 0xff, exs = Nup.u16(c, 14), cnt = Nup.u16(c, 16);
            if (typ != 0x80 && typ != 0x81 && typ != 0x82)
                throw new Refused(typ == 0x83 ? PATCH : NOT_PACKAGE, m.name + ": content meta type 0x" + Integer.toHexString(typ) + " is not an application, update or DLC");
            need(0x20L + exs + 0x38L * cnt + 0x20 <= c.length, m.name + ": the .cnmt is cut off");
            long applicationId = (typ == 0x81 || typ == 0x83) && c.length >= 0x28 ? u64(c, 0x20) : id;
            if (typ == 0x81) {
                if (localBase == null || localBase.data.titleId != applicationId)
                    throw new Refused(BASE_REQUIRED, m.name + ": update application ID " + String.format(Locale.ROOT, "%016x", applicationId)
                            + " does not match the selected base game");
            }
            int romfs = -1, exefs = -1, control = -1;
            for (int j = 0; j < cnt; j++) {
                int at = 0x20 + exs + 0x38 * j, contentType = c[at + 0x36] & 0xff;
                boolean wanted = typ == 0x80 ? (contentType == 1 || contentType == 3)
                        : typ == 0x82 ? contentType == 2 : (contentType == 1 || contentType == 3);
                if (!wanted) continue;
                String nm = hex(Arrays.copyOfRange(c, at + 0x20, at + 0x30)) + ".nca";
                Ent n = null; for (Ent e : ents) if (e.name.equals(nm)) { n = e; break; }
                need(n != null, m.name + ": content " + nm + " is not in the container");
                long declared = 0; for (int q = 0; q < 6; q++) declared |= (long) (c[at + 0x30 + q] & 0xff) << (8 * q);
                need(declared == n.size, m.name + ": content " + nm + " has a different size");
                Nca nc = nca(raw, source, n, nm, keys, typ == 0x81 ? localBase : null);
                need(nc.titleId == id, nm + ": title ID " + String.format(Locale.ROOT, "%016x", nc.titleId) + ", the record's is " + String.format(Locale.ROOT, "%016x", id));
                if ((typ == 0x80 || typ == 0x81) && contentType == 1) {
                    need(nc.contentType == 0, nm + ": record says Program, the NCA is type " + nc.contentType);
                    for (Sec s : nc.sections) {
                        if (s.pfs && exefs < 0) exefs = exefs(source, b, s, nm);
                        else if (s.romfs && romfs < 0) romfs = romfs(source, b, s, nm);
                        if (typ == 0x80 && s.romfs && out.baseData == null) {
                            out.baseData = new BaseData(s.view, s.fsOff, s.fsSize, id);
                            localBase = new BaseSpec(null, out.baseData);
                        }
                    }
                } else if ((typ == 0x80 || typ == 0x81) && contentType == 3) {
                    need(nc.contentType == 2, nm + ": record says Control, the NCA is type " + nc.contentType);
                    for (Sec s : nc.sections) if (s.romfs && control < 0) control = romfs(source, b, s, nm);
                } else {
                    need(nc.contentType == 4, nm + ": record says Data, the NCA is type " + nc.contentType);
                    for (Sec s : nc.sections) if (s.romfs && romfs < 0) romfs = romfs(source, b, s, nm);
                }
            }
            if (typ == 0x80) need(exefs >= 0 && romfs >= 0, m.name + ": not a complete game snapshot (missing ExeFS or RomFS)");
            else if (typ == 0x81) need(romfs >= 0, m.name + ": update has no patched RomFS");
            else need(romfs >= 0, m.name + ": a DLC with no RomFS");
            int root = b.dirs.size(); b.dirs.add(new long[] {b.name(new byte[0]), 0, b.kids.size(), 0});
            // The synthetic NUP tree is sorted by byte name, as the real NUP checker requires.
            if (control >= 0) { rename(b, control, "control"); b.kids.add((long) control); b.dirs.get(root)[3]++; }
            if (exefs >= 0) { b.kids.add((long) exefs); b.dirs.get(root)[3]++; }
            if (romfs >= 0) { rename(b, romfs, "romfs"); b.kids.add((long) romfs); b.dirs.get(root)[3]++; }
            int kind = typ == 0x82 ? ADDON : typ == 0x81 ? UPDATE : ver != 0 ? UPDATE : BASE;
            int flags = kind == UPDATE ? 1 : 0;
            long recordId = typ == 0x81 ? applicationId : id;
            rec.add(new long[] {recordId, ver, root, romfs, kind, flags, exefs});
        }
        long nd = b.dirs.size(), nf = b.files.size(), np = rec.size(); byte[] pool = b.pool.toByteArray();
        long oDir = 0x30 + 0x40 * np, oFile = oDir + 0x18 * nd, oKids = oFile + 0x50 * nf, oPool = oKids + 4L * b.kids.size();
        ByteBuffer t = ByteBuffer.allocate((int) (oPool + pool.length)).order(ByteOrder.LITTLE_ENDIAN);
        t.put(new byte[] {'T','O','C',1}).putInt((int) np).putLong(nd).putLong(nf).putLong(oPool).putLong(pool.length);
        for (int i = 0; i < np; i++) { long[] p = rec.get(i); t.position(0x30 + 0x40 * i); t.putLong(p[0]).putInt((int) p[2]).putInt(p[6] < 0 ? (int) Nup.NONE : (int) p[6]).putInt(p[3] < 0 ? (int) Nup.NONE : (int) p[3]).putInt((int) p[1]).put((byte)p[4]).put((byte)p[5]); out.packages.add(new Nup.Pkg(i,p[0],p[2],p[6]<0?Nup.NONE:p[6],p[3]<0?Nup.NONE:p[3],p[1],(int)p[4],(int)p[5])); }
        for (int i=0;i<nd;i++){long[] d=b.dirs.get(i);t.position((int)(oDir+0x18L*i));t.putInt((int)d[0]).putInt((int)d[1]).putInt((int)d[2]).putInt((int)d[3]);}
        for (int i=0;i<nf;i++){long[] f=b.files.get(i);t.position((int)(oFile+0x50L*i));t.putInt((int)f[0]).putInt((int)f[1]).putLong(f[2]).putLong(0).putLong(f[2]);}
        for(int i=0;i<b.kids.size();i++){long k=b.kids.get(i);t.position((int)(oKids+4L*i));t.putInt((int)((k&FILE)!=0?nd+(k&~FILE):k));}
        t.position((int)oPool);t.put(pool);out.toc=t.array();out.dirs=nd;out.fileCount=nf;out.poolOff=oPool;out.poolSize=pool.length;out.files.addAll(b.plans);return out;
    }

    private static void rename(B b, int dir, String name) { byte[] n = name.getBytes(StandardCharsets.UTF_8); long[] d = b.dirs.get(dir); d[0] = b.name(n); d[1] = n.length; }

    private static final int BASE = Nup.BASE, UPDATE = Nup.UPDATE, ADDON = Nup.ADDON;
}
