package dev.nxnative.android;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Synthetic, non-retail coverage for encrypted NCA3 reads: mixed XTS/CTR sections, title keys, XCI HFS0, precedence, and actionable failures. */
public final class EncryptedNspJvmTest {
    private static final long TID = 0x0400AAAA00002000L;
    private static final byte[] HEADER_KEY = hex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f");
    private static final byte[] AREA_KEY = hex("102030405060708090a0b0c0d0e0f000");
    private static final byte[] XTS_KEY = hex("fedcba98765432100123456789abcdef00112233445566778899aabbccddeeff");
    private static final byte[] CTR_KEY = hex("0011aabbccddeeff1021324354657687");
    private static final byte[] RIGHTS = hex("00112233445566778899aabbccddeeff");
    private static final byte[] TITLE_KEK = hex("102030405060708090a0b0c0d0e0f000");
    private static final byte[] TITLE = hex("ffeeddccbbaa99887766554433221100");
    // Distinct synthetic derivation inputs: these are not console keys and are only used to exercise prod.keys derivation.
    private static final byte[] MASTER = hex("11111111111111111111111111111111");
    private static final byte[] AES_KEK_SOURCE = hex("22222222222222222222222222222222");
    private static final byte[] AES_KEY_SOURCE = hex("33333333333333333333333333333333");
    private static final byte[] HEADER_KEK_SOURCE = hex("44444444444444444444444444444444");
    private static final byte[] HEADER_KEY_SOURCE = hex("5555555555555555555555555555555555555555555555555555555555555555");
    private static final byte[] APPLICATION_KEY_SOURCE = hex("66666666666666666666666666666666");
    private static final byte[] REVISION_AREA_KEY = hex("abcdef0123456789abcdef0123456789");
    private static int checks;

    private static final class Entry { final String name; final byte[] data; Entry(String n, byte[] d) { name = n; data = d; } }
    private static final class Section { final byte[] header, body; Section(byte[] h, byte[] b) { header = h; body = b; } }

    private static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); checks++; }
    private static byte[] hex(String s) { byte[] b = new byte[s.length() / 2]; for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16); return b; }
    private static byte[] sha(byte[] b) { return Nup.sha256().digest(b); }
    private static int align(int n, int a) { return (n + a - 1) / a * a; }
    private static void put16(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >>> 8); }
    private static void put32(byte[] b, int o, long v) { for (int i = 0; i < 4; i++) b[o + i] = (byte) (v >>> (8 * i)); }
    private static void put64(byte[] b, int o, long v) { for (int i = 0; i < 8; i++) b[o + i] = (byte) (v >>> (8 * i)); }
    private static byte[] concat(byte[] a, byte[] b) { byte[] c = Arrays.copyOf(a, a.length + b.length); System.arraycopy(b, 0, c, a.length, b.length); return c; }
    private static void zeros(ByteArrayOutputStream o, int n) { if (n > 0) o.write(new byte[n], 0, n); }

    private static byte[] npdm(long id) {
        byte[] b = new byte[0x100];
        put32(b, 0x70, 0x80); put32(b, 0x74, 0x20); System.arraycopy("META".getBytes(StandardCharsets.US_ASCII), 0, b, 0, 4);
        System.arraycopy("ACI0".getBytes(StandardCharsets.US_ASCII), 0, b, 0x80, 4); put64(b, 0x90, id); return b;
    }

    private static byte[] pfs0(List<Entry> entries) throws IOException {
        ByteArrayOutputStream names = new ByteArrayOutputStream();
        for (Entry e : entries) { byte[] n = e.name.getBytes(StandardCharsets.UTF_8); names.write(n); names.write(0); }
        zeros(names, align(0x10 + 0x18 * entries.size() + names.size(), 0x10) - (0x10 + 0x18 * entries.size() + names.size()));
        byte[] ns = names.toByteArray(); byte[] h = new byte[0x10 + 0x18 * entries.size()];
        System.arraycopy("PFS0".getBytes(StandardCharsets.US_ASCII), 0, h, 0, 4); put32(h, 4, entries.size()); put32(h, 8, ns.length);
        ByteArrayOutputStream body = new ByteArrayOutputStream(); int no = 0;
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i); int at = 0x10 + 0x18 * i;
            put64(h, at, body.size()); put64(h, at + 8, e.data.length); put32(h, at + 16, no); no += e.name.getBytes(StandardCharsets.UTF_8).length + 1;
            body.write(e.data); zeros(body, align(e.data.length, 0x10) - e.data.length);
        }
        return concat(concat(h, ns), body.toByteArray());
    }

    /** One-file RomFS, enough for the reader while keeping the fixture builder small and deterministic. */
    private static byte[] romfs(String name, byte[] data) {
        byte[] n = name.getBytes(StandardCharsets.UTF_8);
        int dh = 0x50, dt = dh + 4, ftHash = dt + 0x18, ft = ftHash + 4, dataAt = align(ft + 0x20 + align(n.length, 4), 0x10);
        byte[] out = new byte[dataAt + data.length];
        put64(out, 0, 0x50); put64(out, 8, dh); put64(out, 16, 4); put64(out, 24, dt); put64(out, 32, 0x18);
        put64(out, 40, ftHash); put64(out, 48, 4); put64(out, 56, ft); put64(out, 64, 0x20 + align(n.length, 4)); put64(out, 72, dataAt);
        put32(out, dh, 0xffffffffL); put32(out, dt, 0); put32(out, dt + 4, 0xffffffffL); put32(out, dt + 8, 0xffffffffL); put32(out, dt + 12, 0); put32(out, dt + 16, 0xffffffffL); put32(out, dt + 20, 0);
        put32(out, ftHash, 0xffffffffL); put32(out, ft, 0); put32(out, ft + 4, 0xffffffffL); put64(out, ft + 8, 0); put64(out, ft + 16, data.length); put32(out, ft + 24, 0xffffffffL); put32(out, ft + 28, n.length);
        System.arraycopy(n, 0, out, ft + 0x20, n.length); System.arraycopy(data, 0, out, dataAt, data.length); return out;
    }

    private static Section section(boolean pfs, byte[] payload) {
        byte[] fh = new byte[0x200]; put16(fh, 0, 2); fh[2] = (byte) (pfs ? 1 : 0); fh[3] = (byte) (pfs ? 2 : 3); fh[4] = 1;
        if (pfs) { put64(fh, 0x40, 0x200); put64(fh, 0x48, payload.length); }
        else { System.arraycopy("IVFC".getBytes(StandardCharsets.US_ASCII), 0, fh, 8, 4); put32(fh, 0x14, 7); put64(fh, 0x18 + 24 * 5, 0x200); put64(fh, 0x20 + 24 * 5, payload.length); }
        ByteArrayOutputStream body = new ByteArrayOutputStream(); zeros(body, 0x200); body.write(payload, 0, payload.length); zeros(body, align(payload.length, 0x200) - payload.length);
        return new Section(fh, body.toByteArray());
    }

    private static byte[] nca(List<Section> sections, long id, int type, byte[] rights) {
        byte[] h = new byte[0xc00]; System.arraycopy("NCA3".getBytes(StandardCharsets.US_ASCII), 0, h, 0x200, 4); h[0x205] = (byte) type; put64(h, 0x210, id);
        if (rights != null) System.arraycopy(rights, 0, h, 0x230, 16);
        ByteArrayOutputStream body = new ByteArrayOutputStream(); int off = 0xc00;
        for (int i = 0; i < sections.size(); i++) { Section s = sections.get(i); put32(h, 0x240 + 16 * i, off / 0x200); put32(h, 0x244 + 16 * i, (off + s.body.length) / 0x200); System.arraycopy(s.header, 0, h, 0x400 + 0x200 * i, 0x200); body.write(s.body, 0, s.body.length); off += s.body.length; }
        put64(h, 0x208, off); return concat(h, body.toByteArray());
    }

    private static byte[] cnmt(long id, long version, int type, List<Entry> records) {
        byte[] c = new byte[0x20 + 0x38 * records.size() + 0x20]; put64(c, 0, id); put32(c, 8, version); c[12] = (byte) type; put16(c, 14, 0); put16(c, 16, records.size());
        for (int i = 0; i < records.size(); i++) { Entry e = records.get(i); byte[] id16 = Arrays.copyOf(sha(e.data), 16); int at = 0x20 + 0x38 * i; System.arraycopy(id16, 0, c, at + 0x20, 16); put64(c, at + 0x30, e.data.length); c[at + 0x36] = (byte) Integer.parseInt(e.name); }
        return c;
    }

    private static byte[] xtsEncrypt(byte[] in, byte[] key, long first) throws IOException {
        byte[] out = new byte[in.length], k1 = Arrays.copyOfRange(key, 0, 16), k2 = Arrays.copyOfRange(key, 16, 32);
        for (int at = 0; at < in.length; at += 0x200) {
            byte[] tweak = new byte[16]; long sector = first + at / 0x200; for (int i = 15; i >= 0; i--) { tweak[i] = (byte) sector; sector >>>= 8; }
            tweak = NcaCrypto.ecbEncrypt(k2, tweak);
            for (int block = 0; block < 0x200; block += 16) { byte[] x = new byte[16]; for (int j = 0; j < 16; j++) x[j] = (byte) (in[at + block + j] ^ tweak[j]); byte[] e = NcaCrypto.ecbEncrypt(k1, x); for (int j = 0; j < 16; j++) out[at + block + j] = (byte) (e[j] ^ tweak[j]); alpha(tweak); }
        }
        return out;
    }

    private static void alpha(byte[] t) { int carry = 0; for (int i = 0; i < 16; i++) { int v = t[i] & 0xff, next = (v << 1) | carry; carry = v >>> 7; t[i] = (byte) next; } if (carry != 0) t[0] ^= (byte) 0x87; }

    private static byte[] encryptedNca(byte[] plain, boolean rights, boolean mixed) throws Exception {
        return encryptedNca(plain, rights, mixed, HEADER_KEY, AREA_KEY, 0);
    }

    private static byte[] encryptedNca(byte[] plain, boolean rights, boolean mixed, byte[] headerKey, byte[] areaKey, int cryptoField) throws Exception {
        byte[] h = Arrays.copyOf(plain, 0xc00), body = Arrays.copyOfRange(plain, 0xc00, plain.length); byte[] area = concat(concat(XTS_KEY, CTR_KEY), new byte[16]); h[0x206] = (byte) cryptoField;
        for (int at = 0; at < 64; at += 16) System.arraycopy(NcaCrypto.ecbEncrypt(areaKey, Arrays.copyOfRange(area, at, at + 16)), 0, h, 0x300 + at, 16);
        ByteArrayOutputStream enc = new ByteArrayOutputStream(); int cursor = 0;
        for (int i = 0; i < 4; i++) { long st = Nup.u32(h, 0x240 + 16 * i), en = Nup.u32(h, 0x244 + 16 * i); if (st == 0 && en == 0) continue; int span = (int) ((en - st) * 0x200L), fh = 0x400 + 0x200 * i; int mode = mixed && i == 0 ? NcaCrypto.XTS : NcaCrypto.CTR; h[fh + 4] = (byte) mode; byte[] ctr = new byte[8]; put64(ctr, 0, 0x0102030405060708L + i); System.arraycopy(ctr, 0, h, fh + 0x140, 8); byte[] plainSection = Arrays.copyOfRange(body, cursor, cursor + span); cursor += span; enc.write(rights ? NcaCrypto.ctr(TITLE, ctr, st * 0x200L, plainSection) : mode == NcaCrypto.XTS ? xtsEncrypt(plainSection, XTS_KEY, 0) : NcaCrypto.ctr(CTR_KEY, ctr, st * 0x200L, plainSection)); }
        return concat(xtsEncrypt(h, headerKey, 0), enc.toByteArray());
    }

    private static byte[] gameNsp(long version, byte[] rom, boolean rights, boolean mixed) throws Exception {
        return gameNsp(version, rom, rights, mixed, false);
    }

    private static byte[] gameNsp(long version, byte[] rom, boolean rights, boolean mixed, boolean duplicateMeta) throws Exception {
        return gameNsp(version, rom, rights, mixed, duplicateMeta, HEADER_KEY, AREA_KEY, 0);
    }

    private static byte[] gameNsp(long version, byte[] rom, boolean rights, boolean mixed, boolean duplicateMeta, byte[] headerKey, byte[] areaKey, int cryptoField) throws Exception {
        List<Entry> content = new ArrayList<>();
        byte[] program = nca(Arrays.asList(section(true, pfs0(Arrays.asList(new Entry("main", concat("NSO0".getBytes(StandardCharsets.US_ASCII), new byte[96])), new Entry("main.npdm", npdm(TID))))), section(false, romfs("game.bin", rom))), TID, 0, rights ? RIGHTS : null);
        byte[] control = nca(Arrays.asList(section(false, romfs("control.nacp", new byte[256]))), TID, 2, rights ? RIGHTS : null);
        content.add(new Entry("1" + (rights ? "" : ""), program)); content.add(new Entry("3", control));
        byte[] meta = cnmt(TID, version, 0x80, content);
        byte[] metaPlain = nca(Arrays.asList(section(true, pfs0(Arrays.asList(new Entry("Application.cnmt", meta))))), TID, 1, rights ? RIGHTS : null);
        List<Entry> outer = new ArrayList<>(); for (Entry e : content) outer.add(new Entry(hex(sha(e.data), 16) + ".nca", encryptedNca(e.data, rights, mixed, headerKey, areaKey, cryptoField))); outer.add(new Entry(hex(sha(metaPlain), 16) + ".cnmt.nca", encryptedNca(metaPlain, rights, mixed, headerKey, areaKey, cryptoField))); if (duplicateMeta) outer.add(new Entry("duplicate-" + hex(sha(metaPlain), 16) + ".cnmt.nca", encryptedNca(metaPlain, rights, mixed, headerKey, areaKey, cryptoField))); return pfs0(outer);
    }

    /** A patch-info block with one subsection and a trailing section gap, modelling the newer BKTR layouts that old readers reject. */
    private static Section bktrSection(byte[] baseRom, byte[] patchRom, int generation) {
        int fsOff = 0x200;
        int dataAt = (int) Nup.u64(baseRom, 0x48);
        int patchDataOff = fsOff + dataAt;
        int relocationOff = align(fsOff + patchRom.length, 0x10);
        int relocationSize = 0x8000, subsectionOff = relocationOff + relocationSize, subsectionSize = 0x8000;
        int sectionSize = align(subsectionOff + subsectionSize + 0x4200, 0x200);
        byte[] fh = new byte[0x200]; put16(fh, 0, 2); fh[2] = 0; fh[3] = 3; fh[4] = NcaCrypto.BKTR;
        System.arraycopy("IVFC".getBytes(StandardCharsets.US_ASCII), 0, fh, 8, 4); put32(fh, 0x14, 7);
        put64(fh, 0x18 + 24 * 5, fsOff); put64(fh, 0x20 + 24 * 5, patchRom.length);
        put64(fh, 0x100, relocationOff); put64(fh, 0x108, relocationSize); System.arraycopy("BKTR".getBytes(StandardCharsets.US_ASCII), 0, fh, 0x110, 4);
        put64(fh, 0x120, subsectionOff); put64(fh, 0x128, subsectionSize); System.arraycopy("BKTR".getBytes(StandardCharsets.US_ASCII), 0, fh, 0x130, 4);
        put32(fh, 0x140, 0x78563412L);
        byte[] body = new byte[sectionSize]; System.arraycopy(patchRom, 0, body, fsOff, patchRom.length);
        // One relocation block: the IVFC/header prefix comes from the base,
        // and the virtual RomFS image comes from the patch's physical image.
        put32(body, relocationOff + 4, 1); put64(body, relocationOff + 8, fsOff + patchRom.length); put64(body, relocationOff + 0x10, 0);
        int rb = relocationOff + 0x4000; put32(body, rb + 4, 3); put64(body, rb + 8, fsOff + patchRom.length);
        // Relocation sources are section-relative.  The base view begins at
        // its IVFC level-6/RomFS offset, so an unchanged range must name that
        // offset rather than zero (zero would point before the base RomFS).
        put64(body, rb + 0x10, 0); put64(body, rb + 0x18, fsOff); put32(body, rb + 0x20, 0);
        put64(body, rb + 0x24, fsOff); put64(body, rb + 0x2c, fsOff); put32(body, rb + 0x34, 0);
        put64(body, rb + 0x38, fsOff + dataAt); put64(body, rb + 0x40, patchDataOff); put32(body, rb + 0x48, 1);
        // One subsection covers the physical patch bytes; the reader adds the
        // relocation-offset sentinel and therefore exercises trailing padding.
        put32(body, subsectionOff + 4, 1); put64(body, subsectionOff + 8, relocationOff); put64(body, subsectionOff + 0x10, 0);
        int sb = subsectionOff + 0x4000; put32(body, sb + 4, 1); put64(body, sb + 8, relocationOff);
        put64(body, sb + 0x10, fsOff); put32(body, sb + 0x1c, generation);
        return new Section(fh, body);
    }

    private static byte[] patchCnmt(long updateId, long applicationId, long version, List<Entry> records) {
        byte[] c = new byte[0x20 + 0x18 + 0x38 * records.size() + 0x20]; put64(c, 0, updateId); put32(c, 8, version); c[12] = (byte) 0x81; put16(c, 14, 0x18); put16(c, 16, records.size()); put64(c, 0x20, applicationId);
        for (int i = 0; i < records.size(); i++) { Entry e = records.get(i); int at = 0x20 + 0x18 + 0x38 * i; System.arraycopy(Arrays.copyOf(sha(e.data), 16), 0, c, at + 0x20, 16); put64(c, at + 0x30, e.data.length); c[at + 0x36] = (byte) Integer.parseInt(e.name); }
        return c;
    }

    private static byte[] encryptedPatchNca(byte[] plain, byte[] headerKey, byte[] areaKey) throws Exception {
        byte[] h = Arrays.copyOf(plain, 0xc00), body = Arrays.copyOfRange(plain, 0xc00, plain.length), area = concat(concat(XTS_KEY, CTR_KEY), new byte[16]);
        for (int at = 0; at < 64; at += 16) System.arraycopy(NcaCrypto.ecbEncrypt(areaKey, Arrays.copyOfRange(area, at, at + 16)), 0, h, 0x300 + at, 16);
        ByteArrayOutputStream enc = new ByteArrayOutputStream(); int cursor = 0;
        for (int i = 0; i < 4; i++) {
            long st = Nup.u32(h, 0x240 + 16 * i), en = Nup.u32(h, 0x244 + 16 * i); if (st == 0 && en == 0) continue;
            int span = (int) ((en - st) * 0x200L), fh = 0x400 + 0x200 * i, mode = h[fh + 4] & 0xff; byte[] ctr = new byte[8]; put64(ctr, 0, 0x1112131415161718L + i); System.arraycopy(ctr, 0, h, fh + 0x140, 8);
            byte[] sec = Arrays.copyOfRange(body, cursor, cursor + span); cursor += span;
            if (mode == NcaCrypto.BKTR) {
                byte[] normal = NcaCrypto.ctr(CTR_KEY, ctr, st * 0x200L, sec);
                int fsOff = (int) Nup.u64(h, fh + 0x18 + 24 * 5), relocationOff = (int) Nup.u64(h, fh + 0x100);
                byte[] patch = Arrays.copyOfRange(sec, fsOff, relocationOff); byte[] ex = NcaCrypto.bktrCtr(CTR_KEY, ctr, (int) Nup.u32(sec, relocationOff + 0x8000 + 0x4000 + 0x1c), st * 0x200L + fsOff, patch);
                System.arraycopy(ex, 0, normal, fsOff, ex.length); sec = normal;
            } else if (mode == NcaCrypto.XTS) sec = xtsEncrypt(sec, XTS_KEY, 0);
            else sec = NcaCrypto.ctr(CTR_KEY, ctr, st * 0x200L, sec);
            enc.write(sec, 0, sec.length);
        }
        return concat(xtsEncrypt(h, headerKey, 0), enc.toByteArray());
    }

    private static byte[] patchNsp(long version, byte[] baseRom, byte[] patchRom) throws Exception {
        Section exefs = section(true, pfs0(Arrays.asList(new Entry("main", concat("NSO0".getBytes(StandardCharsets.US_ASCII), new byte[96])), new Entry("main.npdm", npdm(TID))))); exefs.header[4] = NcaCrypto.XTS;
        // BKTR relocates the complete IVFC/RomFS image, not just the file
        // payload. Build both level-6 images so their table/data offsets agree.
        Section bktr = bktrSection(romfs("game.bin", baseRom), romfs("game.bin", patchRom), 0x2468ace0);
        byte[] program = nca(Arrays.asList(exefs, bktr), TID + 0x800, 0, null);
        // The plain helper places the BKTR table in the section body; encrypt
        // the complete NCA after its mode and IV metadata are in place.
        program = encryptedPatchNca(program, HEADER_KEY, AREA_KEY);
        byte[] control = nca(Arrays.asList(section(false, romfs("control.nacp", new byte[256]))), TID + 0x800, 2, null);
        byte[] meta = nca(Arrays.asList(section(true, pfs0(Arrays.asList(new Entry("Patch.cnmt", patchCnmt(TID + 0x800, TID, version, Arrays.asList(new Entry("1", program)))))))), TID + 0x800, 1, null);
        List<Entry> outer = Arrays.asList(new Entry(hex(sha(program), 16) + ".nca", program), new Entry(hex(sha(control), 16) + ".nca", encryptedNca(control, false, false)), new Entry(hex(sha(meta), 16) + ".cnmt.nca", encryptedNca(meta, false, false)));
        return pfs0(outer);
    }

    private static String hex(byte[] b, int n) { StringBuilder s = new StringBuilder(); for (int i = 0; i < n; i++) s.append(String.format("%02x", b[i] & 0xff)); return s.toString(); }

    private static byte[] hfs0(List<Entry> entries) throws IOException {
        ByteArrayOutputStream names = new ByteArrayOutputStream(); for (Entry e : entries) { names.write(e.name.getBytes(StandardCharsets.UTF_8)); names.write(0); }
        byte[] ns = names.toByteArray(); byte[] h = new byte[0x10 + 0x40 * entries.size()]; System.arraycopy("HFS0".getBytes(StandardCharsets.US_ASCII), 0, h, 0, 4); put32(h, 4, entries.size()); put32(h, 8, ns.length);
        ByteArrayOutputStream body = new ByteArrayOutputStream(); int no = 0; for (int i = 0; i < entries.size(); i++) { Entry e = entries.get(i); int at = 0x10 + 0x40 * i; put64(h, at, body.size()); put64(h, at + 8, e.data.length); put32(h, at + 16, no); no += e.name.getBytes(StandardCharsets.UTF_8).length + 1; body.write(e.data); zeros(body, align(e.data.length, 0x10) - e.data.length); }
        return concat(concat(h, ns), body.toByteArray());
    }

    private static byte[] xci(byte[] nsp) throws Exception {
        // The fixture's NSP outer table is parsed only to transfer the NCAs into secure HFS0.
        int count = (int) Nup.u32(nsp, 4), strings = (int) Nup.u32(nsp, 8), data = 0x10 + 0x18 * count + strings; byte[] names = Arrays.copyOfRange(nsp, 0x10 + 0x18 * count, data); List<Entry> files = new ArrayList<>();
        for (int i = 0; i < count; i++) { int at = 0x10 + 0x18 * i; long off = Nup.u64(nsp, at), size = Nup.u64(nsp, at + 8); int no = (int) Nup.u32(nsp, at + 16), end = no; while (names[end] != 0) end++; String name = new String(names, no, end - no, StandardCharsets.UTF_8); if (name.endsWith(".nca")) files.add(new Entry(name, Arrays.copyOfRange(nsp, data + (int) off, data + (int) (off + size)))); }
        byte[] secure = hfs0(files), root = hfs0(Arrays.asList(new Entry("secure", secure), new Entry("logo", new byte[0]))); byte[] head = new byte[0x200]; System.arraycopy("HEAD".getBytes(StandardCharsets.US_ASCII), 0, head, 0x100, 4); put64(head, 0x130, 0xf000); put64(head, 0x138, 0x10 + 0x40 * 2 + 12); return concat(concat(head, new byte[0xf000 - head.length]), root);
    }

    private static SwitchKeys.KeySet directKeys(boolean rights) throws Exception {
        String s = "header_key = " + hex(HEADER_KEY, 32) + "\nkey_area_key_application_00 = " + hex(AREA_KEY, 16) + "\n";
        if (rights) s += "titlekek_00 = " + hex(TITLE_KEK, 16) + "\n" + hex(RIGHTS, 16) + " = " + hex(NcaCrypto.ecbEncrypt(TITLE_KEK, TITLE), 16) + "\n";
        return SwitchKeys.parse(s);
    }

    private static byte[] derivedHeaderKey() throws Exception {
        byte[] kek = NcaCrypto.generateKek(HEADER_KEK_SOURCE, MASTER, AES_KEK_SOURCE, AES_KEY_SOURCE);
        return NcaCrypto.ecbDecrypt(kek, HEADER_KEY_SOURCE);
    }

    private static byte[] derivedAreaKey() throws Exception {
        return NcaCrypto.generateKek(APPLICATION_KEY_SOURCE, MASTER, AES_KEK_SOURCE, AES_KEY_SOURCE);
    }

    private static SwitchKeys.KeySet derivedKeys() throws Exception {
        return SwitchKeys.parse("master_key_00 = " + hex(MASTER, 16) + "\n" +
                "aes_kek_generation_source = " + hex(AES_KEK_SOURCE, 16) + "\n" +
                "aes_key_generation_source = " + hex(AES_KEY_SOURCE, 16) + "\n" +
                "header_kek_source = " + hex(HEADER_KEK_SOURCE, 16) + "\n" +
                "header_key_source = " + hex(HEADER_KEY_SOURCE, 32) + "\n" +
                "key_area_key_application_source = " + hex(APPLICATION_KEY_SOURCE, 16) + "\n");
    }

    private static SwitchKeys.KeySet revisionKeys() throws Exception {
        return SwitchKeys.parse("header_key = " + hex(HEADER_KEY, 32) + "\nkey_area_key_application_01 = " + hex(REVISION_AREA_KEY, 16) + "\n");
    }

    private static void expect(File f, SwitchKeys.KeySet keys, String plain) throws Exception {
        SwitchKeys.setCurrent(keys); try { Nup.open(f); throw new AssertionError(f + " opened"); } catch (Nsp.Refused e) { check(e.plain.equals(plain), f + ": expected " + plain + ", got " + e.plain + " (" + e.getMessage() + ")"); }
    }

    public static void main(String[] a) throws Exception {
        File root = new File(a[0]); if (!root.isDirectory() && !root.mkdirs()) throw new IOException(root.toString());
        byte[] ctrVector = NcaCrypto.bktrCtr(CTR_KEY, hex("0102030405060708"), 0x2468ace0, 0x1230,
                hex("00112233445566778899aabbccddeeff"));
        check(hex(ctrVector, 16).equals("02d5d2dd7e5f294bb791614157fcce44"), "BKTR AES-CTR-Ex IV and offset order");
        byte[] game = gameNsp(0, "same content".getBytes(StandardCharsets.UTF_8), false, true); File nsp = new File(root, "game.nsp"); Files.write(nsp.toPath(), game); File xci = new File(root, "game.xci"); Files.write(xci.toPath(), xci(game));
        SwitchKeys.KeySet keys = directKeys(false); SwitchKeys.setCurrent(keys); Nup n = Nup.open(nsp); check(n.encryptedContainer(), "encrypted NSP detected"); check(n.base() != null, "encrypted base"); check(Arrays.equals(n.read(n.lookup(n.base(), "romfs/game.bin"), -1), "same content".getBytes(StandardCharsets.UTF_8)), "mixed XTS/CTR read");
        File out = new File(root, "materialized"); check(Nup.materializeForTools(nsp, out).equals(out), "materialize output"); check(new File(out, "base/romfs/game.bin").isFile(), "materialized RomFS");
        SwitchKeys.setCurrent(keys); Nup nx = Nup.open(xci); check(nx.base() != null && nx.encryptedContainer(), "encrypted XCI"); check(Arrays.equals(nx.read(nx.lookup(nx.base(), "romfs/game.bin"), -1), "same content".getBytes(StandardCharsets.UTF_8)), "XCI read"); File xciOut = new File(root, "xci-materialized"); check(Nup.materializeForTools(xci, xciOut).equals(xciOut), "XCI takes precedence over an identical NSP companion");
        File xciGroup = new File(root, "xci-group"); if (!xciGroup.mkdirs()) throw new IOException(xciGroup.toString()); File xciBase = new File(xciGroup, "base.xci"); Files.write(xciBase.toPath(), xci(game)); File xciUpdate = new File(xciGroup, "update.nsp"); Files.write(xciUpdate.toPath(), gameNsp(131072, "xci update".getBytes(StandardCharsets.UTF_8), false, true)); File xciTree = new File(xciGroup, "tree"); Nup.materializeForTools(xciBase, xciTree); check(new File(xciTree, "updates/131072/romfs/game.bin").isFile(), "XCI finds an update NSP companion"); File updateTree = new File(xciGroup, "update-picked-tree"); Nup.materializeForTools(xciUpdate, updateTree); check(new File(updateTree, "base/romfs/game.bin").isFile() && new File(updateTree, "updates/131072/romfs/game.bin").isFile(), "picking an encrypted update NSP finds the base XCI");
        // The Android picker can attach an update that is not beside the selected base. This provider is the JVM stand-in for NupLinks.
        File explicit = new File(root, "explicit-selection"); if (!explicit.mkdirs()) throw new IOException(explicit.toString()); File explicitBase = new File(explicit, "selected-base.nsp"); Files.write(explicitBase.toPath(), gameNsp(0, "explicit base".getBytes(StandardCharsets.UTF_8), false, true)); File explicitUpdate = new File(root, "selected-update.nsp"); Files.write(explicitUpdate.toPath(), gameNsp(131072, "explicit update".getBytes(StandardCharsets.UTF_8), false, true));
        Nup.companionProvider = f -> f.getAbsoluteFile().equals(explicitBase.getAbsoluteFile()) ? List.of(explicitUpdate) : List.of();
        try { check(Nup.matchesUpdate(Nup.open(explicitBase), Nup.open(explicitUpdate)), "explicit update matches the base program identity"); File explicitTree = new File(root, "explicit-tree"); Nup.materializeForTools(explicitBase, explicitTree); check(new File(explicitTree, "base/romfs/game.bin").isFile() && new File(explicitTree, "updates/131072/romfs/game.bin").isFile(), "explicit base then update selection is materialized"); } finally { Nup.companionProvider = null; }

        // A real application patch: its Program NCA has an AES-CTR-Ex/BKTR
        // RomFS, the relocation and subsection tables are followed by padding,
        // and it is readable only when paired with the selected base.
        File bktrDir = new File(root, "bktr"); if (!bktrDir.mkdirs()) throw new IOException(bktrDir.toString());
        File bktrBaseFile = new File(bktrDir, "sonic-base.nsp"), bktrPatchFile = new File(bktrDir, "sonic-141.nsp");
        Files.write(bktrBaseFile.toPath(), gameNsp(0, "base bytes".getBytes(StandardCharsets.UTF_8), false, true));
        Files.write(bktrPatchFile.toPath(), patchNsp(393216, "base bytes".getBytes(StandardCharsets.UTF_8), "patch data".getBytes(StandardCharsets.UTF_8)));
        SwitchKeys.setCurrent(keys); Nup bktrBase = Nup.open(bktrBaseFile);
        try { Nup.open(bktrPatchFile); throw new AssertionError("BKTR update opened without its base"); }
        catch (Nsp.Refused e) { check(e.plain.equals(Nsp.BASE_REQUIRED), "BKTR update asks for its base: " + e.getMessage()); }
        Nup bktrUpdate = Nup.open(bktrPatchFile, bktrBase); check(Nup.matchesUpdate(bktrBase, bktrUpdate), "BKTR update matches selected base");
        Nup.Node patched = bktrUpdate.lookup(bktrUpdate.find("update/393216"), "romfs/game.bin");
        check(Arrays.equals(bktrUpdate.read(patched, -1), "patch data".getBytes(StandardCharsets.UTF_8)), "BKTR virtual RomFS reads patched bytes");
        File bktrTree = new File(bktrDir, "tree"); Nup.materializeForTools(bktrBaseFile, bktrTree); check(new File(bktrTree, "updates/393216/romfs/game.bin").isFile(), "BKTR update materializes beside its base");

        expect(nsp, null, Nsp.ENCRYPTED); expect(nsp, SwitchKeys.parse("header_key = " + hex(new byte[32], 32) + "\nkey_area_key_application_00 = " + hex(new byte[16], 16) + "\n"), SwitchKeys.KEYS_WRONG);
        File derived = new File(root, "derived.nsp"); Files.write(derived.toPath(), gameNsp(0, "derived".getBytes(StandardCharsets.UTF_8), false, true, false, derivedHeaderKey(), derivedAreaKey(), 0)); SwitchKeys.setCurrent(derivedKeys()); check(Nup.open(derived).base() != null, "derived prod.keys keys");
        File revision = new File(root, "revision.nsp"); Files.write(revision.toPath(), gameNsp(0, "revision".getBytes(StandardCharsets.UTF_8), false, true, false, HEADER_KEY, REVISION_AREA_KEY, 2)); SwitchKeys.setCurrent(revisionKeys()); check(Nup.open(revision).base() != null, "crypto revision key area");

        File rights = new File(root, "rights.nsp"); Files.write(rights.toPath(), gameNsp(0, "rights".getBytes(StandardCharsets.UTF_8), true, false)); SwitchKeys.KeySet rk = directKeys(true); SwitchKeys.setCurrent(rk); check(Nup.open(rights).base() != null, "rights-ID title key"); expect(rights, SwitchKeys.parse("header_key = " + hex(HEADER_KEY, 32) + "\nkey_area_key_application_00 = " + hex(AREA_KEY, 16) + "\ntitlekek_00 = " + hex(TITLE_KEK, 16) + "\n"), SwitchKeys.TITLE_KEY_MISSING); expect(rights, SwitchKeys.parse("header_key = " + hex(HEADER_KEY, 32) + "\nkey_area_key_application_00 = " + hex(AREA_KEY, 16) + "\ntitlekek_00 = " + hex(TITLE_KEK, 16) + "\n" + hex(RIGHTS, 16) + " = " + hex(new byte[16], 16) + "\n"), SwitchKeys.KEYS_WRONG);

        File sameSource = new File(root, "same-source.nsp"); Files.write(sameSource.toPath(), gameNsp(0, "same source".getBytes(StandardCharsets.UTF_8), false, true, true)); SwitchKeys.setCurrent(keys); try { Nup.materializeForTools(sameSource, new File(root, "same-source-out")); throw new AssertionError("duplicate package records opened"); } catch (IOException e) { check(e.getMessage().contains("two package records map"), "same-source duplicate is actionable: " + e.getMessage()); }

        // Two identical update containers are one source by content; a same-key update with different RomFS content is refused, never silently selected.
        File aDir = new File(root, "precedence"); if (!aDir.mkdirs()) throw new IOException(aDir.toString()); Files.write(new File(aDir, "base.nsp").toPath(), gameNsp(0, "base".getBytes(StandardCharsets.UTF_8), false, true)); byte[] up = gameNsp(131072, "update-a".getBytes(StandardCharsets.UTF_8), false, true); Files.write(new File(aDir, "update-a.nsp").toPath(), up); Files.write(new File(aDir, "update-b.nsp").toPath(), up); SwitchKeys.setCurrent(keys); File merged = new File(aDir, "merged"); Nup.materializeForTools(new File(aDir, "base.nsp"), merged); check(new File(merged, "updates/131072/romfs/game.bin").isFile(), "identical update precedence"); Files.write(new File(aDir, "update-c.nsp").toPath(), gameNsp(131072, "update-c".getBytes(StandardCharsets.UTF_8), false, true)); try { Nup.materializeForTools(new File(aDir, "base.nsp"), new File(aDir, "conflict")); throw new AssertionError("conflicting update opened"); } catch (IOException e) { check(e.getMessage().contains("conflicting container packages"), "conflicting duplicate is actionable: " + e.getMessage()); }
        System.out.println("ok encrypted " + checks);
    }
}
