package dev.nxnative.android;

import java.io.EOFException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The read-only XCI game-card reader. An XCI has a signed 0x200-byte header, a root HFS0 at the header's offset, and HFS0 partitions (normally
 * {@code update}, {@code normal}, {@code secure} and {@code logo}). The secure partition's NCA entries are handed to {@link Nsp}, which exposes the same
 * ExeFS/RomFS package tree as an NSP. NCA3 headers and sections are decrypted on demand with the user's imported keys; no key material is bundled and the
 * XCI itself is never modified or unpacked.</p>
 */
final class Xci {
    private Xci() {}

    private static final long MAGIC_HEAD = 0x44414548L; // little-endian "HEAD"
    private static final long MAGIC_HFS0 = 0x30534648L; // little-endian "HFS0"
    private static final int HEADER_SIZE = 0x200;
    private static final int MAX_FILES = 1 << 20;

    /** An XCI-specific form of the existing user-facing container refusal. */
    static final class Refused extends Nsp.Refused {
        private static final long serialVersionUID = 1L;
        Refused(String plain, String detail) { super(plain, detail); }
        Refused(String plain, String detail, Throwable cause) { super(plain, detail, cause); }
    }

    static final String ENCRYPTED = "This XCI contains encrypted retail NCAs. Import your own prod.keys in Settings › Switch keys, then open the XCI again.";
    static final String NOT_XCI = "This file is not an XCI (it has no HEAD game-card header), although its name ends in .xci. It may be another kind of file, or a download that did not finish.";
    static final String CUT_OFF = "This XCI is incomplete or damaged (the game-card header or HFS0 tables end too early). Copy or dump it again, and check the file's size.";
    static final String NO_GAME = "This XCI has no readable game content. Its secure partition has no complete plaintext game package.";
    static final String PATCH = "This XCI contains an update patch rather than a complete game package. Use the base game XCI with a prepared update dump, or prepare a complete dump.";

    /** The XCI TOC (synthetic NUP) for a source in r. */
    static Nsp.Built build(Nup.Source r, String name) throws IOException {
        return build(r, name, SwitchKeys.current());
    }

    static Nsp.Built build(Nup.Source r, String name, SwitchKeys.KeySet keys) throws IOException {
        try {
            byte[] h = read(r, 0, HEADER_SIZE, name + ": XCI header");
            if (u32(h, 0x100) != MAGIC_HEAD) throw new Refused(NOT_XCI, NOT_XCI + " (" + name + ")");

            long rootOff = u64(h, 0x130);
            long rootHeaderSize = u64(h, 0x138);
            need(rootOff >= HEADER_SIZE && rootOff <= r.size && rootHeaderSize >= 0x10 && rootHeaderSize <= r.size - rootOff,
                    name + ": the XCI root HFS0 header is outside the file");
            List<Nsp.Ent> root = hfs(r, rootOff, r.size - rootOff, name + ": root HFS0");
            long actualRootHeaderSize = hfsHeaderSize(r, rootOff, r.size - rootOff, name + ": root HFS0");
            need(rootHeaderSize == actualRootHeaderSize, name + ": XCI header says root HFS0 header size " + rootHeaderSize + ", but it is " + actualRootHeaderSize);

            // Game-card content is normally in secure. Some development/test images put it in normal, so use normal only as a fallback. The update
            // partition is intentionally not merged: applying an NCA patch needs keys and a filesystem patcher, and would not make an update-only XCI
            // launchable as a base game.
            Nsp.Ent secure = partition(root, "secure");
            Nsp.Ent normal = partition(root, "normal");
            List<Nsp.Ent> entries = secure == null ? new ArrayList<>() : ncaEntries(r, secure, name + ": secure HFS0");
            if (!hasMeta(entries) && normal != null) {
                List<Nsp.Ent> fallback = ncaEntries(r, normal, name + ": normal HFS0");
                if (!fallback.isEmpty()) entries = fallback;
            }
            if (entries.isEmpty()) throw new Refused(NO_GAME, name + ": secure/normal has no .nca files");
            if (!hasMeta(entries)) throw new Refused(NO_GAME, name + ": secure/normal has no *.cnmt.nca content metadata");

            try {
                return Nsp.buildEntries(r, name, entries, keys);
            } catch (Refused e) {
                throw e;
            } catch (Nsp.Refused e) {
                if (e.plain == Nsp.ENCRYPTED)
                    throw new Refused(ENCRYPTED, name + ": " + e.getMessage(), e);
                if (e.plain == Nsp.KEYS_MISSING || e.plain == Nsp.KEYS_WRONG || e.plain == SwitchKeys.KEYS_MALFORMED || e.plain == SwitchKeys.TITLE_KEY_MISSING)
                    throw new Refused(e.plain, name + ": " + e.getMessage(), e);
                if (e.plain == Nsp.PATCH) throw new Refused(PATCH, name + ": " + e.getMessage(), e);
                if (e.plain == Nsp.CRYPTO_UNSUPPORTED) throw new Refused(e.plain, name + ": " + e.getMessage(), e);
                throw new Refused(CUT_OFF, name + ": " + e.getMessage(), e);
            }
        } catch (Refused e) {
            throw e;
        } catch (EOFException | RuntimeException e) {
            throw new Refused(CUT_OFF, name + ": " + e, e);
        } catch (IOException e) {
            throw new Refused(CUT_OFF, e.getMessage(), e);
        }
    }

    /** Whether an HFS0 list contains a content metadata NCA. */
    private static boolean hasMeta(List<Nsp.Ent> entries) {
        for (Nsp.Ent e : entries) if (e.name.toLowerCase(Locale.ROOT).endsWith(".cnmt.nca")) return true;
        return false;
    }

    /** Root partition by its exact HFS0 file name. */
    private static Nsp.Ent partition(List<Nsp.Ent> root, String wanted) {
        for (Nsp.Ent e : root) if (e.name.equals(wanted)) return e;
        return null;
    }

    /** The NCAs in one nested HFS0, with duplicate names refused rather than silently selecting one. */
    private static List<Nsp.Ent> ncaEntries(Nup.Source r, Nsp.Ent partition, String what) throws IOException {
        List<Nsp.Ent> all = hfs(r, partition.off, partition.size, what);
        List<Nsp.Ent> out = new ArrayList<>();
        Set<String> names = new HashSet<>();
        for (Nsp.Ent e : all) {
            if (!e.name.toLowerCase(Locale.ROOT).endsWith(".nca")) continue;
            if (!names.add(e.name)) throw new IOException(what + ": NCA " + e.name + " occurs twice");
            out.add(e);
        }
        return out;
    }

    /** The HFS0 header size at base. Used to compare the root header-size field in the XCI header. */
    private static long hfsHeaderSize(Nup.Source r, long base, long size, String what) throws IOException {
        byte[] h = read(r, base, 0x10, what);
        need(u32(h, 0) == MAGIC_HFS0, what + ": no HFS0 magic");
        long count = u32(h, 4), strings = u32(h, 8);
        need(count <= MAX_FILES && count <= (size - 0x10) / 0x40 && strings <= size - 0x10 - 0x40 * count,
                what + ": the HFS0 header is cut off");
        return 0x10 + 0x40 * count + strings;
    }

    /** Reads an HFS0 table and turns each file offset into an absolute source extent. */
    private static List<Nsp.Ent> hfs(Nup.Source r, long base, long size, String what) throws IOException {
        need(base >= 0 && size >= 0 && base <= r.size && size <= r.size - base, what + ": outside the XCI");
        byte[] h = read(r, base, 0x10, what);
        need(u32(h, 0) == MAGIC_HFS0, what + ": no HFS0 magic");
        long count = u32(h, 4), strings = u32(h, 8);
        need(count <= MAX_FILES && count <= (size - 0x10) / 0x40 && strings <= size - 0x10 - 0x40 * count,
                what + ": the HFS0 header is cut off");
        long header = 0x10 + 0x40 * count + strings;
        byte[] table = read(r, base + 0x10, 0x40 * count + strings, what);
        long data = base + header;
        List<Nsp.Ent> out = new ArrayList<>();
        Set<String> names = new HashSet<>();
        for (int i = 0; i < (int) count; i++) {
            int at = 0x40 * i;
            long off = u64(table, at), n = u64(table, at + 8), nameOff = u32(table, at + 0x10);
            need(nameOff < strings, what + ": file " + i + " has a name outside the string table");
            long end = nameOff;
            while (end < strings && table[(int) (0x40 * count + end)] != 0) end++;
            String fileName = new String(table, (int) (0x40 * count + nameOff), (int) (end - nameOff), StandardCharsets.UTF_8);
            need(!fileName.isEmpty() && fileName.indexOf('/') < 0 && fileName.indexOf('\0') < 0 && names.add(fileName),
                    what + ": file " + i + " has a bad or repeated name");
            need(off <= size - header && n <= size - header - off, what + ": file " + fileName + " is outside the partition");
            Nsp.Ent e = new Nsp.Ent();
            e.name = fileName;
            e.off = data + off;
            e.size = n;
            out.add(e);
        }
        return out;
    }

    private static byte[] read(Nup.Source r, long off, long n, String what) throws IOException {
        need(off >= 0 && n >= 0 && off <= r.size && n <= r.size - off && n <= Integer.MAX_VALUE - 16,
                what + ": read outside the file");
        byte[] b = new byte[(int) n];
        r.read(off, b, 0, b.length);
        return b;
    }

    private static void need(boolean ok, String message) throws IOException {
        if (!ok) throw new IOException(message);
    }

    private static long u32(byte[] b, int at) { return Nup.u32(b, at); }
    private static long u64(byte[] b, int at) { return Nup.u64(b, at); }
}
