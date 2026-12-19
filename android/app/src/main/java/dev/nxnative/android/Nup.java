package dev.nxnative.android;

import java.io.Closeable;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A .nup game dump (android/NUP.md; the format's SPEC.md, 1.0-draft), read only, never written. {@link #open} checks the superblock and the TOC's SHA-256 (the TOC
 * is streamed through the hash, not kept) and keeps the package records; a package's tree (exefs/main, main.npdm, whether romfs/ has files) is then read from the
 * TOC by position. Files are read whole or by their first bytes, raw or zstd (Zstd); a whole read is checked against the file's SHA-256.
 * <p>
 * Naming (NUP.md "Naming a package"): {@code <file>.nup:<selector>[/<path>]} (also {@code .nsp} and {@code .xci}), split at the last container separator, with the selector {@code base}, {@code update/<version>}
 * or {@code addon/<16 hex digits>}. {@link #parse} reads one, {@link #spec} writes one. No Android classes: the JVM test runs it on the Mac.
 * <p>
 * Reading goes through a {@link Source}: a plain file, or, for a container the user picked with the system file picker (no path the app may open without All files
 * access: PickedNup), a descriptor from the {@link #opener} the app installs. Such a file has a stand-in path in app storage that names it wherever a path
 * names a game; nothing exists at that path.
 */
final class Nup {
    static final int BASE = 0, UPDATE = 1, ADDON = 2;
    static final long NONE = 0xFFFFFFFFL;
    static final String EXT = ".nup";
    /** A plaintext NSP (NSP Box) is read as a NUP file too: {@link Nsp} makes its TOC, its files are extents of it */
    static final String EXT_NSP = ".nsp";
    /** A plaintext XCI game-card image is read as a NUP file too: {@link Xci} walks its HFS0 partitions and {@link Nsp} makes its TOC */
    static final String EXT_XCI = ".xci";

    /** The container extension a file name ends with (".nup", ".nsp" or ".xci", lower case, with something before it), else null */
    static String extOf(String name) {
        if (name == null) return null;
        for (String e : new String[] {EXT, EXT_NSP, EXT_XCI}) if (name.endsWith(e) && name.length() > e.length()) return e;
        return null;
    }

    /** One package record */
    static final class Pkg {
        final int index, kind, flags;
        final long titleId, version, rootDir, exefsDir, romfsDir;
        long metaOffset, metaSize;   // where its meta block is (icon, name, version...), 0 if it has none

        Pkg(int index, long titleId, long rootDir, long exefsDir, long romfsDir, long version, int kind, int flags) {
            this.index = index;
            this.titleId = titleId;
            this.rootDir = rootDir;
            this.exefsDir = exefsDir;
            this.romfsDir = romfsDir;
            this.version = version;
            this.kind = kind;
            this.flags = flags;
        }

        /** This package's selector: base, update/&lt;version&gt;, addon/&lt;title ID, lower case&gt; (null for another kind) */
        String selector() {
            switch (kind) {
                case BASE: return "base";
                case UPDATE: return "update/" + version;
                case ADDON: return "addon/" + String.format(Locale.ROOT, "%016x", titleId);
                default: return null;
            }
        }
    }

    /** A directory or a file of the TOC */
    static final class Node {
        final boolean dir;
        final long index;   // into dirs[] or files[]
        final String name;
        final long size, extentOffset, extentSize, firstChild, childCount;
        final int codec;
        final byte[] sha256;

        Node(boolean dir, long index, String name, long size, long extentOffset, long extentSize, int codec, byte[] sha256, long firstChild, long childCount) {
            this.dir = dir;
            this.index = index;
            this.name = name;
            this.size = size;
            this.extentOffset = extentOffset;
            this.extentSize = extentSize;
            this.codec = codec;
            this.sha256 = sha256;
            this.firstChild = firstChild;
            this.childCount = childCount;
        }
    }

    /**
     * Where a .nup's bytes come from: a channel read by position (pread), its size, and what identifies its content for the caches (path or document, size, time).
     * close() closes the channel and what it came from (a file, or a descriptor the provider gave).
     */
    static final class Source implements Closeable {
        final FileChannel ch;
        final long size;
        final String key;
        private final Closeable owner;

        Source(FileChannel ch, long size, String key, Closeable owner) { this.ch = ch; this.size = size; this.key = key; this.owner = owner; }

        /** n bytes at pos into b[off..], all of them (EOFException when the file ends first) */
        void read(long pos, byte[] b, int off, int n) throws IOException {
            ByteBuffer bb = ByteBuffer.wrap(b, off, n);
            while (bb.hasRemaining()) {
                int k = ch.read(bb, pos + (bb.position() - off));
                if (k < 0) throw new EOFException("the file ends at byte " + (pos + bb.position() - off) + ", before byte " + (pos + n));
            }
        }

        @Override public void close() throws IOException {
            try { ch.close(); } finally { if (owner != null) owner.close(); }
        }
    }

    /** Opens container files that are not plain files (PickedNup: a document picked with the system file picker) */
    interface Opener {
        /** Whether f is one of its stand-in paths (then {@link #open} answers for it; nothing exists at f itself) */
        boolean owns(File f);

        /** f's bytes; an IOException with a sentence when it cannot be opened (moved, deleted, its permission taken back) */
        Source open(File f) throws IOException;
    }

    /** Extra container paths explicitly attached to a selected base, e.g. an update chosen in the follow-up picker. */
    interface CompanionProvider { List<File> companions(File game); }

    /** Set once per process by the app (NxApp); null on the JVM unless a test sets one */
    static volatile Opener opener;
    static volatile CompanionProvider companionProvider;

    /** Whether f is a picked container (read through the opener, not by its path) */
    static boolean picked(File f) {
        Opener o = opener;
        return f != null && o != null && o.owns(f);
    }

    /** f's source: the opener's for a picked container, else the file's */
    static Source source(File f) throws IOException {
        Opener o = opener;
        if (o != null && o.owns(f)) return o.open(f);
        if (!f.isFile()) throw new IOException(f + " is not a file");
        RandomAccessFile r = new RandomAccessFile(f, "r");
        try {
            return new Source(r.getChannel(), r.length(), f.getAbsolutePath() + "|" + r.length() + "|" + f.lastModified(), r);
        } catch (IOException | RuntimeException e) {
            r.close();
            throw e;
        }
    }

    final File file;
    /** Its source's key when it was read: what changes when the file does (BuildCheck's cache) */
    final String identity;
    final long fileSize, tocOffset, tocSize, blobOffset, dirCount, fileCount, poolOff, poolSize;
    final List<Pkg> packages;
    private final long offDir, offFile, offKids;
    private byte[] synth;   // an NSP/XCI's synthetic TOC; null for a .nup, whose TOC is read from the file
    private List<Nsp.FilePlan> synthFiles;   // the physical/decrypting view for each synthetic file record
    Nsp.BaseSpec baseSpec;  // the standalone Program RomFS this container can lend to a later BKTR update

    private Nup(File file, String identity, long fileSize, long tocOffset, long tocSize, long blobOffset, long dirCount, long fileCount, long poolOff, long poolSize,
                List<Pkg> packages) {
        this.file = file;
        this.identity = identity;
        this.fileSize = fileSize;
        this.tocOffset = tocOffset;
        this.tocSize = tocSize;
        this.blobOffset = blobOffset;
        this.dirCount = dirCount;
        this.fileCount = fileCount;
        this.poolOff = poolOff;
        this.poolSize = poolSize;
        this.packages = Collections.unmodifiableList(packages);
        offDir = 0x30 + 0x40L * packages.size();
        offFile = offDir + 0x18 * dirCount;
        offKids = offFile + 0x50 * fileCount;
    }

    /** Whether a path is a supported container by its name (ends with a lower-case .nup, .nsp or .xci) */
    static boolean isNup(File f) { return f != null && extOf(f.getName()) != null && !f.isDirectory(); }

    /** A supported container named with another case of its extension: the tools and the host would not take it */
    static boolean wrongCase(File f) { return f != null && extOf(f.getName()) == null && extOf(f.getName().toLowerCase(Locale.ROOT)) != null && f.isFile(); }

    // ---- Naming ----

    private static final Pattern SEL = Pattern.compile("(base|update/[0-9]+|addon/[0-9a-fA-F]{16})(/.*)?");

    /** A parsed name: the .nup's path, its selector (null: none, the default package) and the path after it ("" when none; no leading '/') */
    static final class Ref {
        final String path, selector, sub;

        Ref(String path, String selector, String sub) { this.path = path; this.selector = selector; this.sub = sub; }

        @Override public String toString() { return selector == null ? path : path + ":" + selector + (sub.isEmpty() ? "" : "/" + sub); }
    }

    /** null when the name has no package separator and does not end with a supported container extension; IllegalArgumentException for a bad selector */
    static Ref parse(String spec) {
        if (spec == null) return null;
        int k = -1;
        for (String e : new String[] {EXT, EXT_NSP, EXT_XCI}) k = Math.max(k, spec.lastIndexOf(e + ":"));
        if (k < 0) return extOf(spec) != null ? new Ref(spec, null, "") : null;
        // All three supported extensions are four characters, which keeps a path's byte-for-byte spelling intact.
        String path = spec.substring(0, k + EXT.length()), rest = spec.substring(k + EXT.length() + 1);
        if (rest.isEmpty()) return new Ref(path, null, "");
        Matcher m = SEL.matcher(rest);
        if (!m.matches()) throw new IllegalArgumentException("not a package of a container: \"" + rest + "\" (base, update/<version> or addon/<16 hex digits>)");
        String sel = m.group(1);
        if (sel.startsWith("addon/")) sel = sel.toLowerCase(Locale.ROOT);
        if (sel.startsWith("update/")) sel = "update/" + Long.parseLong(sel.substring(7));   // no leading zeros
        String sub = m.group(2) == null ? "" : m.group(2).substring(1);
        while (sub.endsWith("/")) sub = sub.substring(0, sub.length() - 1);
        return new Ref(path, sel, sub);
    }

    /** The selector of a game version as the tools number it: 0 is the base game, else its update */
    static String versionSelector(long version) { return version == 0 ? "base" : "update/" + version; }

    /** &lt;file&gt;.nup:&lt;selector&gt;[/&lt;sub&gt;] */
    static String spec(File nup, String selector, String sub) {
        return nup.getAbsolutePath() + ":" + selector + (sub == null || sub.isEmpty() ? "" : "/" + sub);
    }

    // ---- Opening ----

    private static final Map<String, Nup> cache = new LinkedHashMap<>(16, 0.75f, true);   // least recently used first: an NSP's companions are opened beside it
    private static final Map<String, Nup> resolvedBases = new LinkedHashMap<>();

    /** The .nup checked (superblock, TOC SHA-256); cached by path (or picked document), size and time, so a card's checks do not hash the TOC again */
    static Nup open(File f) throws IOException {
        Nup base;
        synchronized (resolvedBases) { base = resolvedBases.get(f.getAbsoluteFile().getPath()); }
        try {
            return open(f, base);
        } catch (Nsp.Refused e) {
            // An update picked on its own is still usable when its matching base
            // package is beside it. Try sibling bases only after the normal
            // no-base parse has identified this as a base-required package; a
            // malformed or unsupported NCA must keep its original refusal.
            if (base != null || !Nsp.BASE_REQUIRED.equals(e.plain)) throw e;
            Nup sibling = siblingBase(f);
            if (sibling == null) throw e;
            return open(f, sibling);
        }
    }

    /** Finds a sibling base that can actually satisfy this update's BKTR view. */
    private static Nup siblingBase(File update) {
        File parent = update == null ? null : update.getAbsoluteFile().getParentFile();
        File[] files = parent == null ? null : parent.listFiles(f -> f.isFile() && !f.getAbsoluteFile().equals(update.getAbsoluteFile())
                && extOf(f.getName()) != null && !f.getName().startsWith("."));
        if (files == null) return null;
        Arrays.sort(files);
        for (File candidate : files) {
            try {
                // Probe candidates through the two-argument overload so a
                // patch sibling cannot recursively start its own sibling scan.
                // Only the outer selected update gets the automatic fallback.
                Nup base = open(candidate, null);
                if (base.baseSpec == null || base.base() == null) continue;
                try { return open(update, base); }
                catch (Nsp.Refused ignored) { /* different title or not a matching base */ }
                catch (IOException ignored) { /* candidate is not a usable base */ }
            } catch (IOException | RuntimeException ignored) {
                // A sibling of another game, DLC, or an unreadable file.
            }
        }
        return null;
    }

    /** Opens an application-patch NSP against the already opened matching base container. */
    static Nup open(File f, Nup base) throws IOException {
        Nup n;
        String key;
        try (Source src = source(f)) {
            key = f.getAbsolutePath() + "|" + src.key + "|keys=" + SwitchKeys.generation()
                    + (base == null ? "|base=none" : "|base=" + base.identity);
            synchronized (cache) {
                n = cache.get(key);
                if (n != null) {
                    if (base != null) synchronized (resolvedBases) { resolvedBases.put(f.getAbsoluteFile().getPath(), base); }
                    return n;
                }
            }
            n = read(f, src, true, base);
        }
        synchronized (cache) {
            cache.put(key, n);
            while (cache.size() > 8) cache.remove(cache.keySet().iterator().next());
        }
        if (base != null) synchronized (resolvedBases) {
            resolvedBases.put(f.getAbsoluteFile().getPath(), base);
            while (resolvedBases.size() > 16) resolvedBases.remove(resolvedBases.keySet().iterator().next());
        }
        return n;
    }

    /** Only the superblock and the package records, TOC not hashed: quick, for the UI's "is it a dump" (never for what is read from it) */
    static Nup peek(File f) throws IOException { return peek(f, null); }

    static Nup peek(File f, Nup base) throws IOException {
        if (f.getName().endsWith(EXT_NSP) || f.getName().endsWith(EXT_XCI)) return open(f, base);   // NSP/XCI TOCs are synthesized from the container and kept
        try (Source src = source(f)) {
            return read(f, src, false, base);
        }
    }

    private static Nup read(File f, Source r, boolean verify, Nup base) throws IOException {
        {
            long len = r.size;
            boolean nsp = f.getName().endsWith(EXT_NSP);
            boolean xci = f.getName().endsWith(EXT_XCI);
            if (len < 0x80) {
                if (nsp) throw new Nsp.Refused(Nsp.NOT_NSP, f.getName() + " is too short for an NSP");
                if (xci) throw new Xci.Refused(Xci.NOT_XCI, f.getName() + " is too short for an XCI");
                throw new IOException(f.getName() + " is too short for a .nup");
            }
            byte[] sb = new byte[0x80];
            r.read(0, sb, 0, sb.length);
            if (xci) {
                // XCI's HEAD magic is at 0x100, outside this quick prefix. Xci.build reads and validates the complete game-card header.
                Nsp.Built bt = Xci.build(r, f.getName(), SwitchKeys.current());
                Nup n = new Nup(f, r.key, len, 0, bt.toc.length, 0, bt.dirs, bt.fileCount, bt.poolOff, bt.poolSize, bt.packages);
                n.synth = bt.toc;
                n.synthFiles = bt.files;
                if (bt.baseData != null) n.baseSpec = new Nsp.BaseSpec(n, bt.baseData);
                return n;
            }
            if (sb[0] == 'P' && sb[1] == 'F' && sb[2] == 'S' && sb[3] == '0') {   // a plaintext NSP (Nsp): its TOC is made from it and kept in memory
                Nsp.Built bt = Nsp.build(r, f.getName(), SwitchKeys.current(), base);
                Nup n = new Nup(f, r.key, len, 0, bt.toc.length, 0, bt.dirs, bt.fileCount, bt.poolOff, bt.poolSize, bt.packages);
                n.synth = bt.toc;
                n.synthFiles = bt.files;
                if (bt.baseData != null) n.baseSpec = new Nsp.BaseSpec(n, bt.baseData);
                return n;
            }
            if (sb[0] != 'N' || sb[1] != 'U' || sb[2] != 'P')
                throw nsp ? new Nsp.Refused(Nsp.NOT_NSP, f.getName() + " is not an NSP (no PFS0 header)") : new IOException(f.getName() + " is not a .nup (no NUP magic)");
            if (sb[3] != 1) throw new IOException(f.getName() + " is .nup format " + (sb[3] & 0xff) + "; this app reads format 1");
            int headerSize = u16(sb, 4);
            long tocOff = u64(sb, 8), tocSize = u64(sb, 0x10), blob = u64(sb, 0x38), size = u64(sb, 0x40);
            long pkgCount = u32(sb, 0x48), flags = u32(sb, 0x4C);
            if (headerSize < 0x80) throw new IOException(f.getName() + ": header size " + headerSize);
            if (tocOff != headerSize) throw new IOException(f.getName() + ": the TOC is not right after the header");
            if ((blob & 15) != 0 || tocSize < 0x30 || blob < tocOff + tocSize) throw new IOException(f.getName() + ": the TOC and blob offsets do not fit");
            if (size != len) throw new IOException(f.getName() + " is " + len + " bytes, its header says " + size + ": it is incomplete (still being copied?) or damaged");
            if (flags != 0) throw new IOException(f.getName() + " has flags " + flags + " this app does not know");
            if (pkgCount < 1 || pkgCount > 65536) throw new IOException(f.getName() + " has " + pkgCount + " packages");
            if (0x30 + 0x40 * pkgCount > tocSize) throw new IOException(f.getName() + ": the package records do not fit in the TOC");
            byte[] head = new byte[(int) (0x30 + 0x40 * pkgCount)];
            r.read(tocOff, head, 0, head.length);
            if (verify) {
                MessageDigest h = sha256();
                h.update(head);
                byte[] buf = new byte[1 << 16];
                long at = tocOff + head.length, left = tocSize - head.length;
                while (left > 0) {
                    int n = (int) Math.min(buf.length, left);
                    try { r.read(at, buf, 0, n); } catch (EOFException e) { throw new IOException(f.getName() + ": the TOC ends early"); }
                    h.update(buf, 0, n);
                    at += n;
                    left -= n;
                }
                if (!Arrays.equals(h.digest(), Arrays.copyOfRange(sb, 0x18, 0x38)))
                    throw new IOException(f.getName() + ": its table of contents does not match its SHA-256: the file is damaged");
            }
            if (head[0] != 'T' || head[1] != 'O' || head[2] != 'C' || head[3] != 1) throw new IOException(f.getName() + ": no TOC magic");
            if (u32(head, 4) != pkgCount) throw new IOException(f.getName() + ": the TOC and the header count different packages");
            long dirs = u64(head, 8), files = u64(head, 0x10), poolOff = u64(head, 0x18), poolSize = u64(head, 0x20);
            long kidsEnd = 0x30 + 0x40 * pkgCount + 0x18 * dirs + 0x50 * files;
            if (dirs > tocSize / 0x18 || files > tocSize / 0x50 || kidsEnd > tocSize || poolOff < kidsEnd || poolOff + poolSize > tocSize)
                throw new IOException(f.getName() + ": the TOC's tables do not fit in it");
            List<Pkg> pk = new ArrayList<>();
            int bases = 0;
            for (int i = 0; i < pkgCount; i++) {
                int o = 0x30 + 0x40 * i;
                int kind = head[o + 0x18] & 0xff;
                if (kind >= 5) throw new IOException(f.getName() + ": package " + i + " is of kind " + kind + ", which this app does not know");
                Pkg p = new Pkg(i, u64(head, o), u32(head, o + 8), u32(head, o + 0xC), u32(head, o + 0x10), u32(head, o + 0x14), kind, head[o + 0x19] & 0xff);
                for (long d : new long[] {p.rootDir, p.exefsDir, p.romfsDir})
                    if (d != NONE && d >= dirs) throw new IOException(f.getName() + ": package " + i + " names a directory past the table");
                if (p.rootDir == NONE) throw new IOException(f.getName() + ": package " + i + " has no root");
                long mo = u64(head, o + 0x20), ms = u32(head, o + 0x28);
                if (mo != 0 && ms != 0 && ms <= META_MAX && mo + ms <= len) { p.metaOffset = mo; p.metaSize = ms; }   // a block that doesn't fit is just ignored, it's only used for display
                if (kind == BASE) bases++;
                pk.add(p);
            }
            if (bases > 1) throw new IOException(f.getName() + " has " + bases + " base packages");
            return new Nup(f, r.key, len, tocOff, tocSize, blob, dirs, files, poolOff, poolSize, pk);
        }
    }

    // ---- NSPs beside an NSP ----

    /**
     * The other NSPs in an NSP game's folder that are of the same game (NSP Box writes each version of a game and each DLC as an NSP of its own), found by what they
     * hold, whatever they are called: a game snapshot with the same program ID, a DLC whose title ID is the game's plus 0x1000 plus an index of 1 to 2000. Explicitly
     * attached containers (the launcher records an update selected after its base picker) are included even when they are not beside the base. When the picked file is
     * an update-only NSP, a matching base package in a complete sibling container is included too, so picking the update works like picking the base. Sorted by path.
     * Empty for a .nup (it holds its own updates and add-ons), for an NSP that is a DLC itself, and for one that cannot be read; a sibling that cannot be read is
     * left out
     */
    static List<Nup> companions(File game) {
        List<Nup> out = new ArrayList<>();
        if (game == null || extOf(game.getName()) == null) return out;   // a game finds the NUP files and NSPs beside it (an update, DLC)
        File parent = game.getAbsoluteFile().getParentFile();
        File[] l = parent == null ? null : parent.listFiles(f -> f.isFile() && extOf(f.getName()) != null && !f.getName().startsWith("."));
        List<File> candidates = new ArrayList<>();
        Set<String> candidatePaths = new HashSet<>();
        Set<String> explicitPaths = new HashSet<>();
        if (l != null) for (File f : l) if (candidatePaths.add(f.getAbsoluteFile().getPath())) candidates.add(f);
        CompanionProvider provider = companionProvider;
        if (provider != null) {
            try {
                List<File> extra = provider.companions(game);
                if (extra != null) for (File f : extra) {
                    if (f == null || extOf(f.getName()) == null) continue;
                    String path = f.getAbsoluteFile().getPath();
                    explicitPaths.add(path);
                    if (candidatePaths.add(path)) candidates.add(f);
                }
            } catch (RuntimeException ignored) { /* a stale explicit link must not hide normal sibling discovery */ }
        }
        if (candidates.isEmpty()) return out;
        long app;
        boolean full;   // the game has a base package: the updates of a .nup beside it are versions of it (else they are games of their own)
        Nup me;
        try {
            me = open(game);
            if (me.base() == null && me.newest() == null) return out;
            full = me.base() != null;
            app = Long.parseUnsignedLong(me.programId(), 16);
        } catch (IOException | RuntimeException e) {
            return out;
        }
        Collections.sort(candidates);
        for (File f : candidates) {
            if (f.getAbsoluteFile().equals(game.getAbsoluteFile())) continue;
            try {
                Nup n;
                try {
                    n = peek(f);   // ordinary snapshots and DLCs do not need a base
                } catch (Nsp.Refused e) {
                    if (!Nsp.BASE_REQUIRED.equals(e.plain) || me.baseSpec == null) throw e;
                    n = peek(f, me);   // a retail patch is opened only over this selected matching base
                }
                boolean explicit = explicitPaths.contains(f.getAbsoluteFile().getPath());
                boolean completeContainer = f.getName().endsWith(EXT) || f.getName().endsWith(EXT_XCI);
                Pkg siblingBase = n.base();
                boolean sameBase = siblingBase != null && siblingBase.titleId == app;
                if (!explicit && completeContainer && siblingBase != null && !(sameBase && !full))
                    continue;   // an explicitly selected update wins over the normal complete-container sibling filter
                boolean mine = false;
                for (Pkg p : n.packages) {
                    long idx = p.titleId - app - 0x1000;
                    if (p.kind == ADDON && idx > 0 && idx <= 2000) mine = true;
                    else if ((p.kind == BASE || p.kind == UPDATE) && p.titleId == app
                            && (full || !completeContainer || p.kind == BASE && sameBase)) mine = true;
                }
                if (mine) out.add(n);
            } catch (IOException | RuntimeException e) {
                // not a NUP file of this game
            }
        }
        return out;
    }

    /** The file that holds a package of a game: the game's own, else the companion NSP that has it (null selector: the game's own) */
    static File holder(File game, String selector) {
        if (selector == null || extOf(game.getName()) == null) return game;
        try {
            if (open(game).find(selector) != null) return game;
        } catch (IOException e) {
            return game;
        }
        for (Nup n : companions(game)) if (n.find(selector) != null) return n.file;
        return game;
    }

    // ---- Packages ----

    Pkg base() {
        for (Pkg p : packages) if (p.kind == BASE) return p;
        return null;
    }

    List<Pkg> of(int kind) {
        List<Pkg> out = new ArrayList<>();
        for (Pkg p : packages) if (p.kind == kind) out.add(p);
        return out;
    }

    /** The package a selector names, null when none (NUP.md: an error for the caller to say) */
    Pkg find(String selector) {
        for (Pkg p : packages) if (selector.equals(p.selector())) return p;
        return null;
    }

    /** No selector: the highest-version update, else the base */
    Pkg newest() {
        Pkg best = null;
        for (Pkg p : packages) if (p.kind == UPDATE && (best == null || p.version > best.version)) best = p;
        return best != null ? best : base();
    }

    /** Whether update is a complete update package for base, by each container's program identity. */
    static boolean matchesUpdate(Nup base, Nup update) throws IOException {
        return base != null && update != null && base.base() != null && !update.of(UPDATE).isEmpty()
                && base.programId().equalsIgnoreCase(update.programId());
    }

    /** The package a name's selector picks (null selector: newest) */
    Pkg resolve(String selector) { return selector == null ? newest() : find(selector); }

    /**
     * The game's program ID (16 upper-case hex digits): the base package's main.npdm (its ACI0, as for a folder), else the base's record, else the first
     * update's (an update-only .nup). The NPDM is what the folder path reads; the record is the dump tool's verbatim ID
     */
    String programId() throws IOException {
        Pkg p = base();
        if (p == null) p = newest();
        if (p == null) throw new IOException(file.getName() + " has neither a base package nor an update");
        Node npdm = lookup(p, "exefs/main.npdm");
        if (npdm != null && !npdm.dir) return Pack.programId(read(npdm, -1), file.getName() + ":" + p.selector() + "/exefs/main.npdm");
        return String.format(Locale.ROOT, "%016X", p.titleId);
    }

    // ---- The tree ----

    private Node node(Source r, long id) throws IOException {
        if (id < dirCount) {
            byte[] b = toc(r, offDir + 0x18 * id, 0x18);
            return new Node(true, id, name(r, u32(b, 0), u32(b, 4)), 0, 0, 0, 0, null, u32(b, 8), u32(b, 12));
        }
        long fi = id - dirCount;
        if (fi >= fileCount) throw new IOException(file.getName() + ": node " + id + " past the tables");
        byte[] b = toc(r, offFile + 0x50 * fi, 0x50);
        long size = u64(b, 8), eo = u64(b, 0x10), es = u64(b, 0x18);
        int codec = b[0x40] & 0xff;
        if (codec > 1) throw new IOException(file.getName() + ": a file of codec " + codec + ", which this app does not read");
        if (es > 0 && (eo < blobOffset || eo + es > fileSize || eo + es < eo)) throw new IOException(file.getName() + ": a file's extent is outside the blob region");
        return new Node(false, fi, name(r, u32(b, 0), u32(b, 4)), size, eo, es, codec, Arrays.copyOfRange(b, 0x20, 0x40), 0, 0);
    }

    private String name(Source r, long off, long len) throws IOException {
        if (off + len > poolSize || len > 4096) throw new IOException(file.getName() + ": a name outside the string pool");
        return new String(toc(r, poolOff + off, (int) len), StandardCharsets.UTF_8);
    }

    private byte[] toc(Source r, long off, int n) throws IOException {
        if (off + n > tocSize) throw new IOException(file.getName() + ": a TOC read past its end");
        if (synth != null) return Arrays.copyOfRange(synth, (int) off, (int) off + n);
        byte[] b = new byte[n];
        r.read(tocOffset + off, b, 0, n);
        return b;
    }

    /** A directory's entries */
    List<Node> children(Node dir) throws IOException {
        List<Node> out = new ArrayList<>();
        if (!dir.dir) return out;
        try (Source r = source(file)) {
            long kids = (offKids + 4 * (dir.firstChild + dir.childCount));
            if (kids > poolOff) throw new IOException(file.getName() + ": a directory's children past the table");
            byte[] ids = toc(r, offKids + 4 * dir.firstChild, (int) (4 * dir.childCount));
            for (int i = 0; i < dir.childCount; i++) out.add(node(r, u32(ids, 4 * i)));
        }
        return out;
    }

    /** A directory by its index (a package's root, exefs or romfs) */
    Node dir(long index) throws IOException {
        if (index == NONE) return null;
        try (Source r = source(file)) {
            return node(r, index);
        }
    }

    /** The node at a path inside a package ("exefs/main", "romfs"), null when there is none. exefs and romfs go through the package record (SPEC §3.1.3) */
    Node lookup(Pkg p, String path) throws IOException {
        String[] parts = path.isEmpty() ? new String[0] : path.split("/");
        Node at;
        int i = 0;
        if (parts.length > 0 && parts[0].equals("exefs")) { at = dir(p.exefsDir); i = 1; }
        else if (parts.length > 0 && parts[0].equals("romfs")) { at = dir(p.romfsDir); i = 1; }
        else at = dir(p.rootDir);
        for (; at != null && i < parts.length; i++) {
            if (parts[i].isEmpty()) continue;
            Node next = null;
            for (Node c : children(at)) if (c.name.equals(parts[i])) { next = c; break; }
            at = next;
        }
        return at;
    }

    /** True when at least one file in this synthetic NSP/XCI needs on-device decryption before the native host can mount it. */
    boolean encryptedContainer() {
        if (synth == null || synthFiles == null) return false;
        for (Nsp.FilePlan p : synthFiles) if (p.encrypted()) return true;
        return false;
    }

    /** A stable digest of one package's paths and file contents, used only to arbitrate duplicate packages from different containers. */
    private byte[] packageFingerprint(Pkg p) throws IOException {
        List<FingerprintFile> files = new ArrayList<>();
        collectFingerprint(dir(p.rootDir), "", files);
        Collections.sort(files, (a, b) -> a.path.compareTo(b.path));
        MessageDigest all = sha256();
        for (FingerprintFile f : files) {
            byte[] path = f.path.getBytes(StandardCharsets.UTF_8);
            all.update(path);
            all.update((byte) 0);
            for (int i = 0; i < 8; i++) all.update((byte) (f.node.size >>> (8 * i)));
            MessageDigest content = sha256();
            hashTo(f.node, content);
            all.update(content.digest());
        }
        return all.digest();
    }

    private static final class FingerprintFile {
        final String path; final Node node;
        FingerprintFile(String path, Node node) { this.path = path; this.node = node; }
    }

    private void collectFingerprint(Node at, String path, List<FingerprintFile> out) throws IOException {
        for (Node child : children(at)) {
            String next = path.isEmpty() ? child.name : path + "/" + child.name;
            if (child.dir) collectFingerprint(child, next, out);
            else out.add(new FingerprintFile(next, child));
        }
    }

    private static boolean samePackage(Nup first, Pkg firstPackage, Nup second, Pkg secondPackage) throws IOException {
        return Arrays.equals(first.packageFingerprint(firstPackage), second.packageFingerprint(secondPackage));
    }

    /**
     * Materialises one package's complete synthetic tree into a private folder.
     * The Java plan decrypts random extents; the Python packer and the native
     * host cannot consume that Java view, so preparation uses this disposable
     * bridge. The source container is never modified.
     */
    void materializePackage(Pkg p, File destination) throws IOException {
        Node root = dir(p.rootDir);
        if (root == null || !root.dir) throw new IOException(file.getName() + ": " + p.selector() + " has no package root");
        if (destination.exists() ? !destination.isDirectory() : !destination.mkdirs()) throw new IOException("cannot create decrypted package " + destination);
        materializeChildren(root, destination);
    }

    /** Materialises only a package's RomFS for the native game's mount. */
    void materializeRomfs(Pkg p, File destination) throws IOException {
        Node root = dir(p.romfsDir);
        if (root == null || !root.dir) throw new IOException(file.getName() + ": " + p.selector() + " has no RomFS");
        if (destination.exists() ? !destination.isDirectory() : !destination.mkdirs()) throw new IOException("cannot create decrypted RomFS " + destination);
        materializeChildren(root, destination);
    }

    private static void safeName(String name) throws IOException {
        if (name == null || name.isEmpty() || name.equals(".") || name.equals("..") || name.indexOf('/') >= 0 || name.indexOf('\\') >= 0)
            throw new IOException("unsafe package path component " + name);
    }

    private void materializeChildren(Node dir, File destination) throws IOException {
        for (Node n : children(dir)) {
            safeName(n.name);
            File out = new File(destination, n.name);
            if (n.dir) {
                if (!out.isDirectory() && !out.mkdirs()) throw new IOException("cannot create decrypted directory " + out);
                materializeChildren(n, out);
            } else {
                if (n.size < 0) throw new IOException(n.name + " has a negative size");
                materializeFile(n, out);
            }
        }
    }

    /** Copies one file while checking a normal NUP's content hash; synthetic NSP/XCI files have no NUP hash. */
    private void materializeFile(Node n, File out) throws IOException {
        MessageDigest digest = synth == null ? sha256() : null;
        final long[] written = {0};
        try (java.io.FileOutputStream w = new java.io.FileOutputStream(out); Source r = source(file)) {
            Nsp.FilePlan plan = null;
            if (synth != null) {
                if (n.index < 0 || n.index >= synthFiles.size()) throw new IOException(file.getName() + ": synthetic file plan is missing");
                plan = synthFiles.get((int) n.index);
            }
            byte[] buf = new byte[1 << 20];
            if (synth != null) {
                for (long at = 0; at < n.size; at += buf.length) {
                    int k = (int) Math.min(buf.length, n.size - at);
                    plan.read(r, at, buf, 0, k);
                    w.write(buf, 0, k);
                    written[0] += k;
                }
            } else if (n.codec == 0) {
                if (n.extentSize != n.size) throw new IOException(n.name + ": a raw extent of another size than the file");
                for (long at = 0; at < n.size; at += buf.length) {
                    int k = (int) Math.min(buf.length, n.size - at);
                    r.read(n.extentOffset + at, buf, 0, k);
                    w.write(buf, 0, k);
                    digest.update(buf, 0, k);
                    written[0] += k;
                }
            } else {
                if (n.extentSize > Integer.MAX_VALUE - 16) throw new IOException(n.name + " is too large to materialise");
                byte[] z = new byte[(int) n.extentSize];
                r.read(n.extentOffset, z, 0, z.length);
                final MessageDigest outDigest = digest;
                Zstd.Sink sink = (b, off, len) -> {
                    w.write(b, off, len);
                    outDigest.update(b, off, len);
                    written[0] += len;
                };
                try {
                    Zstd.decodeTo(z, 0, z.length, STREAM_WINDOW, sink);
                } catch (IOException e) {
                    if (written[0] != 0 || e.getMessage() == null || !e.getMessage().contains(Zstd.WINDOW_TOO_LARGE)) throw e;
                    byte[] plain = Zstd.decode(z, 0, z.length, -1);
                    w.write(plain);
                    digest.update(plain);
                    written[0] = plain.length;
                }
            }
            if (written[0] != n.size) throw new IOException(n.name + ": materialised " + written[0] + " bytes, the TOC says " + n.size);
            if (digest != null && !Arrays.equals(digest.digest(), n.sha256)) throw new IOException(file.getName() + ": " + n.name + " does not match its SHA-256: the file is damaged");
            w.getFD().sync();
        }
    }

    /**
     * Returns dump when it is already a folder or a readable, entirely
     * plaintext container tree. If the selected container or one of its
     * companions is encrypted, writes a complete folder-shaped, atomically
     * renamed bridge containing the base, updates and add-ons found in the
     * group. Companions include files explicitly attached by the launcher after
     * its base-then-update picker as well as content-matched siblings. A marker
     * makes repeated shader/pack steps reuse the same key material and source snapshot.
     */
    static File materializeForTools(File dump, File destination) throws IOException {
        if (!isNup(dump)) return dump;
        Nup first = open(dump);
        List<Nup> all = new ArrayList<>();
        all.add(first);
        for (Nup n : companions(dump)) {
            boolean seen = false;
            for (Nup x : all) if (x.file.getAbsoluteFile().equals(n.file.getAbsoluteFile())) { seen = true; break; }
            if (!seen) all.add(n);
        }
        boolean encrypted = false;
        for (Nup n : all) if (n.encryptedContainer()) { encrypted = true; break; }
        if (!encrypted) return dump;
        StringBuilder stamp = new StringBuilder("nsp-tools-tree-1\nkeys=").append(SwitchKeys.fingerprint(SwitchKeys.current())).append('\n');
        for (Nup n : all) stamp.append(n.file.getAbsolutePath()).append('\t').append(n.identity).append('\n');
        File marker = new File(destination, ".complete");
        if (marker.isFile()) {
            try {
                String old = new String(java.nio.file.Files.readAllBytes(marker.toPath()), StandardCharsets.UTF_8);
                if (old.equals(stamp.toString())) return destination;
            } catch (IOException ignored) { /* rebuild below */ }
        }
        File partial = new File(destination.getPath() + ".partial");
        deleteTree(destination); deleteTree(partial);
        if (!partial.mkdirs()) throw new IOException("cannot create decrypted source " + partial);
        Map<String, InstalledPackage> installed = new LinkedHashMap<>();
        for (Nup n : all) {
            for (Pkg p : n.packages) {
                File out;
                if (p.kind == BASE) out = new File(partial, "base");
                else if (p.kind == UPDATE) out = new File(partial, "updates/" + p.version);
                else if (p.kind == ADDON) out = new File(partial, "dlc/" + String.format(Locale.ROOT, "%016X", p.titleId) + "/" + p.version);
                else continue;
                String packageKey = p.kind + ":" + Long.toUnsignedString(p.titleId) + ":" + p.version;
                InstalledPackage previous = installed.get(packageKey);
                if (previous != null) {
                    if (previous.source == n) throw new IOException(n.file.getName() + ": two package records map to " + out);
                    if (!samePackage(previous.source, previous.packageRecord, n, p))
                        throw new IOException("conflicting container packages map to " + out + ": " + previous.source.file.getName() + " and " + n.file.getName());
                    continue;   // the picked XCI and a sibling NSP can expose the same bytes; keep the picked source first
                }
                if (out.exists()) throw new IOException("two different container packages map to " + out);
                installed.put(packageKey, new InstalledPackage(n, p));
                n.materializePackage(p, out);
            }
        }
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(new File(partial, ".complete"))) {
            out.write(stamp.toString().getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        }
        if (!partial.renameTo(destination)) throw new IOException("cannot install decrypted source " + destination);
        return destination;
    }

    private static final class InstalledPackage {
        final Nup source; final Pkg packageRecord;
        InstalledPackage(Nup source, Pkg packageRecord) { this.source = source; this.packageRecord = packageRecord; }
    }

    private static void deleteTree(File f) {
        File[] l = f.listFiles();
        if (l != null) for (File x : l) deleteTree(x);
        if (f.exists() && !f.delete()) throw new IllegalStateException("cannot remove " + f);
    }

    /** A file's bytes: max &lt; 0 all of them (checked against its SHA-256), else at least its first max bytes */
    byte[] read(Node f, long max) throws IOException {
        if (f.dir) throw new IOException(f.name + " is a directory");
        if (f.size == 0) return new byte[0];
        if (f.extentSize > Integer.MAX_VALUE - 16 || (max < 0 && f.size > Integer.MAX_VALUE - 16)) throw new IOException(f.name + " is too large to read into memory");
        byte[] out;
        try (Source r = source(file)) {
            if (synth != null) {
                if (f.index < 0 || f.index >= synthFiles.size()) throw new IOException(file.getName() + ": synthetic file plan is missing");
                int n = (int) (max < 0 ? f.size : Math.min(f.size, max));
                out = new byte[n];
                synthFiles.get((int) f.index).read(r, 0, out, 0, n);
                return out;
            }
            if (f.codec == 0) {
                if (f.extentSize != f.size) throw new IOException(f.name + ": a raw extent of another size than the file");
                int n = (int) (max < 0 ? f.size : Math.min(f.size, max));
                out = new byte[n];
                r.read(f.extentOffset, out, 0, n);
                if (max >= 0) return out;
            } else {
                if (max >= 0) {   // a head (an NSO's build ID, 0x60 bytes of a module of tens of MiB): only the extent's first pieces, not the whole compressed file (Forgejo #214, second path)
                    for (long take = Math.min(f.extentSize, HEAD_EXTENT); ; take = Math.min(f.extentSize, take * 4)) {
                        byte[] z = new byte[(int) take];
                        r.read(f.extentOffset, z, 0, z.length);
                        try {
                            return Zstd.decode(z, 0, z.length, max);
                        } catch (IOException e) {
                            if (take >= f.extentSize || e.getMessage() == null || !e.getMessage().contains("past the end")) throw e;
                        }
                    }
                }
                byte[] z = new byte[(int) f.extentSize];
                r.read(f.extentOffset, z, 0, z.length);
                out = Zstd.decode(z, 0, z.length, max);
                if (out.length != f.size) throw new IOException(f.name + ": decompressed to " + out.length + " bytes, the TOC says " + f.size);
            }
        } catch (IOException e) {
            throw new IOException(file.getName() + ": " + f.name + ": " + e.getMessage(), e);
        }
        if (synth == null && !Arrays.equals(sha256().digest(out), f.sha256)) throw new IOException(file.getName() + ": " + f.name + " does not match its SHA-256: the file is damaged");
        return out;
    }

    /** How much of a zstd extent {@link #read} takes first for a head (it takes four times more while the blocks reach past it) */
    static final long HEAD_EXTENT = 256L << 10;

    /** The largest zstd window {@link #hashTo} keeps in memory; a frame with a larger one (a single-segment frame's window is its whole file) is read whole */
    static final long STREAM_WINDOW = 32L << 20;

    /**
     * A file's bytes into h (and checked against its SHA-256), like {@code h.update(read(f, -1))} without holding the content: a raw file in 1 MiB pieces, a zstd
     * file through a window of the frame's own size (Zstd.decodeTo). The compressed extent is still read whole (the decoder indexes it); only the content, the
     * big part, is not kept. A frame with a window above STREAM_WINDOW falls back to read.
     */
    void hashTo(Node f, MessageDigest h) throws IOException {
        if (f.dir) throw new IOException(f.name + " is a directory");
        if (f.size == 0) return;
        MessageDigest own = sha256();
        long[] n = {0};
        Zstd.Sink sink = (b, off, len) -> { own.update(b, off, len); h.update(b, off, len); n[0] += len; };
        try (Source r = source(file)) {
            if (synth != null) {
                if (f.index < 0 || f.index >= synthFiles.size()) throw new IOException(file.getName() + ": synthetic file plan is missing");
                byte[] buf = new byte[1 << 20];
                for (long at = 0; at < f.size; at += buf.length) {
                    int k = (int) Math.min(buf.length, f.size - at);
                    synthFiles.get((int) f.index).read(r, at, buf, 0, k);
                    sink.accept(buf, 0, k);
                }
            } else if (f.codec == 0) {
                if (f.extentSize != f.size) throw new IOException(f.name + ": a raw extent of another size than the file");
                byte[] buf = new byte[1 << 20];
                for (long at = 0; at < f.size; at += buf.length) {
                    int k = (int) Math.min(buf.length, f.size - at);
                    r.read(f.extentOffset + at, buf, 0, k);
                    sink.accept(buf, 0, k);
                }
            } else {
                if (f.extentSize > Integer.MAX_VALUE - 16) throw new IOException(f.name + " is too large to read into memory");
                byte[] z = new byte[(int) f.extentSize];
                r.read(f.extentOffset, z, 0, z.length);
                try {
                    Zstd.decodeTo(z, 0, z.length, STREAM_WINDOW, sink);
                } catch (IOException e) {
                    if (n[0] != 0 || e.getMessage() == null || !e.getMessage().contains(Zstd.WINDOW_TOO_LARGE)) throw e;
                    h.update(read(f, -1));   // nothing was given out yet: the whole-file way (the SHA-256 is checked in it)
                    return;
                }
                if (n[0] != f.size) throw new IOException(f.name + ": decompressed to " + n[0] + " bytes, the TOC says " + f.size);
            }
        } catch (IOException e) {
            throw new IOException(file.getName() + ": " + f.name + ": " + e.getMessage(), e);
        }
        if (synth == null && !Arrays.equals(own.digest(), f.sha256)) throw new IOException(file.getName() + ": " + f.name + " does not match its SHA-256: the file is damaged");
    }

    // ---- Little-endian fields ----

    // ---- The meta block (SPEC section 5): the icon, version and publisher the game cards show ----

    static final int META_MAX = 8 << 20;
    /** The parts of a meta block the cards use. The icon is the image file's bytes (a JPEG or PNG, 256x256 like on the console). Anything missing is null */
    static final class Meta {
        byte[] icon;
        String version, title, publisher;

        /**
         * Reads a meta block: a list of records, each a type, a size and the data. In the spec the icon is type 3, the version 4, the title 5 and the publisher 6.
         * Since 2026-11-04 the nup packer writes every type one too low (a55uka/nup 1d904e10 made its constants an enum starting at 0). The spec has no type 0,
         * so if a file has a type 0 record anywhere, we read it with the shifted numbers. Types we don't know are skipped.
         */
        static Meta parse(byte[] b) { return parse(b, shifted(b)); }

        /** True if the block has a type 0 record, which means it was written by the packer version with the shifted numbers */
        static boolean shifted(byte[] b) {
            if (b == null) return false;
            for (int o = 0; o + 8 <= b.length; ) {
                long n = u32(b, o + 4);
                if (n > b.length - o - 8) break;
                if (u16(b, o) == 0) return true;
                o += 8 + (int) n;
            }
            return false;
        }

        static Meta parse(byte[] b, boolean shifted) {
            int shift = shifted ? 1 : 0;
            Meta m = new Meta();
            for (int o = 0; o + 8 <= b.length; ) {
                int t = u16(b, o) + shift; long n = u32(b, o + 4);
                if (n > b.length - o - 8) break;
                int at = o + 8, len = (int) n;
                switch (t) {
                    case 3: if (len > 4 && (b[at] & 0xff) == 0xFF && (b[at + 1] & 0xff) == 0xD8 || len > 8 && (b[at] & 0xff) == 0x89 && b[at + 1] == 'P') m.icon = Arrays.copyOfRange(b, at, at + len); break;   // the spec asks to check the image's first bytes rather than trust the type
                    case 4: m.version = text(b, at, len); break;
                    case 5: m.title = text(b, at, len); break;
                    case 6: m.publisher = text(b, at, len); break;
                    default: break;
                }
                o = at + len;
            }
            return m;
        }

        private static String text(byte[] b, int at, int len) {
            String s = new String(b, at, len, StandardCharsets.UTF_8).trim();
            return s.isEmpty() ? null : s;
        }
    }

    /** The raw bytes of a package's meta block, or null if it has none */
    byte[] metaBlock(Pkg p) throws IOException {
        if (p.metaSize == 0) return null;
        byte[] b = new byte[(int) p.metaSize];
        try (Source r = source(file)) { r.read(p.metaOffset, b, 0, b.length); }
        return b;
    }

    /**
     * The game's details as the cards show them. The icon, title and publisher come from the base package (or the first package if there's no base, as the spec
     * says), the version from the newest update (or the base). If one package lacks something, the other one is used.
     */
    Meta gameMeta() throws IOException {
        Pkg app = null, upd = null;
        for (Pkg p : packages) {
            if (p.kind == BASE && app == null) app = p;
            if (p.kind == UPDATE && (upd == null || p.version > upd.version)) upd = p;
        }
        if (app == null && !packages.isEmpty()) app = packages.get(0);
        byte[] ab = app == null ? null : metaBlock(app), ub = upd == null || upd == app ? null : metaBlock(upd);
        boolean shifted = Meta.shifted(ab) || Meta.shifted(ub);   // the shifted numbering applies to the whole file, also to blocks without a type 0 record
        Meta out = new Meta(), a = ab == null ? null : Meta.parse(ab, shifted), u = ub == null ? null : Meta.parse(ub, shifted);
        for (Meta m : new Meta[] {a, u}) {
            if (m == null) continue;
            if (out.icon == null) out.icon = m.icon;
            if (out.title == null) out.title = m.title;
            if (out.publisher == null) out.publisher = m.publisher;
        }
        out.version = u != null && u.version != null ? u.version : a != null ? a.version : null;
        return out;
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static int u16(byte[] b, int o) { return (b[o] & 0xff) | (b[o + 1] & 0xff) << 8; }

    static long u32(byte[] b, int o) { return Zstd.le32(b, o) & 0xffffffffL; }

    static long u64(byte[] b, int o) { return u32(b, o) | u32(b, o + 4) << 32; }
}
