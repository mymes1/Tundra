package dev.nxnative.android;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Strict parser and in-memory representation of the user's Switch key files (prod.keys and title.keys).
 * It deliberately has no Android dependency: the file picker/private storage
 * wrapper is SwitchKeysStore, while this syntax and derivation input can be
 * tested on a plain JVM.
 */
final class SwitchKeys {
    private SwitchKeys() {}

    private static final Pattern NAME = Pattern.compile("[a-zA-Z0-9_.-]+([_][a-zA-Z0-9_.-]+)*");
    private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]+");
    private static final int MAX_LINE = 16 * 1024;
    private static final int MAX_FILE = 2 * 1024 * 1024;
    private static volatile KeySet current;
    private static volatile Error failure;
    private static volatile long generation;

    static final class Error extends IOException {
        private static final long serialVersionUID = 1L;
        final String plain;
        Error(String plain, String detail) { super(detail); this.plain = plain; }
        Error(String plain, String detail, Throwable cause) { super(detail, cause); this.plain = plain; }
    }

    static final class KeySet {
        private final Map<String, byte[]> values;
        private KeySet(Map<String, byte[]> input) {
            LinkedHashMap<String, byte[]> copy = new LinkedHashMap<>();
            for (Map.Entry<String, byte[]> e : input.entrySet()) copy.put(e.getKey(), e.getValue().clone());
            this.values = Collections.unmodifiableMap(copy);
        }
        byte[] get(String name) { byte[] v = values.get(name.toLowerCase(Locale.ROOT)); return v == null ? null : v.clone(); }
        boolean has(String name) { return values.containsKey(name.toLowerCase(Locale.ROOT)); }
        int count() { return values.size(); }
        Map<String, byte[]> all() {
            LinkedHashMap<String, byte[]> copy = new LinkedHashMap<>();
            for (Map.Entry<String, byte[]> e : values.entrySet()) copy.put(e.getKey(), e.getValue().clone());
            return Collections.unmodifiableMap(copy);
        }
        byte[] required(String name, String what) throws Error {
            byte[] v = get(name);
            if (v == null) throw new Error(KEYS_MISSING, what + " (missing " + name + " in prod.keys)");
            return v;
        }
        byte[] indexed(String stem, int index, String what) throws Error {
            String two = String.format(Locale.ROOT, "%s_%02x", stem, index);
            byte[] v = get(two);
            if (v == null) v = get(String.format(Locale.ROOT, "%s_%x", stem, index));
            if (v == null) throw new Error(KEYS_MISSING, what + " (missing " + two + " in prod.keys)");
            return v;
        }
        byte[] indexedOptional(String stem, int index) {
            byte[] v = get(String.format(Locale.ROOT, "%s_%02x", stem, index));
            return v != null ? v : get(String.format(Locale.ROOT, "%s_%x", stem, index));
        }
    }

    static KeySet parse(String text) throws Error {
        if (text == null) throw new Error(KEYS_MALFORMED, "prod.keys is null");
        if (text.length() > MAX_FILE) throw new Error(KEYS_MALFORMED, "prod.keys is larger than " + MAX_FILE + " bytes");
        LinkedHashMap<String, byte[]> out = new LinkedHashMap<>();
        String[] lines = text.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
        int useful = 0;
        for (int lineNo = 0; lineNo < lines.length; lineNo++) {
            String line = lines[lineNo].trim();
            if (lineNo == 0 && !line.isEmpty() && line.charAt(0) == '\ufeff') line = line.substring(1).trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";") || line.startsWith("//")) continue;
            if (line.length() > MAX_LINE) throw malformed(lineNo, "line is too long");
            int hash = line.indexOf('#'); if (hash >= 0) line = line.substring(0, hash).trim();
            int eq = line.indexOf('=');
            if (eq < 1 || eq != line.lastIndexOf('=')) throw malformed(lineNo, "expected name = hexadecimal value");
            String name = line.substring(0, eq).trim().toLowerCase(Locale.ROOT), value = line.substring(eq + 1).trim();
            if (!NAME.matcher(name).matches()) throw malformed(lineNo, "bad key name");
            if ((value.length() & 1) != 0 || value.isEmpty() || value.length() > 128 || !HEX.matcher(value).matches())
                throw malformed(lineNo, "the value must be an even-length hexadecimal key (at most 64 bytes)");
            if (out.containsKey(name)) throw malformed(lineNo, "duplicate key " + name);
            byte[] b = new byte[value.length() / 2];
            for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
            out.put(name, b); useful++;
        }
        if (useful == 0) throw new Error(KEYS_MALFORMED, "prod.keys has no key assignments");
        return new KeySet(out);
    }

    static KeySet parse(InputStream in) throws IOException {
        if (in == null) throw new Error(KEYS_MALFORMED, "no prod.keys data");
        ByteArrayOutputStream b = new ByteArrayOutputStream(); byte[] buf = new byte[8192]; int n;
        while ((n = in.read(buf)) >= 0) {
            if (n == 0) continue;
            if (b.size() > MAX_FILE - n) throw new Error(KEYS_MALFORMED, "prod.keys is larger than " + MAX_FILE + " bytes");
            b.write(buf, 0, n);
        }
        return parse(new String(b.toByteArray(), StandardCharsets.UTF_8));
    }

    static KeySet parseBytes(byte[] bytes) throws IOException { return parse(new ByteArrayInputStream(bytes)); }

    /** Merges two independently supplied key files without allowing conflicting values for one name. */
    static KeySet merge(KeySet first, KeySet second) throws Error {
        LinkedHashMap<String, byte[]> all = new LinkedHashMap<>();
        if (first != null) for (Map.Entry<String, byte[]> e : first.values.entrySet()) all.put(e.getKey(), e.getValue().clone());
        if (second != null) for (Map.Entry<String, byte[]> e : second.values.entrySet()) {
            byte[] old = all.get(e.getKey()), value = e.getValue();
            if (old != null && !Arrays.equals(old, value)) throw new Error(KEYS_MALFORMED,
                    "imported key files disagree about " + e.getKey());
            if (old == null) all.put(e.getKey(), value.clone());
        }
        if (all.isEmpty()) throw new Error(KEYS_MALFORMED, "no Switch keys were imported");
        return new KeySet(all);
    }

    /**
     * Imports one file into the private combined store. A new prod.keys is a replacement (players re-export it when a newer master key is needed), while a
     * title.keys file adds or replaces only its rights-ID entries and keeps the current prod keys. The strict {@link #merge} method remains useful when two
     * files are expected to be independent and must agree.
     */
    static KeySet mergeImport(KeySet old, KeySet imported) throws Error {
        if (old == null) return imported;
        LinkedHashMap<String, byte[]> all = new LinkedHashMap<>();
        if (looksLikeProd(imported)) {
            for (Map.Entry<String, byte[]> e : imported.values.entrySet()) all.put(e.getKey(), e.getValue().clone());
            for (Map.Entry<String, byte[]> e : old.values.entrySet()) if (isTitleEntry(e.getKey()) && !all.containsKey(e.getKey())) all.put(e.getKey(), e.getValue().clone());
        } else {
            for (Map.Entry<String, byte[]> e : old.values.entrySet()) all.put(e.getKey(), e.getValue().clone());
            for (Map.Entry<String, byte[]> e : imported.values.entrySet()) all.put(e.getKey(), e.getValue().clone());
        }
        return new KeySet(all);
    }

    private static boolean looksLikeProd(KeySet keys) {
        return keys.has("header_key") || keys.has("master_key_00") || keys.has("key_area_key_application_00") || keys.has("aes_kek_generation_source");
    }

    private static boolean isTitleEntry(String name) {
        if (name.startsWith("titlekey_") || name.startsWith("title_key_") || name.equals("rights_id")) return true;
        if (name.length() != 32) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!(c >= '0' && c <= '9' || c >= 'a' && c <= 'f')) return false;
        }
        return true;
    }

    static KeySet current() { return current; }
    static synchronized void setCurrent(KeySet keys) { current = keys; failure = null; generation++; }
    static synchronized void setFailure(Error e) { current = null; failure = e; generation++; }
    static Error failure() { return failure; }
    /** Changes whenever the imported key material changes, so cached synthetic containers cannot outlive a key import. */
    static long generation() { return generation; }

    static String summary(KeySet keys) { return keys == null ? "No Switch keys imported" : keys.count() + " key entries imported"; }

    /** A non-reversible stamp for a materialized tree; unlike generation(), it remains valid across process restarts. */
    static String fingerprint(KeySet keys) {
        if (keys == null) return "none";
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            List<String> names = new ArrayList<>(keys.values.keySet());
            Collections.sort(names);
            for (String name : names) {
                d.update(name.getBytes(StandardCharsets.US_ASCII));
                d.update((byte) 0);
                byte[] value = keys.values.get(name);
                d.update(value, 0, value.length);
            }
            StringBuilder out = new StringBuilder(64);
            for (byte b : d.digest()) out.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            return out.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static final String KEYS_MALFORMED = "The prod.keys file is malformed. Export a complete text prod.keys from your own Switch and import it again.";
    static final String KEYS_MISSING = "This encrypted container needs a key that is not in the imported prod.keys. Import the matching prod.keys from your own Switch.";
    static final String KEYS_WRONG = "The imported prod.keys does not decrypt this container. Check that it came from a compatible Switch and import the complete file.";
    static final String TITLE_KEY_MISSING = "This NCA uses a title key. prod.keys does not contain that per-title key; import the matching title key or use a non-rights-ID dump.";

    private static Error malformed(int line, String detail) { return new Error(KEYS_MALFORMED, "prod.keys line " + (line + 1) + ": " + detail); }
}
