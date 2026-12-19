package dev.nxnative.android;

import android.content.Context;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.Map;

/** Private on-device storage and process installation for SwitchKeys. */
final class SwitchKeysStore {
    private SwitchKeysStore() {}
    private static final String FILE_NAME = "prod.keys";

    static File file(Context c) { return new File(new File(c.getFilesDir(), "switch"), FILE_NAME); }

    static SwitchKeys.KeySet load(Context c) throws IOException {
        File f = file(c);
        if (!f.isFile()) return null;
        try (InputStream in = new FileInputStream(f)) { return SwitchKeys.parse(in); }
        catch (SwitchKeys.Error e) { throw e; }
        catch (IOException e) { throw new SwitchKeys.Error(SwitchKeys.KEYS_MALFORMED, f.getName() + " could not be read: " + e.getMessage(), e); }
    }

    /** Parse before replacing the existing file; malformed imports cannot destroy a working key set. */
    static SwitchKeys.KeySet importFile(Context c, InputStream in) throws IOException {
        SwitchKeys.KeySet imported = SwitchKeys.parse(in);
        // prod.keys and the optional title.keys are both ordinary key-value files. A re-exported prod.keys replaces old console keys, while a title.keys import
        // adds or replaces its rights-ID entries, so rights-ID content opens without asking the user to concatenate console exports by hand.
        SwitchKeys.KeySet old = null;
        File existing = file(c);
        if (existing.isFile()) {
            try { old = load(c); }
            catch (SwitchKeys.Error ignored) { /* a valid new import is allowed to repair a malformed stored file */ }
        }
        SwitchKeys.KeySet keys = SwitchKeys.mergeImport(old, imported);
        File dir = file(c).getParentFile();
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("cannot create private Switch key storage");
        File tmp = new File(dir, FILE_NAME + ".part");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            for (Map.Entry<String, byte[]> e : keys.all().entrySet()) {
                out.write(e.getKey().getBytes(StandardCharsets.US_ASCII));
                out.write(" = ".getBytes(StandardCharsets.US_ASCII));
                for (byte v : e.getValue()) {
                    final char[] hex = "0123456789abcdef".toCharArray();
                    out.write(hex[(v >>> 4) & 15]); out.write(hex[v & 15]);
                }
                out.write('\n');
            }
            out.getFD().sync();
        } catch (IOException e) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            throw e;
        }
        try {
            Files.move(tmp.toPath(), file(c).toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(tmp.toPath(), file(c).toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        SwitchKeys.setCurrent(keys);
        return keys;
    }

    static SwitchKeys.KeySet importBytes(Context c, byte[] bytes) throws IOException { return importFile(c, new ByteArrayInputStream(bytes)); }

    static void clear(Context c) {
        //noinspection ResultOfMethodCallIgnored
        file(c).delete();
        SwitchKeys.setCurrent(null);
    }

    /** Called by every Android process; plaintext containers continue to work when no file exists. */
    static void install(Context c) {
        try { SwitchKeys.setCurrent(load(c)); }
        catch (IOException e) {
            if (e instanceof SwitchKeys.Error) SwitchKeys.setFailure((SwitchKeys.Error) e);
            else SwitchKeys.setFailure(new SwitchKeys.Error(SwitchKeys.KEYS_MALFORMED, e.getMessage(), e));
            android.util.Log.w("nxnative", "Switch keys were not loaded: " + e.getMessage());
        }
    }
}
