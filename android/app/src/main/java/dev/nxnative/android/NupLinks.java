package dev.nxnative.android;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONException;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;

/** Persists update containers selected after a base container, including picked-document stand-ins. */
final class NupLinks {
    private NupLinks() {}

    private static final String PREFS = "nup_links";

    static void install(Context c) {
        Context app = c.getApplicationContext();
        Nup.companionProvider = game -> load(app, game);
    }

    static void link(Context c, File base, File update) {
        if (base == null || update == null) return;
        SharedPreferences p = Prefs.open(c, PREFS);
        String key = key(base);
        // The follow-up picker has one selected update. Replacing the value avoids
        // silently merging a stale update when the base is picked again.
        JSONArray out = new JSONArray();
        out.put(update.getAbsoluteFile().getPath());
        p.edit().putString(key, out.toString()).commit();
    }

    static void forget(Context c, File base) {
        if (base != null) Prefs.open(c, PREFS).edit().remove(key(base)).commit();
    }

    static boolean has(Context c, File base) {
        return !load(c.getApplicationContext(), base).isEmpty();
    }

    private static List<File> load(Context c, File base) {
        List<File> out = new ArrayList<>();
        if (base == null) return out;
        for (String path : read(Prefs.open(c, PREFS).getString(key(base), "[]"))) {
            File f = new File(path);
            if (f.isFile() || Nup.picked(f)) out.add(f);
        }
        return out;
    }

    private static List<String> read(String json) {
        List<String> out = new ArrayList<>();
        try {
            JSONArray a = new JSONArray(json);
            for (int i = 0; i < a.length(); i++) {
                String s = a.optString(i, null);
                if (s != null && !s.isEmpty() && !out.contains(s)) out.add(s);
            }
        } catch (JSONException ignored) { /* a damaged link is simply absent */ }
        return out;
    }

    private static String key(File base) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(base.getAbsoluteFile().getPath().getBytes(StandardCharsets.UTF_8));
            StringBuilder s = new StringBuilder("base_");
            for (int i = 0; i < 12; i++) s.append(String.format(java.util.Locale.ROOT, "%02x", digest[i] & 0xff));
            return s.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
