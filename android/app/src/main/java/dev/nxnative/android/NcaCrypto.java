package dev.nxnative.android;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Locale;

/**
 * The small AES/XTS/CTR core needed by ordinary NCA3 retail content.  It uses
 * the platform AES/ECB primitive, which is present on Android and the JVM, and
 * implements Nintendo's XTS tweak and NCA's section counter around it.  No
 * third-party crypto provider or key material is bundled.
 *
 * <p>Unsupported NCA generations are deliberately not silently treated as
 * ordinary files. BKTR's relocation layer is handled by {@link Nsp}; this
 * class supplies its AES-CTR-Ex primitive.</p>
 */
final class NcaCrypto {
    private NcaCrypto() {}

    /** Kept here rather than depending on the package-tree reader so this crypto core can be JVM-tested by itself. */
    static final String CRYPTO_UNSUPPORTED = "This encrypted container uses a Switch crypto/content type this app does not support. Import a supported NCA3 dump or a prepared game package.";
    static final int NONE = 1, XTS = 2, CTR = 3, BKTR = 4;
    static final int SECTOR = 0x200;

    static final class Failure extends IOException {
        private static final long serialVersionUID = 1L;
        final String plain;
        Failure(String plain, String detail) { super(detail); this.plain = plain; }
        Failure(String plain, String detail, Throwable cause) { super(detail, cause); this.plain = plain; }
    }

    static byte[] ecbDecrypt(byte[] key, byte[] in) throws Failure {
        return ecb(Cipher.DECRYPT_MODE, key, in);
    }

    static byte[] ecbEncrypt(byte[] key, byte[] in) throws Failure {
        return ecb(Cipher.ENCRYPT_MODE, key, in);
    }

    private static byte[] ecb(int mode, byte[] key, byte[] in) throws Failure {
        if (key == null || (key.length != 16 && key.length != 32) || (in.length & 15) != 0)
            throw new Failure(CRYPTO_UNSUPPORTED, "AES requires a 16- or 32-byte key and a block-aligned input");
        try {
            Cipher c = Cipher.getInstance("AES/ECB/NoPadding");
            c.init(mode, new SecretKeySpec(key, "AES"));
            return c.doFinal(in);
        } catch (GeneralSecurityException e) {
            throw new Failure(CRYPTO_UNSUPPORTED, "the Android AES provider could not perform AES/ECB", e);
        }
    }

    /** XTS decryption with a Nintendo big-endian sector number. */
    static byte[] xtsDecrypt(byte[] key32, byte[] in, long firstSector) throws Failure {
        if (key32 == null || key32.length != 32 || (in.length % SECTOR) != 0 || firstSector < 0)
            throw new Failure(CRYPTO_UNSUPPORTED, "NCA AES-XTS input is not a 0x200-byte sector range");
        byte[] out = new byte[in.length];
        byte[] tweak = new byte[16];
        byte[] k1 = Arrays.copyOfRange(key32, 0, 16), k2 = Arrays.copyOfRange(key32, 16, 32);
        for (int at = 0; at < in.length; at += SECTOR) {
            long sector = firstSector + at / SECTOR;
            if (sector < firstSector) throw new Failure(CRYPTO_UNSUPPORTED, "NCA AES-XTS sector number overflow");
            Arrays.fill(tweak, (byte) 0);
            long tweakSector = sector;
            for (int i = 15; i >= 0 && tweakSector != 0; i--) { tweak[i] = (byte) tweakSector; tweakSector >>>= 8; }
            tweak = ecbEncrypt(k2, tweak);
            for (int block = 0; block < SECTOR; block += 16) {
                byte[] x = new byte[16];
                for (int j = 0; j < 16; j++) x[j] = (byte) (in[at + block + j] ^ tweak[j]);
                byte[] d = ecbDecrypt(k1, x);
                for (int j = 0; j < 16; j++) out[at + block + j] = (byte) (d[j] ^ tweak[j]);
                multiplyAlpha(tweak);
            }
        }
        return out;
    }

    /**
     * NCA CTR decryption. physicalOffset is the absolute offset of the first
     * byte in the NCA; the first eight counter bytes come from the section
     * header and the last eight are big-endian physicalOffset / 0x10.
     */
    static byte[] ctr(byte[] key, byte[] sectionCtrLittleEndian, long physicalOffset, byte[] in) throws Failure {
        if (key == null || key.length != 16 || sectionCtrLittleEndian == null || sectionCtrLittleEndian.length != 8 || physicalOffset < 0)
            throw new Failure(CRYPTO_UNSUPPORTED, "NCA AES-CTR metadata is incomplete");
        byte[] out = new byte[in.length];
        long block = physicalOffset >>> 4;
        int first = (int) (physicalOffset & 15);
        int at = 0;
        while (at < in.length) {
            byte[] iv = new byte[16];
            // hactool writes section_ctr[7] .. section_ctr[0] into the AES IV.
            for (int i = 0; i < 8; i++) iv[i] = sectionCtrLittleEndian[7 - i];
            long b = block;
            for (int i = 15; i >= 8; i--) { iv[i] = (byte) b; b >>>= 8; }
            byte[] stream = ecbEncrypt(key, iv);
            int take = Math.min(16 - first, in.length - at);
            for (int i = 0; i < take; i++) out[at + i] = (byte) (in[at + i] ^ stream[first + i]);
            at += take;
            block++;
            first = 0;
        }
        return out;
    }

    /**
     * AES-CTR-Ex (BKTR) decryption.  BKTR keeps the first four bytes of the
     * normal section counter, replaces the remaining four bytes with the
     * subsection generation, and uses the NCA-relative physical offset for
     * the low counter.  The caller normally supplies a 16-byte-aligned range.
     */
    static byte[] bktrCtr(byte[] key, byte[] sectionCtrLittleEndian, int generation, long physicalOffset, byte[] in) throws Failure {
        if (key == null || key.length != 16 || sectionCtrLittleEndian == null || sectionCtrLittleEndian.length != 8 || physicalOffset < 0)
            throw new Failure(CRYPTO_UNSUPPORTED, "NCA AES-CTR-Ex metadata is incomplete");
        byte[] out = new byte[in.length];
        long block = physicalOffset >>> 4;
        int first = (int) (physicalOffset & 15);
        int at = 0;
        while (at < in.length) {
            byte[] iv = new byte[16];
            for (int i = 0; i < 4; i++) iv[i] = sectionCtrLittleEndian[7 - i];
            // The subsection counter is stored as a little-endian u32. The
            // AES IV writes its low byte at IV[7], then walks backward, so the
            // resulting four IV bytes are the counter's big-endian display
            // order, exactly like the ordinary section counter prefix.
            iv[4] = (byte) (generation >>> 24);
            iv[5] = (byte) (generation >>> 16);
            iv[6] = (byte) (generation >>> 8);
            iv[7] = (byte) generation;
            long b = block;
            for (int i = 15; i >= 8; i--) { iv[i] = (byte) b; b >>>= 8; }
            byte[] stream = ecbEncrypt(key, iv);
            int take = Math.min(16 - first, in.length - at);
            for (int i = 0; i < take; i++) out[at + i] = (byte) (in[at + i] ^ stream[first + i]);
            at += take;
            block++;
            first = 0;
        }
        return out;
    }

    /** GF(2^128) multiplication by x used by XTS. */
    private static void multiplyAlpha(byte[] t) {
        int carry = 0;
        for (int i = 0; i < t.length; i++) {
            int v = t[i] & 0xff;
            int next = (v << 1) | carry;
            carry = (v >>> 7) & 1;
            t[i] = (byte) next;
        }
        if (carry != 0) t[0] ^= (byte) 0x87;
    }

    /** Derive a KEK as Nintendo's generate_kek() does. */
    static byte[] generateKek(byte[] source, byte[] master, byte[] kekSeed, byte[] keySeed) throws Failure {
        if (source == null || source.length != 16 || master == null || master.length != 16 || kekSeed == null || kekSeed.length != 16)
            throw new Failure(SwitchKeys.KEYS_MISSING, "the prod.keys derivation sources are incomplete");
        byte[] kek = ecbDecrypt(master, kekSeed);
        byte[] srcKek = ecbDecrypt(kek, source);
        return keySeed == null ? srcKek : ecbDecrypt(srcKek, keySeed);
    }

    static byte[] headerKey(SwitchKeys.KeySet keys) throws IOException {
        byte[] direct = keys.get("header_key");
        if (direct != null) {
            if (direct.length != 32) throw new SwitchKeys.Error(SwitchKeys.KEYS_MALFORMED, "header_key must be 32 bytes");
            return direct;
        }
        byte[] master = keys.indexed("master_key", 0, "NCA header decryption");
        byte[] kek = generateKek(keys.required("header_kek_source", "NCA header decryption"), master,
                keys.required("aes_kek_generation_source", "NCA header decryption"),
                keys.required("aes_key_generation_source", "NCA header decryption"));
        byte[] source = keys.required("header_key_source", "NCA header decryption");
        if (source.length != 32) throw new SwitchKeys.Error(SwitchKeys.KEYS_MALFORMED, "header_key_source must be 32 bytes");
        return ecbDecrypt(kek, source);
    }

    static byte[] master(SwitchKeys.KeySet keys, int revision) throws IOException {
        if (revision < 0 || revision > 0x1f) throw new SwitchKeys.Error(CRYPTO_UNSUPPORTED, "NCA master-key revision " + revision + " is unsupported");
        byte[] m = keys.indexedOptional("master_key", revision);
        if (m == null) throw new SwitchKeys.Error(SwitchKeys.KEYS_MISSING,
                "NCA needs master_key_" + String.format(Locale.ROOT, "%02x", revision) + " in prod.keys");
        if (m.length != 16) throw new SwitchKeys.Error(SwitchKeys.KEYS_MALFORMED, "master_key revision " + revision + " is not 16 bytes");
        return m;
    }

    static byte[] keyArea(SwitchKeys.KeySet keys, byte[] header, int revision, int keyIndex) throws IOException {
        if (keyIndex < 0 || keyIndex > 2) throw new SwitchKeys.Error(CRYPTO_UNSUPPORTED, "NCA key-area index " + keyIndex + " is unsupported");
        String stem = keyIndex == 0 ? "key_area_key_application" : keyIndex == 1 ? "key_area_key_ocean" : "key_area_key_system";
        byte[] direct = keys.indexedOptional(stem, revision);
        if (direct != null) {
            if (direct.length != 16) throw new SwitchKeys.Error(SwitchKeys.KEYS_MALFORMED, stem + " is not 16 bytes");
            return direct;
        }
        byte[] master = master(keys, revision);
        return generateKek(keys.required(stem + "_source", "NCA key-area decryption"), master,
                keys.required("aes_kek_generation_source", "NCA key-area decryption"),
                keys.required("aes_key_generation_source", "NCA key-area decryption"));
    }

    static byte[] titleKek(SwitchKeys.KeySet keys, int revision) throws IOException {
        byte[] direct = keys.indexedOptional("titlekek", revision);
        if (direct != null) {
            if (direct.length != 16) throw new SwitchKeys.Error(SwitchKeys.KEYS_MALFORMED, "titlekek is not 16 bytes");
            return direct;
        }
        return ecbDecrypt(master(keys, revision), keys.required("titlekek_source", "title-key NCA decryption"));
    }

}
