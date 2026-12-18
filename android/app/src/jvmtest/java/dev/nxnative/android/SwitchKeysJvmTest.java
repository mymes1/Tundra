package dev.nxnative.android;

import java.util.Arrays;

/** Pure-JVM tests for the prod.keys parser and the platform AES primitive used by NCA reads. */
public final class SwitchKeysJvmTest {
    private static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        return b;
    }
    private static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }

    public static void main(String[] args) throws Exception {
        SwitchKeys.KeySet k = SwitchKeys.parse("# a comment\nMASTER_KEY_00 = 000102030405060708090a0b0c0d0e0f\nheader_key = "
                + "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n");
        check(k.count() == 2, "two parsed keys");
        check(Arrays.equals(k.get("master_key_00"), hex("000102030405060708090a0b0c0d0e0f")), "case-insensitive key name");
        SwitchKeys.KeySet title = SwitchKeys.parse("00112233445566778899aabbccddeeff = 00112233445566778899aabbccddeeff\n");
        check(SwitchKeys.merge(k, title).count() == 3, "title.keys merge");
        SwitchKeys.KeySet replaced = SwitchKeys.mergeImport(k, SwitchKeys.parse("master_key_00 = ffffffffffffffffffffffffffffffff\n"));
        check(Arrays.equals(replaced.get("master_key_00"), hex("ffffffffffffffffffffffffffffffff")), "a newer prod.keys replaces old prod values");
        check(!SwitchKeys.fingerprint(k).equals(SwitchKeys.fingerprint(replaced)), "key fingerprint changes with the imported material");
        check(Arrays.equals(SwitchKeys.mergeImport(replaced, title).get("00112233445566778899aabbccddeeff"), title.get("00112233445566778899aabbccddeeff")), "title.keys replaces one rights entry");
        boolean bad = false;
        try { SwitchKeys.parse("master_key_00 = 00\nmaster_key_00 = 00\n"); } catch (SwitchKeys.Error e) { bad = e.plain == SwitchKeys.KEYS_MALFORMED; }
        check(bad, "duplicate is an actionable malformed-key refusal");
        bad = false;
        try { SwitchKeys.merge(k, SwitchKeys.parse("master_key_00 = ff\n")); } catch (SwitchKeys.Error e) { bad = e.plain == SwitchKeys.KEYS_MALFORMED; }
        check(bad, "conflicting imports are refused");

        byte[] key = hex("000102030405060708090a0b0c0d0e0f");
        byte[] plain = hex("00112233445566778899aabbccddeeff");
        byte[] cipher = hex("69c4e0d86a7b0430d8cdb78070b4c55a");
        check(Arrays.equals(NcaCrypto.ecbDecrypt(key, cipher), plain), "AES-128 ECB decrypt");
        System.out.println("ok prod.keys and AES");
    }
}
