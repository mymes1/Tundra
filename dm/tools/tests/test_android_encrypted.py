"""Synthetic JVM coverage for the Android encrypted NSP/XCI reader.

The fixture is created in Java with test-only keys; no retail content or key
material is stored in the repository. It exercises NCA3 header/key-area
crypto, mixed AES-XTS/AES-CTR sections, rights-ID title-key unwrapping,
plaintext XCI HFS0 traversal, missing/wrong-key errors, and duplicate
container precedence/conflicts.
"""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
JAVA = REPO / "android/app/src/main/java/dev/nxnative/android"
TEST = REPO / "android/app/src/jvmtest/java/dev/nxnative/android/EncryptedNspJvmTest.java"


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "no JDK")
class EncryptedContainers(unittest.TestCase):
    STUB = """package dev.nxnative.android;
public final class BuildConfig {
    public static final String NX_PROFILES = "040074A01BF12000\\tDonkey Kong Bananza\\t22852\\tabcdef012345\\t458752 main=aa";
    public static final String NX_DMSH_VK_CHAIN = "6607c8d19abc";
    public static final String NX_DMSH_VK_ABI = "01b52a48538b";
    public static final String NX_DMSH_VK_ABI_COMPAT = "";
    public static final String NX_DMSH_VK_ABI_SAME = "";
}
"""

    def test_synthetic_encrypted_containers(self):
        with tempfile.TemporaryDirectory(prefix="encrypted-jvm-") as d:
            root = pathlib.Path(d)
            (root / "BuildConfig.java").write_text(self.STUB)
            sources = [
                "Nup", "Nsp", "Xci", "NcaCrypto", "SwitchKeys", "Zstd", "Pack", "DumpLayout",
                "BuildCheck", "RomfsCheck", "Profile", "ShaderLibs", "PickedPath", "CopyPlan",
                "PackFind", "Words",
            ]
            subprocess.run(
                ["javac", "-encoding", "UTF-8", "-d", str(root / "classes")]
                + [str(JAVA / (name + ".java")) for name in sources]
                + [str(TEST), str(root / "BuildConfig.java")],
                check=True,
                capture_output=True,
                text=True,
            )
            run = root / "run"
            result = subprocess.run(
                ["java", "-cp", str(root / "classes"), "dev.nxnative.android.EncryptedNspJvmTest", str(run)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertRegex(result.stdout, r"^ok encrypted \d+$")


if __name__ == "__main__":
    unittest.main()
