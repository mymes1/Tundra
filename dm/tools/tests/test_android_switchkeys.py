"""Pure-JVM coverage for the on-device prod.keys parser and NCA AES primitive."""
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
JAVA = REPO / "android/app/src/main/java/dev/nxnative/android"
TEST = REPO / "android/app/src/jvmtest/java/dev/nxnative/android/SwitchKeysJvmTest.java"


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "no JDK")
class SwitchKeys(unittest.TestCase):
    def test_parser_and_aes(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "classes"
            subprocess.run([
                "javac", "-Xlint:all", "-Werror", "-encoding", "UTF-8", "-d", str(out),
                str(JAVA / "SwitchKeys.java"), str(JAVA / "NcaCrypto.java"), str(TEST),
            ], check=True, capture_output=True, text=True)
            r = subprocess.run(["java", "-cp", str(out), "dev.nxnative.android.SwitchKeysJvmTest"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("ok prod.keys", r.stdout)


if __name__ == "__main__":
    unittest.main()
