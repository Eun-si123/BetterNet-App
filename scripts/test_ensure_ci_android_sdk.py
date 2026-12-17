"""Exercise both Android SDK paths without downloading packages or building."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("ensure-ci-android-sdk.sh").resolve()


class CiAndroidSdkTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.sdk = Path(work.name) / "SDK with spaces"
        self.platform = self.sdk / "platforms/android-36"
        self.tools = self.sdk / "build-tools/35.0.0"
        self.platform.mkdir(parents=True)
        self.tools.mkdir(parents=True)
        self.platform.joinpath("android.jar").write_text("fixture")
        self.platform.joinpath("source.properties").write_text(
            "AndroidVersion.ApiLevel=36\nPkg.Revision=2\n"
        )
        self.tools.joinpath("source.properties").write_text("Pkg.Revision=35.0.0\n")
        for tool in ("aapt2", "d8", "zipalign", "apksigner"):
            p = self.tools / tool
            p.write_text("fixture")
            p.chmod(0o755)
        self.calls = self.sdk / "sdkmanager-calls"
        self.manager = self.sdk / "cmdline-tools/latest/bin/sdkmanager"

    def stub_manager(self, body):
        self.manager.parent.mkdir(parents=True)
        self.manager.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "$CALLS"\n' + body)
        self.manager.chmod(0o755)

    def run_helper(self):
        return subprocess.run(
            ["bash", str(SCRIPT)],
            env={**os.environ, "ANDROID_HOME": str(self.sdk), "CALLS": str(self.calls)},
            text=True, capture_output=True, timeout=5,
        )

    def test_complete_exact_sdk_avoids_manager(self):
        self.stub_manager("exit 9\n")
        result = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.calls.exists())

    def test_wrong_revision_calls_existing_sdk_install(self):
        self.platform.joinpath("source.properties").write_text("Pkg.Revision=1\n")
        self.stub_manager("exit 0\n")
        result = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.calls.read_text().splitlines(),
            ["--install", "platforms;android-36", "build-tools;35.0.0"],
        )

    def test_missing_binary_uses_manager_and_verifies_install(self):
        self.tools.joinpath("d8").unlink()
        self.stub_manager('touch "$ANDROID_HOME/build-tools/35.0.0/d8"\n'
                          'chmod +x "$ANDROID_HOME/build-tools/35.0.0/d8"\n')
        result = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.calls.exists())

    def test_incomplete_after_install_does_not_pass(self):
        self.tools.joinpath("d8").unlink()
        self.stub_manager("exit 0\n")
        result = self.run_helper()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("incomplete after installation", result.stderr)

    def test_sdkmanager_failure_is_preserved(self):
        self.platform.joinpath("android.jar").unlink()
        self.stub_manager("exit 42\n")
        self.assertEqual(self.run_helper().returncode, 42)

    def test_missing_manager_and_incomplete_sdk_fail(self):
        self.tools.joinpath("aapt2").unlink()
        result = self.run_helper()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tools were not found", result.stderr)


if __name__ == "__main__":
    unittest.main()
