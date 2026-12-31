import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("vpn_manifest", Path(__file__).with_name("verify-vpn-manifest.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)

VALID = '''<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>
  <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SYSTEM_EXEMPTED"/>
  <application android:allowBackup="false">
    <service android:name=".SelectedAppVpnService" android:exported="true"
        android:permission="android.permission.BIND_VPN_SERVICE" android:foregroundServiceType="systemExempted">
      <intent-filter><action android:name="android.net.VpnService"/></intent-filter>
      <meta-data android:name="android.net.VpnService.SUPPORTS_ALWAYS_ON" android:value="false"/>
    </service>
  </application>
</manifest>'''


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, variant, content=VALID, layout="merged_manifests"):
        path = self.root / layout / variant / "processManifest" / "AndroidManifest.xml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_both_variants(self):
        self.write("debug", VALID.replace('allowBackup="false"', 'allowBackup="false" android:debuggable="true"'))
        self.write("release")
        self.assertEqual([], CHECK.validate_variants(self.root, True))

    def test_missing_release_is_failure_only_when_required(self):
        self.write("debug")
        self.assertEqual([], CHECK.validate_variants(self.root, False))
        self.assertIn("no release merged manifest found", CHECK.validate_variants(self.root, True))

    def test_missing_debug_is_failure(self):
        self.write("release")
        self.assertIn("no debug merged manifest found", CHECK.validate_variants(self.root, True))

    def test_release_debuggable_fails(self):
        p = self.write("release", VALID.replace('allowBackup="false"', 'allowBackup="false" android:debuggable="true"'))
        self.assertTrue(CHECK.validate_manifest(p, "release"))

    def test_missing_bind_permission_fails(self):
        p = self.write("debug", VALID.replace('android:permission="android.permission.BIND_VPN_SERVICE"', ''))
        self.assertTrue(CHECK.validate_manifest(p, "debug"))

    def test_wrong_scope_declarations_fail(self):
        for old, new in [("systemExempted", "dataSync"), ('exported="true"', 'exported="false"'),
                         ('allowBackup="false"', 'allowBackup="true"'), ('android:value="false"', 'android:value="true"'),
                         ('android:name="android.net.VpnService"', 'android:name="wrong"'),
                         ('android.permission.INTERNET', 'android.permission.OTHER')]:
            with self.subTest(old=old):
                self.assertTrue(CHECK.validate_manifest(self.write("release", VALID.replace(old, new)), "release"))

    def test_duplicate_opt_out_fails(self):
        p = self.write("debug", VALID.replace("</service>", '<meta-data android:name="android.net.VpnService.SUPPORTS_ALWAYS_ON" android:value="true"/></service>'))
        self.assertTrue(CHECK.validate_manifest(p, "debug"))

    def test_invalid_second_manifest_is_not_ignored(self):
        self.write("debug")
        self.write("debug", "invalid", layout="merged_manifest")
        self.write("release")
        self.assertTrue(CHECK.validate_variants(self.root, True))


if __name__ == "__main__":
    unittest.main()
