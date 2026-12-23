"""Safety regressions for Gradle resolved dependency output parsing."""
import unittest
from scripts.check_gradle_classpath import check_versions, CRITICAL_MODULES, PATCHED_VERSION


def example(version: str, replacement: str | None = None) -> str:
    return "\n".join(
        f"+--- io.netty:{module}:{version}"
        + (f" -> {replacement} (*)" if replacement else " (*)")
        for module in sorted(CRITICAL_MODULES)
    )


class TestNettyBuildscriptClasspath(unittest.TestCase):
    def test_all_fixed(self):
        self.assertEqual(check_versions(example(PATCHED_VERSION)), [])

    def test_original_transitive_version_is_allowed_when_resolved_fixed(self):
        self.assertEqual(check_versions(example("4.1.110.Final", PATCHED_VERSION)), [])

    def test_absence_permitted_only_for_agp9(self):
        self.assertEqual(check_versions("No dependencies", allow_no_netty=True), [])
        self.assertTrue(check_versions("No dependencies", allow_no_netty=False))

    def test_agp9_must_still_reject_unpatched_present_netty(self):
        self.assertTrue(check_versions(example("4.1.110.Final"), allow_no_netty=True))

    def test_agp9_rejects_non_4_1_netty_versions(self):
        for version in ("4.2.0.Final", "4.0.30.Final"):
            with self.subTest(version=version):
                self.assertTrue(check_versions(example(version), allow_no_netty=True))

    def test_agp9_rejects_single_non_4_1_netty_line(self):
        self.assertTrue(check_versions(
            "+--- io.netty:netty-handler:4.2.0.Final (*)",
            allow_no_netty=True,
        ))

    def test_mixed_patched_and_non_4_1_module_is_rejected(self):
        report = example(PATCHED_VERSION) + "\n+--- io.netty:netty-common:4.0.30.Final (*)"
        self.assertTrue(check_versions(report, allow_no_netty=True))

    def test_unparseable_netty_reference_is_not_treated_as_absent(self):
        self.assertTrue(check_versions("io.netty:netty-handler:", allow_no_netty=True))

    def test_unfixed_resolved_version_is_rejected(self):
        self.assertTrue(check_versions(example("4.1.110.Final")))

    def test_missing_modules_are_rejected(self):
        self.assertTrue(check_versions("No dependencies"))

    def test_mixed_resolved_versions_are_rejected(self):
        self.assertTrue(check_versions(example(PATCHED_VERSION) + "\n+--- io.netty:netty-handler:4.1.110.Final"))


if __name__ == "__main__":
    unittest.main()
