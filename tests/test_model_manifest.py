from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


def load_shell_assignments(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not key.startswith("AIOS_MODEL_"):
            raise AssertionError(f"invalid model manifest line: {raw_line}")
        values[key] = value
    return values


class ModelManifestTests(unittest.TestCase):
    def test_manifest_has_immutable_source_and_digest(self) -> None:
        values = load_shell_assignments(ROOT / "config" / "model.env")
        self.assertRegex(values["AIOS_MODEL_REVISION"], r"^[0-9a-f]{40}$")
        self.assertRegex(values["AIOS_MODEL_SHA256"], r"^[0-9a-f]{64}$")
        self.assertGreater(int(values["AIOS_MODEL_SIZE"]), 1_000_000)
        self.assertIn(values["AIOS_MODEL_REVISION"], values["AIOS_MODEL_URL"])
        self.assertTrue(values["AIOS_MODEL_URL"].startswith("https://"))
        self.assertEqual(values["AIOS_MODEL_LICENSE"], "Apache-2.0")

    def test_installer_catalog_matches_bundled_manifest(self) -> None:
        import json

        values = load_shell_assignments(ROOT / "config" / "model.env")
        options = json.loads((ROOT / "config" / "installer-options.json").read_text(encoding="utf-8"))
        bundled = [profile for profile in options["ai_profiles"] if profile.get("bundled")]
        self.assertEqual(len(bundled), 1)
        profile = bundled[0]
        self.assertEqual(profile["model_repository"], values["AIOS_MODEL_REPOSITORY"])
        self.assertEqual(profile["model_revision"], values["AIOS_MODEL_REVISION"])
        self.assertEqual(profile["model_license"], values["AIOS_MODEL_LICENSE"])
        self.assertEqual(profile["model_bytes"], int(values["AIOS_MODEL_SIZE"]))
        self.assertEqual(profile["model_sha256"], values["AIOS_MODEL_SHA256"])


if __name__ == "__main__":
    unittest.main()
