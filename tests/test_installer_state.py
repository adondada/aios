from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src" / "installer"))

from state import (  # noqa: E402
    ConfigurationError,
    InstallerState,
    load_options,
    option_by_id,
    validate_state,
)


class InstallerStateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.options = load_options(ROOT / "config" / "installer-options.json")

    def test_defaults_are_valid(self) -> None:
        validate_state(InstallerState(), self.options)

    def test_every_shell_has_packages(self) -> None:
        for shell in self.options["shells"]:
            self.assertTrue(shell["packages"], shell["id"])
            self.assertIn(shell["display_manager"], {"lightdm", "gdm", "sddm", "plasmalogin"})

    def test_plasma_and_sway_do_not_request_conflicting_display_managers(self) -> None:
        plasma = option_by_id(self.options, "shells", "plasma")
        sway = option_by_id(self.options, "shells", "sway")
        self.assertEqual(plasma["display_manager"], "plasmalogin")
        self.assertNotIn("sddm", plasma["packages"])
        self.assertEqual(sway["display_manager"], "lightdm")
        self.assertNotIn("sddm", sway["packages"])

    def test_unknown_shell_is_rejected(self) -> None:
        with self.assertRaises(ConfigurationError):
            validate_state(InstallerState(shell_id="not-a-shell"), self.options)

    def test_public_summary_contains_no_credentials(self) -> None:
        summary = InstallerState().public_summary()
        self.assertNotIn("password", summary)
        self.assertNotIn("encryption_key", summary)

    def test_option_lookup(self) -> None:
        self.assertEqual(option_by_id(self.options, "shells", "xfce")["name"], "XFCE")


if __name__ == "__main__":
    unittest.main()
