"""Check both entry points without opening interactive windows."""
from unittest import TestCase
from unittest.mock import patch

import app
from windows import launcher


class LaunchModeTests(TestCase):
    def test_direct_start(self):
        for entry in (app, launcher):
            with self.subTest(module=entry.__name__), patch("sys.argv", ["CyberSafeAI"]), \
                    patch("cybersafe.desktop.run_desktop", return_value=0) as run:
                self.assertEqual(entry.main(), 0)
                run.assert_called_once_with(personal=True)

    def test_explicit_owner(self):
        with patch("sys.argv", ["app.py", "owner"]), patch("cybersafe.desktop.run_desktop") as run:
            app.main()
            run.assert_called_once_with(personal=False)

    def test_optional_windows_modes(self):
        for arg in ("--demo", "--owner", "--connect"):
            with self.subTest(mode=arg), patch("sys.argv", ["CyberSafeAI.exe", arg]), \
                    patch("cybersafe.desktop.run_desktop") as run:
                launcher.main()
                run.assert_called_once_with(packaged=True)
