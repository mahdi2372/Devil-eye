"""Tests for auto-admin double-click launcher, --elevate flag, and interactive console menu."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devils_eye import __main__ as cli_main  # noqa: E402
from devils_eye.cli_menu import run_interactive_menu  # noqa: E402
from devils_eye.core import platform_info  # noqa: E402


class CliMenuAndElevationTests(unittest.TestCase):
    def test_interactive_menu_exit_offline_and_verify(self):
        # Exit immediately with option 0
        rc = run_interactive_menu(elevated_declined=True, input_fn=lambda _: "0")
        self.assertEqual(rc, 0)

        # Option 6 runs real offline scan in <0.1s on any OS, Option 8 verifies DB chain, Option 0 exits
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "win"
            (img / "Windows" / "Prefetch").mkdir(parents=True)
            ws = Path(td) / "ws"
            old_home = os.environ.get("DEVILSEYE_HOME")
            os.environ["DEVILSEYE_HOME"] = str(ws)
            try:
                answers = iter(["99", "6", str(img), "", "8", "", "", "", "0"])
                with mock.patch("builtins.input", side_effect=lambda p="": next(answers)):
                    rc2 = run_interactive_menu(input_fn=lambda p="": next(answers))
                self.assertEqual(rc2, 0)
                reports = list((ws / "reports").glob("report-*.json"))
                self.assertGreaterEqual(len(reports), 1)
            finally:
                if old_home is None:
                    os.environ.pop("DEVILSEYE_HOME", None)
                else:
                    os.environ["DEVILSEYE_HOME"] = old_home

    def test_double_click_auto_elevate_triggers_and_declines_cleanly(self):
        # 1) When Windows & not elevated -> calls try_elevate_self and returns 0 cleanly
        with (
            mock.patch.object(platform_info, "is_windows", return_value=True),
            mock.patch.object(platform_info, "is_elevated", return_value=False),
            mock.patch.object(platform_info, "try_elevate_self", return_value=True) as m_elev,
        ):
            old_env = os.environ.pop("DEVILSEYE_NO_ELEVATE", None)
            try:
                rc = cli_main.main([])
                self.assertEqual(rc, 0)
                m_elev.assert_called_once()
            finally:
                if old_env is not None:
                    os.environ["DEVILSEYE_NO_ELEVATE"] = old_env

        # 2) When UAC is declined -> falls through to cmd_oneclick(elevated_declined=True)
        with (
            mock.patch.object(platform_info, "is_windows", return_value=True),
            mock.patch.object(platform_info, "is_elevated", return_value=False),
            mock.patch.object(platform_info, "try_elevate_self", return_value=False),
            mock.patch.object(cli_main, "cmd_oneclick", return_value=0) as m_menu,
        ):
            old_env = os.environ.pop("DEVILSEYE_NO_ELEVATE", None)
            try:
                rc = cli_main.main([])
                self.assertEqual(rc, 0)
                m_menu.assert_called_once_with(elevated_declined=True)
            finally:
                if old_env is not None:
                    os.environ["DEVILSEYE_NO_ELEVATE"] = old_env

    def test_elevated_attempt_flag_accepted_with_subcommand(self):
        with tempfile.TemporaryDirectory() as td:
            old_home = os.environ.get("DEVILSEYE_HOME")
            os.environ["DEVILSEYE_HOME"] = td
            try:
                rc = cli_main.main(["--elevated-attempt", "selftest"])
                self.assertEqual(rc, 0)
            finally:
                if old_home is None:
                    os.environ.pop("DEVILSEYE_HOME", None)
                else:
                    os.environ["DEVILSEYE_HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
