"""Launcher routing tests without operational keys or network connections."""
import os
import sys
from unittest.mock import patch

import pytest

import destroyer
import production_gate


@pytest.mark.parametrize("mode,role", [("chat", "alpha"), ("alpha", "alpha"), ("bravo", "bravo")])
def test_station_failure_and_gate(monkeypatch, mode, role):
    monkeypatch.delenv("P2P_LAB_MODE", raising=False)
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "inherited")
    monkeypatch.setenv("P2P_DATA_PLANE", "python")
    monkeypatch.setattr(sys, "argv", ["destroyer.py", mode])
    with patch.object(production_gate, "arm_production_gate") as arm, patch("subprocess.run") as run:
        run.return_value.returncode = 7
        with pytest.raises(SystemExit) as error:
            destroyer.main()
        assert error.value.code == 7
        arm.assert_called_once_with("destroyer_cli_default")
        assert os.environ["P2P_DATA_PLANE"] == "rust"
        run.assert_called_once_with(
            [sys.executable, str(destroyer.ROOT / "secure_p2p.py"), role], cwd=None
        )


def test_missing_pair_launcher_never_provisions_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(destroyer, "ROOT", tmp_path)
    with patch("subprocess.run") as run, patch("subprocess.Popen") as spawn:
        with pytest.raises(SystemExit, match="unavailable"):
            destroyer.launch_dual_tactical_terminals()
        run.assert_not_called()
        spawn.assert_not_called()
    assert not list(tmp_path.iterdir())


def test_pair_preflight_failure_propagates(tmp_path, monkeypatch):
    monkeypatch.setattr(destroyer, "ROOT", tmp_path)
    monkeypatch.setenv("SystemRoot", str(tmp_path))
    (tmp_path / "launch_tactical_terminals.bat").touch()
    with patch.object(sys, "platform", "win32"), patch("subprocess.run") as run:
        run.return_value.returncode = 2
        with pytest.raises(SystemExit) as error:
            destroyer.launch_dual_tactical_terminals()
        assert error.value.code == 2
        assert run.call_args.kwargs["cwd"] == tmp_path
        assert run.call_args.args[0][1:] == ["/d", "/c", "launch_tactical_terminals.bat"]
