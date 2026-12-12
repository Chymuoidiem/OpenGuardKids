import ast
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

import hyperv_lab as lab
from conftest import ROOT


def script(action, tmp_path, **extra):
    values = {"vm_name": "OGK-Child-A", "log_path": tmp_path / "progress.log", "result_path": tmp_path / "result.json",
              "zip_path": tmp_path / "child.zip", "helper_path": tmp_path / "helper.cmd", "checkpoint": "clean-ready"}
    return lab.build_action_script(action, **{**values, **extra})


def test_hyperv_lab_uses_only_stdlib_imports():
    tree = ast.parse((ROOT / "hyperv_lab.py").read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert imported <= sys.stdlib_module_names


@pytest.mark.parametrize("action, expected, absent", [
    ("start", ["Start-Guest", "Wait-Guest", "Push-Package", "Open-Console"], ["Restore-VMCheckpoint", "Stop-VM -Name $VmName -Force"]),
    ("restore", ["Restore-VMCheckpoint -VMName $VmName -Name $Checkpoint -Confirm:$false", "Stop-VM -Name $VmName -TurnOff -Force",
                 "Push-Package"], ["Checkpoint-VM -Name"]),
    ("checkpoint", ["Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint"], ["Push-Package\n", "Restore-VMCheckpoint"]),
    ("stop", ["Stop-VM -Name $VmName -Force"], ["Push-Package\n", "-TurnOff"]),
    ("console", ["Start-Guest", "Open-Console"], ["Push-Package\n", "Stop-VM"]),
])
def test_action_scripts_run_only_their_own_cmdlets(tmp_path, action, expected, absent):
    body = script(action, tmp_path).split("\n$exitCode = 0\ntry {", 1)[1]
    assert all(item in body for item in expected)
    assert not any(item in body for item in absent)


def test_values_are_single_quoted_literals(tmp_path):
    text = script("restore", tmp_path, vm_name="Lab O'Brien $(calc)", checkpoint="paired `x`")
    values = dict(re.findall(r"^\$(\w+) = '((?:[^']|'')*)'$", text, re.M))
    assert values["VmName"] == "Lab O''Brien $(calc)"
    assert values["Checkpoint"] == "paired `x`"
    assert values["GuestZip"] == lab.GUEST_ZIP and values["GuestDesktopHelper"] == lab.GUEST_DESKTOP_HELPER


@pytest.mark.parametrize("kwargs, message", [
    ({"vm_name": ""}, "Tên VM"),
    ({"vm_name": "bad|name"}, "Tên VM"),
    ({"checkpoint": " "}, "Tên checkpoint"),
    ({"checkpoint": "a\nb"}, "Tên checkpoint"),
    ({"zip_path": None}, "gói Máy Con"),
])
def test_invalid_input_is_rejected_before_elevation(tmp_path, kwargs, message):
    with pytest.raises(ValueError, match=message):
        script("restore", tmp_path, **kwargs)
    with pytest.raises(ValueError):
        script("reboot", tmp_path)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell parser")
def test_generated_scripts_parse_in_windows_powershell(tmp_path):
    for action in lab.ACTIONS:
        path = tmp_path / f"{action}.ps1"
        path.write_text(script(action, tmp_path), encoding="utf-8-sig")
        check = ("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                 f"'{path}', [ref]$null, [ref]$e); if ($e) {{ $e | ForEach-Object {{ $_.Message }}; exit 1 }}")
        result = subprocess.run(["powershell", "-NoProfile", "-Command", check], capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, (action, result.stdout, result.stderr)


def test_guest_helper_is_ascii_crlf_and_runs_the_installer_with_all_users_python():
    helper = lab.GUEST_HELPER_CMD
    assert helper.isascii() and "\n" not in helper.replace("\r\n", "")
    assert lab.GUEST_ZIP in helper and "install_child_agent.py" in helper
    assert "-Verb RunAs" in helper and "%ProgramFiles%\\Python3*" in helper
    assert "sys.version_info >= (3, 11)" in helper


def test_run_action_streams_progress_and_reads_result(tmp_path):
    seen = {}

    def fake_elevate(script_path, on_tick=None):
        text = Path(script_path).read_text(encoding="utf-8-sig")
        values = dict(re.findall(r"^\$(\w+) = '((?:[^']|'')*)'$", text, re.M))
        seen["helper"] = Path(values["HelperPath"]).read_bytes()
        with open(values["LogPath"], "a", encoding="utf-8") as log:
            log.write("Bật VM (trạng thái hiện tại: Off)...\r\n")
            on_tick()
            log.write("Đã chép vào VM: " + lab.GUEST_ZIP + "\r\n")
        Path(values["ResultPath"]).write_text(json.dumps(
            {"ok": True, "message": "OK", "state": "Running", "checkpoints": "clean-ready"}), encoding="utf-8")
        return 0

    lines = []
    result = lab.run_action("start", vm_name="OGK-Child-A", zip_path=tmp_path / "child.zip",
                            log_fn=lines.append, elevate=fake_elevate, work_dir=tmp_path)
    assert result == lab.VmResult(True, "OK", "Running", ["clean-ready"], 0)
    assert lines == ["Bật VM (trạng thái hiện tại: Off)...", "Đã chép vào VM: " + lab.GUEST_ZIP]
    assert seen["helper"] == lab.GUEST_HELPER_CMD.encode("ascii")
    [run] = list(tmp_path.iterdir())  # kept for troubleshooting
    assert run.name.endswith("-start")
    assert {"vm-action.ps1", "progress.log", "result.json", "CaiDat-MayCon.cmd"} <= {p.name for p in run.iterdir()}


def test_old_runs_are_pruned(tmp_path):
    for index in range(lab.KEEP_RUNS + 5):
        (tmp_path / f"20261128-0000{index:02d}-stop").mkdir()
        (tmp_path / f"20261128-0000{index:02d}-stop" / "result.json").write_text("{}", encoding="utf-8")
    lab.prune_runs(tmp_path)
    remaining = sorted(p.name for p in tmp_path.iterdir())
    assert len(remaining) == lab.KEEP_RUNS and remaining[0] == "20261128-000005-stop"


def test_run_action_without_result_reports_failure(tmp_path):
    result = lab.run_action("stop", vm_name="OGK-Child-A", log_fn=lambda _: None,
                            elevate=lambda *_args, **_kw: 1, work_dir=tmp_path)
    assert not result.ok and result.exit_code == 1 and "Không nhận được kết quả" in result.message


@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell")
def test_failed_powershell_run_reports_its_error(tmp_path):
    def unelevated(script_path, on_tick=None):
        return subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path)],
                              capture_output=True, timeout=120).returncode

    lines = []
    result = lab.run_action("checkpoint", vm_name="ogk-test-missing-vm", checkpoint="x",
                            log_fn=lines.append, elevate=unelevated, work_dir=tmp_path)
    assert not result.ok and result.exit_code == 1 and result.message
    assert lines and lines[-1].startswith("[LỖI] ")
    [run] = list(tmp_path.iterdir())
    transcript = (run / "transcript.txt").read_text(encoding="utf-8-sig", errors="replace")
    assert "ogk-test-missing-vm" in transcript
    assert result.message in transcript
