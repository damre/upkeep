"""Runs the real script with its paths moved to a temporary folder and a fake systemctl."""
import os, pathlib, re, sqlite3, subprocess
import pytest

SCRIPT = pathlib.Path(__file__).parent.parent / "uninstall.sh"
PROGRAM = ["opt/upkeep/upkeep/app.py", "etc/systemd/system/upkeep.service", "etc/needrestart/conf.d/upkeep.conf"]
DATA = ["etc/upkeep/upkeep.env", "var/lib/upkeep/backups/x.yml"]
OTHER = ["opt/other/x", "etc/needrestart/conf.d/other.conf", "etc/systemd/system/other.service", "var/lib/other/x"]


@pytest.fixture
def box(tmp_path):
    root = tmp_path / "root"
    for f in PROGRAM + DATA + OTHER:
        (root / f).parent.mkdir(parents=True, exist_ok=True); (root / f).write_text("x")
    db = sqlite3.connect(root / "var/lib/upkeep/upkeep.db"); db.execute("CREATE TABLE jobs(title, status)")
    db.execute("INSERT INTO jobs VALUES('Old', 'done')"); db.commit()
    text = SCRIPT.read_text().replace("[[ $EUID -eq 0 ]]", "[[ 0 -eq 0 ]]")
    text = re.sub(r"(?<![\w.])/(opt|etc|var)/", rf"{root}/\1/", text)
    (tmp_path / "u.sh").write_text(text)
    (tmp_path / "bin").mkdir(); s = tmp_path / "bin/systemctl"; s.write_text(f'#!/bin/sh\necho "$@" >> {tmp_path}/calls\n'); s.chmod(0o755)

    def run(*args, answer=""):
        r = subprocess.run(["bash", tmp_path / "u.sh", *args], input=answer, text=True, capture_output=True,
                           env={**os.environ, "PATH": f"{tmp_path}/bin:{os.environ['PATH']}"})
        return r.returncode, r.stdout + r.stderr
    run.db, run.calls = db, tmp_path / "calls"
    run.left = lambda files: [f for f in files if (root / f).exists()]
    return run


def test_keeps_settings_and_can_run_twice(box):
    assert box()[0] == 0 and box.left(PROGRAM) == [] and box.left(DATA + OTHER) == DATA + OTHER
    assert "disable --now --quiet upkeep" in box.calls.read_text() and box()[0] == 0


def test_purge_needs_a_yes(box):
    for a in ("", "no\n"):
        assert box("--purge", answer=a)[0] == 1 and box.left(PROGRAM + DATA) == PROGRAM + DATA
    assert box("--purge", answer="yes\n")[0] == 0 and box.left(PROGRAM + DATA) == [] and box.left(OTHER) == OTHER


def test_waits_for_running_jobs(box):
    box.db.execute("INSERT INTO jobs VALUES('Update app', 'running')"); box.db.commit()
    code, out = box(); assert code == 1 and "Update app" in out and box.left(PROGRAM) == PROGRAM
    assert box("--force")[0] == 0 and box.left(PROGRAM) == []


def test_unknown_option_and_root(box):
    assert box("--purg")[0] == 1 and box.left(PROGRAM) == PROGRAM
    if os.geteuid():
        assert "sudo" in subprocess.run([SCRIPT], capture_output=True, text=True).stdout
