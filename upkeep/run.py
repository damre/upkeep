"""Run commands and stream their output to a job log."""
from __future__ import annotations
import itertools, os, shutil, subprocess, tempfile, time
from pathlib import Path


class CommandError(Exception):
    pass


BASE_ENV = {"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "LC_ALL": "C.UTF-8",
            "HOME": os.environ.get("HOME", "/root")}
_seq = itertools.count(1)


def capture(cmd: list[str], env: dict | None = None, timeout: int = 120, ok_codes=(0,)) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                           env={**BASE_ENV, **(env or {})}, stdin=subprocess.DEVNULL)
    except FileNotFoundError as e:
        raise CommandError(f"{cmd[0]} is not installed") from e
    except subprocess.TimeoutExpired as e:
        raise CommandError(f"{cmd[0]} took longer than {timeout} seconds") from e
    if p.returncode not in ok_codes:
        raise CommandError((p.stderr.strip() or p.stdout.strip() or f"exit code {p.returncode}")[-600:])
    return p.stdout


def stream(cmd: list[str], log, env: dict | None = None, timeout: int = 3600, isolate: bool = False):
    """Run a command and log each line.

    isolate: run in its own systemd unit, so that a package upgrade that restarts
    this service cannot kill dpkg halfway through.
    """
    env = env or {}
    fd, name = tempfile.mkstemp(prefix="upkeep-", suffix=".log")
    out = Path(name)
    full_env = {**BASE_ENV, **env}
    log("$ " + " ".join(cmd))
    unit = None
    if isolate and os.geteuid() == 0 and os.path.isdir("/run/systemd/system") and shutil.which("systemd-run"):
        unit = f"upkeep-task-{os.getpid()}-{next(_seq)}"
        cmd = ["systemd-run", f"--unit={unit}", "--wait", "--collect", "--quiet",
               "-p", f"StandardOutput=append:{name}", "-p", f"StandardError=append:{name}",
               *[f"--setenv={k}={v}" for k, v in full_env.items()], "--", *cmd]
    tail: list[str] = []
    try:
        p = subprocess.Popen(cmd, stdout=fd, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=full_env)
        os.close(fd)
        start = time.time()
        with out.open(errors="replace") as f:
            buf = ""
            while True:
                done = p.poll() is not None
                buf += f.read()
                *lines, buf = buf.replace("\r", "\n").split("\n")
                if done and buf:
                    lines, buf = lines + [buf], ""
                for line in lines:
                    if line.strip():
                        log(line.rstrip()[:500])
                        tail = (tail + [line.strip()])[-4:]
                if done:
                    break
                if time.time() - start > timeout:
                    if unit:
                        subprocess.run(["systemctl", "stop", unit], check=False)
                    p.kill()
                    p.wait()
                    raise CommandError(f"stopped after {timeout // 60} minutes")
                time.sleep(0.3)
        if p.returncode:
            raise CommandError(" / ".join(tail)[-500:] or f"exit code {p.returncode}")
    except FileNotFoundError as e:
        raise CommandError(f"{cmd[0]} is not installed") from e
    finally:
        out.unlink(missing_ok=True)
