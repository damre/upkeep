"""Packages and restarts: what is pending, what is safe, and how to install it.

The package functions here are for Debian and Ubuntu. On Arch, arch.py replaces them (see the end)."""
from __future__ import annotations
import errno, fcntl, fnmatch, glob, hashlib, json, os, platform, re, shutil, time
from .run import BASE_ENV, CommandError, capture, stream

APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "APT_LISTCHANGES_FRONTEND": "none"}
APT = ["apt-get", "-y", "-o", "DPkg::Lock::Timeout=600",
       "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]

NEEDS_REBOOT = ["linux-image*", "linux-headers*", "linux-modules*", "linux-generic*", "linux-virtual*",
                "linux-tools*", "linux-firmware", "firmware-*", "*-microcode", "libc6*", "libc-bin", "systemd*",
                "libsystemd*", "libudev*", "udev", "libpam-systemd", "libnss-systemd", "dbus*", "libdbus*",
                "libssl*", "openssl*", "grub*", "shim*", "initramfs-tools*", "dracut*", "cryptsetup*", "lvm2",
                "mdadm", "nvidia-*", "libnvidia-*", "*-dkms", "zfs*"]
_INST = re.compile(r"^Inst (\S+)(?: \[([^\]]+)\])? \((\S+) (.*?)(?: \[[^\]]*\])?\)")
_REMV = re.compile(r"^(?:Remv|Purg) (\S+)")


def parse_simulation(out: str) -> tuple[list[dict], list[str]]:
    inst, remv = [], []
    for line in out.splitlines():
        if m := _INST.match(line):
            inst.append({"name": m[1], "old": m[2], "new": m[3], "security": "security" in m[4].lower()})
        elif m := _REMV.match(line):
            remv.append(m[1])
    return inst, sorted(set(remv))


def installed() -> dict[str, str]:
    """Every installed package and snap with its version, to see afterwards what really changed."""
    out = {}
    for line in capture(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}|${binary:Package}|${Version}\n"]).splitlines():
        st, name, ver = line.split("|", 2)
        if st.startswith(("ii", "hi")):
            out[name] = ver
    if shutil.which("snap"):
        try:
            for line in capture(["snap", "list"]).splitlines()[1:]:
                name, ver, rev = line.split()[:3]
                out[f"{name} (snap)"] = f"{ver} rev {rev}"
        except (CommandError, ValueError):
            pass
    return out


def simulate(*args: str) -> tuple[list[dict], list[str]]:
    return parse_simulation(capture(["apt-get", "-s", "-o", "Debug::NoLocking=1", *args], timeout=180))


def matches(name: str, patterns) -> bool:
    return any(fnmatch.fnmatch(name.split(":")[0], p) for p in patterns)


def active_services() -> set[str]:
    try:
        out = capture(["systemctl", "list-units", "--type=service", "--state=running", "--plain", "--no-legend"])
    except CommandError:
        return set()
    return {line.split()[0] for line in out.splitlines() if line.strip()}


def package_services(name: str, active: set[str]) -> list[str]:
    try:
        files = capture(["dpkg", "-L", name])
    except CommandError:
        return []
    units = {os.path.basename(f) for f in files.splitlines() if f.endswith(".service")}
    hit = {u for u in active if u in units or ("@" in u and re.sub(r"@.*\.service$", "@.service", u) in units)}
    return sorted(hit)


def classify(pkgs: list[dict], hold: list[str], active: set[str] | None = None, services=package_services):
    """Mark each package easy, or say why it has to wait for the button."""
    active = active_services() if active is None else active
    for p in pkgs:
        p["reason"] = None
        if p["old"] is None:
            p["reason"] = "New package"
        elif matches(p["name"], hold):
            p["reason"] = "On your wait list"
        elif matches(p["name"], NEEDS_REBOOT):
            p["reason"] = "Needs a reboot"
        elif s := services(p["name"], active):
            p["reason"] = "Restarts " + ", ".join(x.removesuffix(".service") for x in s[:3])
    return pkgs


def reboot_required() -> str | None:
    if os.path.exists("/run/reboot-required") or os.path.exists("/var/run/reboot-required"):
        return "A package update asked for a restart"
    # Debian does not always create that file, so also compare kernels
    running = platform.release()
    flavour = running.rsplit("-", 1)[-1]
    nat = lambda s: [int(x) if x.isdigit() else -1 for x in re.findall(r"\d+|rc", s)]
    installed = [k.split("vmlinuz-", 1)[1] for k in glob.glob("/boot/vmlinuz-*")]
    same = [k for k in installed if k.rsplit("-", 1)[-1] == flavour]
    newest = max(same, key=nat, default=None)
    if newest and nat(newest) > nat(running):
        return f"Kernel {newest} is installed but {running} is running"
    return None


def has_needrestart() -> bool:
    return shutil.which("needrestart", path=BASE_ENV["PATH"] + ":/usr/sbin:/sbin") is not None


def stale_services() -> list[str]:
    """Services still using old libraries, if needrestart is available."""
    if not has_needrestart() or os.geteuid() != 0:
        return []
    try:
        out = capture(["needrestart", "-b", "-r", "l"], timeout=120)
    except CommandError:
        return []
    return sorted({x.split(":", 1)[1].strip() for x in out.splitlines() if x.startswith("NEEDRESTART-SVC:")})


def fingerprint() -> str:
    """Changes whenever a package is installed or a different set of upgrades is on offer."""
    out = capture(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"], timeout=180)
    try:
        installed = os.stat("/var/lib/dpkg/status").st_mtime_ns
    except OSError:
        installed = 0
    return hashlib.sha256(f"{installed}\n{out}".encode()).hexdigest()


def status(hold: list[str]) -> dict:
    pkgs, removals = simulate("dist-upgrade")
    return {"checked": time.time(), "packages": classify(pkgs, hold), "removals": removals,
            "stale_services": stale_services()}


def preview() -> dict:
    pkgs, removals = simulate("dist-upgrade")
    return {"packages": len(pkgs), "removals": removals, "unused": simulate("autoremove")[1], "news": []}


def refresh(log):
    stream([*APT, "update"], log, env=APT_ENV, isolate=True)


def choose_easy(easy: set[str], sim=simulate) -> list[str]:
    """The easy packages that can be installed without pulling in anything that is not easy."""
    def clean(names):
        try:
            inst, remv = sim("install", "--only-upgrade", *names)
        except CommandError:
            return False
        return not remv and {p["name"] for p in inst} <= easy
    names = sorted(easy)
    if not names or clean(names):
        return names
    names = [n for n in names if clean([n])]
    return names if names and clean(names) else []


def install_easy(status_: dict, log) -> list[str]:
    names = choose_easy({p["name"] for p in status_["packages"] if not p["reason"]})
    if not names:
        return []
    # Naming a package can mark it as manually installed, which would break autoremove later
    auto = set(capture(["apt-mark", "showauto"]).split())
    was_auto = [n for n in names if n in auto]
    try:
        # Suspend needrestart: easy upgrades must not restart anything
        stream([*APT, "install", "--only-upgrade", "--no-remove", *names], log,
               env={**APT_ENV, "NEEDRESTART_SUSPEND": "1"}, isolate=True)
    finally:
        if was_auto:
            capture(["apt-mark", "auto", *was_auto])
    return names


def install_critical(names: list[str], log):
    """Install security fixes now. Services restart so the fix takes effect; the server never does."""
    _, remv = simulate("install", "--only-upgrade", *names)
    if remv:
        raise CommandError("The fix would remove packages, so it needs the full upgrade: " + ", ".join(remv))
    auto = set(capture(["apt-mark", "showauto"]).split())
    was_auto = [n for n in names if n in auto]
    try:
        stream([*APT, "install", "--only-upgrade", "--no-remove", *names], log,
               env={**APT_ENV, "NEEDRESTART_MODE": "a"}, isolate=True)
    finally:
        if was_auto:
            capture(["apt-mark", "auto", *was_auto])


def full_upgrade(allowed_removals: list[str], snaps: bool, log, allowed_unused: list[str] | None = None):
    """allowed_unused: the unused packages the user saw before starting. None allows any."""
    _, removals = simulate("dist-upgrade")
    extra = sorted(set(removals) - set(allowed_removals))
    if extra:
        raise CommandError("The upgrade would now remove packages you have not confirmed: " + ", ".join(extra))
    env = {**APT_ENV, "NEEDRESTART_SUSPEND": "1"}  # the reboot, or the next one, restarts everything
    stream([*APT, "dist-upgrade"], log, env=env, isolate=True, timeout=7200)
    # The upgrade itself leaves more packages unused, old kernels for example, which nobody has seen yet
    _, unused = simulate("autoremove")
    extra = sorted(set(unused) - set(allowed_unused)) if allowed_unused is not None else []
    if not extra:
        stream([*APT, "autoremove", "--purge"], log, env=env, isolate=True)
    else:
        log(f"Kept {len(extra)} packages that became unused during this upgrade: {', '.join(extra)}. "
            "The next full upgrade lists them before it removes them")
        seen = sorted(set(unused) & set(allowed_unused))
        if seen and set(simulate("purge", *seen)[1]) <= set(seen):
            stream([*APT, "purge", *seen], log, env=env, isolate=True)
    stream([*APT, "clean"], log, env=env, isolate=True)
    if snaps and shutil.which("snap"):
        try:
            stream(["snap", "refresh"], log, isolate=True)
        except CommandError as e:
            log(f"Snap refresh failed, continuing: {e}")


def boot_id() -> str:
    with open("/proc/sys/kernel/random/boot_id") as f:
        return f.read().strip()


def reboot():
    capture(["systemctl", "reboot"])


def installing() -> bool:
    try:
        with open("/var/lib/dpkg/lock-frontend", "r+") as f:
            fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, PermissionError) as e:
        return isinstance(e, BlockingIOError) or e.errno == errno.EACCES and os.geteuid() == 0
    except OSError:
        pass
    return False


def restart_blockers(services: list[str]) -> list[str]:
    """Work outside Upkeep that a restart would cut off."""
    out = []
    if services:
        try:
            shown = capture(["systemctl", "show", "-p", "Id", "-p", "ActiveState", "--", *services])
            for block in shown.strip().split("\n\n"):
                kv = dict(x.split("=", 1) for x in block.splitlines() if "=" in x)
                if kv.get("ActiveState") in ("active", "activating", "reloading", "deactivating"):
                    out.append(f"{kv['Id']} is running")
        except CommandError as e:
            out.append(f"Could not check services: {e}")  # when unsure, do not restart
    if installing():
        out.append("packages are being installed")
    try:
        login1 = ["org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager"]
        for what, who, why, mode, *_ in json.loads(capture(["busctl", "call", "--json=short", *login1, "ListInhibitors"]))["data"][0]:
            if mode == "block" and "shutdown" in what.split(":"):
                out.append(f"{who} asked to prevent a restart ({why})")
    except (CommandError, ValueError, LookupError):
        pass
    return out


def remote_sessions() -> list[str]:
    try:
        ids = [x.split()[0] for x in capture(["loginctl", "list-sessions", "--no-legend"]).splitlines() if x.strip()]
        out = []
        for i in ids:
            kv = dict(x.split("=", 1) for x in capture(["loginctl", "show-session", i, "-p", "Name", "-p", "Remote",
                      "-p", "RemoteHost", "-p", "Class", "-p", "State"]).splitlines() if "=" in x)
            if kv.get("Remote") == "yes" and kv.get("Class", "user").startswith("user") and kv.get("State") != "closing":
                out.append(f"{kv.get('Name')} from {kv.get('RemoteHost') or 'unknown'}")
        return sorted(out)
    except CommandError:
        return []


def free_gb(path: str) -> float:
    try:
        return shutil.disk_usage(path).free / 1e9
    except OSError:
        return float("inf")


def uptime() -> float:
    with open("/proc/uptime") as f:
        return float(f.read().split()[0])


def host_info() -> dict:
    rel = platform.freedesktop_os_release()
    d = shutil.disk_usage("/")
    return {"hostname": platform.node(), "os": rel.get("PRETTY_NAME", "Linux"), "kernel": platform.release(),
            "uptime": uptime(), "disk_free": d.free, "disk_total": d.total,
            "root": os.geteuid() == 0, "arch": ARCH}


def is_arch() -> bool:
    try:
        return platform.freedesktop_os_release().get("ID") == "arch"
    except OSError:
        return False


ARCH = is_arch()
if ARCH:
    from .arch import (fingerprint, full_upgrade, install_critical, install_easy, installed, installing,  # noqa: F811
                       preview, reboot_required, refresh, stale_services, status)
