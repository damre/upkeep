"""Arch Linux packages. Takes the place of the apt functions in system.py.

Arch does not support upgrading some packages and not others, so there are no easy packages and no
separate critical fixes here: everything waits for the full upgrade, and Upkeep only reports.
"""
from __future__ import annotations
import email.utils, glob, hashlib, html, os, platform, re, shutil, time
from pathlib import Path
import httpx
from .run import CommandError, capture, stream

# A copy of the package lists. Refreshing the real ones without upgrading would mean that the next
# `pacman -S something` mixes old and new packages. World-readable, for pacman's download user.
LISTS = Path("/var/cache/upkeep/pacman")
REAL = Path("/var/lib/pacman")
LOG = Path("/var/log/pacman.log")
NEWS = "https://archlinux.org/feeds/news/"
PACMAN = ["pacman", "--noconfirm", "--color", "never"]
REBOOT = re.compile(r"^(linux(-(lts|zen|hardened|rt|rt-lts))?|linux-firmware.*|(amd|intel)-ucode|systemd(-libs)?|glibc|"
                    r"openssl|dbus.*|cryptsetup|lvm2|mdadm|grub|mkinitcpio|dracut|nvidia.*)$")
_QU = re.compile(r"^(\S+) (\S+) -> (\S+)( \[.*\])?$")
_news: tuple[float, list] = (0, [])


def on_lists(*args: str, ok_codes=(0,)) -> str:
    return capture([*PACMAN, "--dbpath", str(LISTS), *args], ok_codes=ok_codes, timeout=300)


def installed() -> dict[str, str]:
    return dict(line.split(" ", 1) for line in capture(["pacman", "-Q", "--color", "never"]).splitlines() if " " in line)


def refresh(log):
    LISTS.mkdir(parents=True, exist_ok=True)
    for d in (LISTS.parent, LISTS):
        d.chmod(0o755)
    local = LISTS / "local"
    if not local.is_symlink():
        local.symlink_to(REAL / "local")
    if (LISTS / "db.lck").exists():  # only this service uses the copy, one job at a time
        (LISTS / "db.lck").unlink()
    stream([*PACMAN, "-Sy", "--noprogressbar", "--dbpath", str(LISTS), "--logfile", "/dev/null"], log, isolate=True)


def pending() -> list[dict]:
    if not (LISTS / "sync").is_dir():
        raise CommandError("The package lists have not been downloaded yet. Check for updates first")
    out = []
    for line in on_lists("-Qu", ok_codes=(0, 1)).splitlines():  # 1 means nothing to upgrade
        if m := _QU.match(line):
            reason = "Ignored in pacman.conf" if m[4] else "Needs a reboot" if REBOOT.match(m[1]) else "With the full upgrade"
            out.append({"name": m[1], "old": m[2], "new": m[3], "security": False, "reason": reason})
    return out


def plan() -> tuple[list[dict], list[str]]:
    """New packages the upgrade brings in, and installed ones it replaces. Fails if pacman cannot plan it.

    pacman does not mention replacements when it only prints a plan, so compare what each package declares.
    """
    have, new, gone = installed(), [], set()
    for line in on_lists("-Sup", "--print-format", "PLAN|%n|%v|%R").splitlines():
        if not line.startswith("PLAN|"):
            continue
        _, name, version, replaces = line.split("|", 3)
        if name not in have:
            new.append({"name": name, "old": None, "new": version, "security": False, "reason": "New package"})
        for r in replaces.split():
            m = re.match(r"([^<>=]+)(?:([<>=]+)(.+))?$", r)
            if m and m[1] in have and m[1] != name and (not m[2] or _holds(have[m[1]], m[2], m[3])):
                gone.add(m[1])
    return new, sorted(gone)


def _holds(version: str, op: str, bound: str) -> bool:
    if "-" not in bound:  # without a release number, only the version counts
        version = version.rsplit("-", 1)[0]
    c = int(capture(["vercmp", version, bound]))
    return c < 0 and "<" in op or c > 0 and ">" in op or c == 0 and "=" in op


def last_upgrade() -> float:
    try:
        times = re.findall(r"^\[([^\]]+)\] \[PACMAN\] starting full system upgrade", LOG.read_text(errors="replace"), re.M)
        return time.mktime(time.strptime(times[-1][:19].replace("T", " "), "%Y-%m-%d %H:%M:%S" if len(times[-1]) > 16 else "%Y-%m-%d %H:%M"))
    except (OSError, IndexError, ValueError):
        return time.time() - 30 * 86400


def news(since: float) -> list[dict]:
    """Arch announces upgrades that need manual steps on its news page. A failure must not stop a check."""
    global _news
    if time.time() - _news[0] > 3600:
        try:
            r = httpx.get(NEWS, timeout=20, follow_redirects=True, headers={"User-Agent": "upkeep"})
            r.raise_for_status()
            tag = lambda name, x: html.unescape((re.search(rf"<{name}>(.*?)</{name}>", x, re.S) or ["", ""])[1]).strip()
            _news = (time.time(), [{"title": tag("title", x), "url": tag("link", x),
                                    "ts": email.utils.parsedate_to_datetime(tag("pubDate", x)).timestamp()}
                                   for x in re.findall(r"<item>(.*?)</item>", r.text, re.S)])
        except (httpx.HTTPError, ValueError, TypeError):
            pass  # warnings() says so
    return [n for n in _news[1] if n["ts"] > since and n["url"].startswith("https://archlinux.org/")]


def warnings() -> list[str]:
    """Reasons not to trust an empty list. Call after news()."""
    out = []
    if not _news[1] or time.time() - _news[0] > 86400:
        out.append("The Arch news could not be read. Look at archlinux.org/news yourself before upgrading")
    try:
        # pacman gives the file the mirror's own date, and `extra` normally changes several times a day
        days = (time.time() - (LISTS / "sync/extra.db").stat().st_mtime) / 86400
        if days > 3:
            out.append(f"Your mirror's package list is {days:.0f} days old, so newer upgrades and fixes are missing here. "
                       "Choose another mirror in /etc/pacman.d/mirrorlist")
    except OSError:
        pass
    return out


def pacnew() -> list[str]:
    """New default config files that pacman put next to ones that were edited."""
    return sorted(os.path.join(d, f) for d, _, files in os.walk("/etc") for f in files if f.endswith(".pacnew"))


def stale_services(proc: str = "/proc") -> list[str]:
    """Services that still have a deleted library open. Arch has no needrestart package."""
    out = set()
    for maps in glob.glob(f"{proc}/[0-9]*/maps"):
        try:
            text = Path(maps).read_text(errors="replace")
            if re.search(r" /usr/(?:lib|bin)\S* \(deleted\)$", text, re.M):
                unit = re.search(r"system\.slice/(?:\S*/)?([^/\s]+\.service)", Path(maps).with_name("cgroup").read_text())
                if unit:
                    out.add(unit[1])
        except OSError:  # the process ended, or belongs to someone else
            pass
    return sorted(out)


def status(hold: list[str]) -> dict:
    pkgs = pending()
    removals, problem = [], None
    try:
        new, removals = plan()
        pkgs += new
    except CommandError as e:
        problem = str(e)
    return {"checked": time.time(), "packages": pkgs, "removals": removals, "stale_services": stale_services(),
            "news": news(last_upgrade()), "warnings": warnings(), "pacnew": pacnew(), "problem": problem}


def preview() -> dict:
    new, removals = plan()
    count = len(new) + sum(not p["reason"].startswith("Ignored") for p in pending())
    return {"packages": count, "removals": removals, "unused": [], "news": news(last_upgrade()), "warnings": warnings()}


def fingerprint() -> str:
    text = on_lists("-Qu", ok_codes=(0, 1))
    try:
        text += str(plan())
    except CommandError as e:
        text += str(e)
    return hashlib.sha256(f"{os.stat(REAL / 'local').st_mtime_ns}\n{text}".encode()).hexdigest()


def install_easy(status_: dict, log) -> list[str]:
    return []


def install_critical(names: list[str], log):
    raise CommandError("Arch does not support upgrading single packages, so this needs the full upgrade")


def full_upgrade(allowed_removals: list[str], snaps: bool, log, allowed_unused: list[str] | None = None):
    if installing():
        raise CommandError("Another pacman is running, or was interrupted and left /var/lib/pacman/db.lck behind")
    extra = sorted(set(plan()[1]) - set(allowed_removals))
    if extra:
        raise CommandError("The upgrade would now replace packages you have not confirmed: " + ", ".join(extra))
    # An old keyring makes every newer signature look invalid, so it goes first
    stream([*PACMAN, "-Sy", "--needed", "--noprogressbar", "archlinux-keyring"], log, isolate=True)
    stream([*PACMAN, "-Su", "--noprogressbar"], log, isolate=True, timeout=7200)
    if shutil.which("paccache"):
        stream(["paccache", "-r"], log, isolate=True)  # keeps three versions of each package
    else:
        log("Package cache kept. Install pacman-contrib to let Upkeep trim it")
    if snaps and shutil.which("snap"):
        try:
            stream(["snap", "refresh"], log, isolate=True)
        except CommandError as e:
            log(f"Snap refresh failed, continuing: {e}")


def reboot_required(modules: str = "/usr/lib/modules") -> str | None:
    """An upgrade removes the running kernel's modules, so nothing new can be loaded until a restart."""
    kernels = [os.path.basename(os.path.dirname(p)) for p in glob.glob(f"{modules}/*/vmlinuz")]
    running = platform.release()
    if kernels and running not in kernels:
        return f"Kernel {', '.join(sorted(kernels))} is installed but {running} is running"
    return None


def installing() -> bool:
    return (REAL / "db.lck").exists()
