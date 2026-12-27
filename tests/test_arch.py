import json, os, pathlib, time
import httpx, pytest
from upkeep import arch, security as sec
from upkeep.run import CommandError

QU = "audit 4.2.1-1 -> 4.2.2-1\nlinux 7.3.10.arch1-1 -> 7.3.11.arch1-2\nfoo 1-1 -> 2-1 [ignored]\n"
PLAN = "PLAN|audit|4.2.2-1|\nPLAN|linux|7.3.11.arch1-2|\nPLAN|7zip|26-1|p7zip other\nPLAN|bar|2-1|old<=1.0 audit<1\nwarning: x\n"


@pytest.fixture
def pac(monkeypatch, tmp_path):
    class P: ran = []; plan = PLAN; qu = QU
    P.ran = []
    def cap(cmd, **k):
        if cmd[0] == "vercmp": a, b = (float(x.split("-")[0].rsplit(".arch")[0].split(".", 1)[0]) for x in cmd[1:]); return str((a > b) - (a < b))
        if "-Q" in cmd: return "audit 4.2.1-1\nlinux 7.3.10.arch1-1\np7zip 17-1\nfoo 1-1\nold 3-1\n"
        if "-Qu" in cmd: return P.qu
        if "-Sup" in cmd:
            if P.plan is None: raise CommandError("conflicting dependencies")
            return P.plan
        raise AssertionError(cmd)
    monkeypatch.setattr(arch, "capture", cap); monkeypatch.setattr(arch, "stream", lambda cmd, log, **k: P.ran.append(cmd))
    monkeypatch.setattr(arch, "LISTS", tmp_path / "c/pacman"); monkeypatch.setattr(arch, "REAL", tmp_path / "real"); monkeypatch.setattr(arch, "LOG", tmp_path / "log")
    monkeypatch.setattr(arch, "_news", (time.time(), [{"title": "t", "url": "https://archlinux.org/news/x", "ts": time.time() - 86400}, {"title": "old", "url": "https://archlinux.org/news/y", "ts": 0}, {"title": "e", "url": "javascript:1", "ts": time.time()}]))
    monkeypatch.setattr(arch.shutil, "which", lambda n: None)
    (tmp_path / "real/local").mkdir(parents=True); (tmp_path / "c/pacman/sync").mkdir(parents=True); return P


def test_nothing_is_easy_and_replacements_are_found(pac):
    s = arch.status([]); r = {p["name"]: p["reason"] for p in s["packages"]}
    assert r == {"audit": "With the full upgrade", "linux": "Needs a reboot", "foo": "Ignored in pacman.conf", "7zip": "New package", "bar": "New package"}
    assert s["removals"] == ["p7zip"] and s["problem"] is None and [n["title"] for n in s["news"]] == ["t"]  # old 3 is not <=1.0
    assert arch.preview()["packages"] == 4 and arch.install_easy(s, print) == []


def test_real_lists_are_only_refreshed_by_the_upgrade(pac):
    arch.refresh(print); assert pac.ran == [[*arch.PACMAN, "-Sy", "--noprogressbar", "--dbpath", str(arch.LISTS), "--logfile", "/dev/null"]]
    assert (arch.LISTS / "local").resolve() == arch.REAL / "local"
    pac.ran.clear()
    with pytest.raises(CommandError, match="p7zip"): arch.full_upgrade([], False, print)
    assert pac.ran == []; arch.full_upgrade(["p7zip"], False, print); assert [c[4] for c in pac.ran] == ["-Sy", "-Su"]
    (arch.REAL / "db.lck").touch(); pac.ran.clear()
    with pytest.raises(CommandError, match="db.lck"): arch.full_upgrade(["p7zip"], False, print)
    assert arch.installing() and pac.ran == []


def test_unplannable_upgrade_is_reported(pac):
    a = arch.fingerprint(); pac.plan = None; s = arch.status([]); assert "conflicting" in s["problem"] and len(s["packages"]) == 3 and arch.fingerprint() != a
    with pytest.raises(CommandError): arch.full_upgrade([], False, print)
    assert pac.ran == []


def test_last_upgrade(pac):
    assert time.time() - arch.last_upgrade() > 29 * 86400
    arch.LOG.write_text("[2026-12-01T10:00:00+0100] [PACMAN] starting full system upgrade\n[2026-12-20T10:00:00+0100] [PACMAN] starting full system upgrade\n")
    assert time.strftime("%Y-%m-%d", time.localtime(arch.last_upgrade())) == "2026-12-20"


def test_reboot_needed_when_modules_are_gone(tmp_path, monkeypatch):
    assert arch.reboot_required(str(tmp_path)) is None  # a container has no kernel
    (tmp_path / "7.3.11-arch1-2").mkdir(); (tmp_path / "7.3.11-arch1-2/vmlinuz").touch()
    monkeypatch.setattr(arch.platform, "release", lambda: "7.3.10-arch1-1"); assert "7.3.11" in arch.reboot_required(str(tmp_path))
    monkeypatch.setattr(arch.platform, "release", lambda: "7.3.11-arch1-2"); assert arch.reboot_required(str(tmp_path)) is None


def test_stale_services(tmp_path):
    for pid, lib, group in (("1", "/usr/lib/libssl.so.3 (deleted)", "0::/system.slice/nginx.service"), ("2", "/usr/lib/libssl.so.3", "0::/system.slice/ok.service"),
                            ("3", "/dev/zero (deleted)", "0::/system.slice/no.service"), ("4", "/usr/lib/x.so (deleted)", "0::/user.slice/x")):
        (tmp_path / pid).mkdir(); (tmp_path / pid / "maps").write_text(f"7f-8f r-xp 0 08:01 1    {lib}\n"); (tmp_path / pid / "cgroup").write_text(group + "\n")
    assert arch.stale_services(str(tmp_path)) == ["nginx.service"]


def test_tracker(monkeypatch):
    G = [{"packages": ["php"], "status": "Fixed", "severity": "Critical", "affected": "5-1", "fixed": "8-1", "issues": ["CVE-1-1"]},
         {"packages": ["php"], "status": "Vulnerable", "severity": "Critical", "affected": "5-1", "fixed": None, "issues": ["CVE-1-2"]},
         {"packages": ["php"], "status": "Fixed", "severity": "High", "affected": "5-1", "fixed": "8-1", "issues": ["CVE-1-3"]}]
    def feed(q):
        u = str(q.url)
        if "archlinux" in u: return httpx.Response(200, json=G)
        if "cisa" in u: return httpx.Response(200, json={"vulnerabilities": []})
        return httpx.Response(200, json=[{"ghsa_id": "G", "cve_id": None, "severity": "critical", "vulnerabilities": [{"vulnerable_version_range": "<29.1.0"}]}])
    monkeypatch.setattr(sec, "vercmp", lambda a, b: int(a.split("-")[0]) - int(b.split("-")[0]))
    s = sec.Security(None, httpx.MockTransport(feed)); f = lambda n, a, b, e=False: [x["id"] for x in s.package_findings(n, a, b, "Arch", e)]
    assert f("php", "7-1", "8-1") == ["CVE-1-1"] and f("php", "7-1", "8-1", True) == ["CVE-1-1", "CVE-1-3"] and not f("php", "8-1", "9-1", True) and not f("php", "6-1", "7-1", True)
    assert f("docker", "1:28.0.0-1", "1:29.1.0-1") == ["G"] and not f("docker", "1:29.1.0-1", "1:29.2.0-1")
    assert sec.ecosystem({"ID": "arch"}) == "Arch"


def test_warns_about_missing_news_and_old_mirror(pac, monkeypatch):
    db = arch.LISTS / "sync/extra.db"; db.touch(); assert arch.status([])["warnings"] == []
    os.utime(db, (1, time.time() - 5 * 86400)); assert "5 days old" in arch.status([])["warnings"][0]
    def down(*a, **k): raise httpx.ConnectError("x")
    monkeypatch.setattr(arch.httpx, "get", down)
    good = arch._news[1]; monkeypatch.setattr(arch, "_news", (time.time() - 7200, good)); assert len(arch.preview()["warnings"]) == 1  # yesterday's news is still fine
    monkeypatch.setattr(arch, "_news", (0, [])); w = arch.preview(); assert w["news"] == [] and "news could not be read" in w["warnings"][0]
