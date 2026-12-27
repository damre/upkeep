import httpx, pytest
from upkeep import security as sec, system
OUT = """Inst libheif1 [1.17-1] (1.17-2 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-image-6.8.0-166-generic (6.8.0-166.166 Ubuntu:24.04/noble-security [amd64])
Inst libc6 [2.41-12] (2.41-12+deb13u1 Debian-Security:13/stable-security [amd64]) [libc-bin:amd64 ]
Inst nginx [1.24.0-1] (1.24.0-2 Ubuntu:24.04/noble-updates [amd64])
Conf nginx (1.24.0-2 Ubuntu:24.04/noble-updates [amd64])
Remv oldpkg [1.0]"""
def test_parse_and_classify():
    p, r = system.parse_simulation(OUT); assert r == ["oldpkg"] and [x["security"] for x in p] == [True, True, True, False] and p[2]["new"] == "2.41-12+deb13u1"
    system.classify(p, [], {"nginx.service"}, lambda n, a: ["nginx.service"] if n == "nginx" else [])
    assert [x["reason"] for x in p] == [None, "New package", "Needs a reboot", "Restarts nginx"]
    assert system.classify([dict(p[0])], ["libheif*"], set(), lambda n, a: [])[0]["reason"] == "On your wait list"
def test_choose_easy():
    pull = {"a": ["a"], "b": ["b", "libc6"], "c": ["c"]}
    sim = lambda *a: ([{"name": x} for n in a[2:] for x in pull[n]], ["x"] if "c" in a else [])
    assert system.choose_easy({"a", "b", "c"}, sim) == ["a"]
def test_real_apt_simulation(): assert isinstance(system.simulate("dist-upgrade")[0], list)
def test_full_refuses_new_removals(monkeypatch):
    monkeypatch.setattr(system, "simulate", lambda *a: ([], ["ssh"])); monkeypatch.setattr(system, "stream", lambda *a, **k: pytest.fail("ran"))
    with pytest.raises(system.CommandError, match="ssh"): system.full_upgrade([], False, print)

@pytest.mark.parametrize("v,r,want", [("3.5.2", "< 3.5.3 ; >= 3.6.0 and <3.11.3", True), ("3.5.3", "< 3.5.3 ; >= 3.6.0 and <3.11.3", False),
    ("3.10.0", "< 3.5.3 ; >= 3.6.0 and <3.11.3", True), ("v3.3.6", "<= v3.3.6", True), ("9.3.0", ">=9.2.0 <9.2.10 >=9.3.0 <9.3.4", True),
    ("9.2.11", ">=9.2.0 <9.2.10 >=9.3.0 <9.3.4", False), ("29.10.2", "<= 2.0.0-beta.31", False), ("1.6.4-beta.1", "<= 1.6.4-beta.1", True),
    ("1.6.4", "<= 1.6.4-beta.1", False), ("1.2", "= 1.2.0", True), ("latest", "<9", False), ("1.0", None, False)])
def test_ranges(v, r, want): assert sec.affected(v, r) is want
def test_grade():
    assert sec.grade("high", 7.8, False, True) and not sec.grade("high", 7.8, False, False)
    assert sec.grade("low", 3, True, False) == "exploited in the wild" and sec.grade(None, 9.1, False, False) == "critical"
def test_names():
    assert sec.kernel_source("linux-signed-amd64", "6.12.122+1") == ("linux", "6.12.122-1") and sec.kernel_source("linux-meta", "6.8") == ("linux", "6.8")
    assert sec.ecosystem({"ID": "debian", "VERSION_ID": "13"}) == "Debian:13" and sec.ecosystem({"ID": "ubuntu", "VERSION_ID": "25.10"}) == "Ubuntu:25.10"
    assert sec.image_repo("a/b", "https://github.com/x/y.git", None) == "x/y" and sec.image_repo("a/b", "https://gitlab.com/x/y", None) is None

class Feeds:
    def __init__(s): s.hits = []; s.down = False; s.kev = True
    def __call__(s, q):
        u = str(q.url); s.hits.append((u, q.headers.get("if-none-match")))
        if s.down: return httpx.Response(503)
        if "cisa" in u: return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2026-0003"}]}, headers={"etag": "k"})
        if "github" in u:
            if q.headers.get("if-none-match") == "g": return httpx.Response(304)
            return httpx.Response(200, json=[{"ghsa_id": "G", "cve_id": None, "severity": "critical", "vulnerabilities": [{"vulnerable_version_range": "<2.0"}]}], headers={"etag": "g"})
        if "querybatch" in u:
            old = b'"old"' in q.content; n = ["1", "2", "3", "4"] if old else ["4"]
            extra = [{"id": "DSA-1-1"}] if old and b"Debian:13" in q.content else []
            return httpx.Response(200, json={"results": [{"vulns": [{"id": f"UBUNTU-CVE-2026-000{i}"} for i in n if s.kev or i != "3"] + extra}]})
        s_ = "critical" if u.endswith("1") else "high"; return httpx.Response(200, json={"severity": [{"type": "Ubuntu", "score": s_}]})
@pytest.fixture
def feeds(monkeypatch):
    f = Feeds(); monkeypatch.setattr(sec, "source_of", lambda n, v: ("linux" if n.startswith("linux") else n, v)); f.s = sec.Security(None, httpx.MockTransport(f)); return f
ids = lambda f: sorted(x["id"][-1] for x in f)
def test_package_findings(feeds):
    g = lambda n, exp, s=True: feeds.s.package_findings(n, "old", "new", "Ubuntu:24.04:LTS", exp, s)
    assert ids(g("x", False)) == ["1", "3"] and ids(g("x", True)) == ["1", "2", "3"]
    assert ids(g("linux-image-generic", False)) == ["3"] and g("linux-headers-generic", True) == []
def test_kernel_counts_even_without_feed(feeds):
    feeds.down = True
    assert feeds.s.package_findings("linux-image-amd64", "old", "new", "Debian:13", True, True)
    with pytest.raises(sec.FeedError): feeds.s.package_findings("x", "old", "new", "Debian:13", True, True)
def test_feeds_are_conditional_and_cached(feeds):
    s = feeds.s; assert s.repo_findings("a/b", "1.0", "2.0", False) and not s.repo_findings("a/b", "2.0", None, False) and not s.repo_findings("a/b", "1.0", "1.5", False)
    n = len(feeds.hits); s.repo_findings("a/b", "1.0", None, False); assert len(feeds.hits) == n
    s.cache.clear(); assert s.repo_findings("a/b", "1.0", None, False) and ("g" in [h[1] for h in feeds.hits])

def test_restart_blockers(monkeypatch):
    def cap(cmd, **k):
        if cmd[0] == "systemctl": return "Id=a.service\nActiveState=activating\n\nId=b.service\nActiveState=inactive\n"
        return '{"type":"a(ssssuu)","data":[[["shutdown:sleep","disk tool","busy","block",0,1],["shutdown","uu","x","delay",0,2],["sleep","y","x","block",0,2]]]}'
    monkeypatch.setattr(system, "capture", cap)
    got = system.restart_blockers(["a.service", "b.service"])
    assert got[0] == "a.service is running" and got[-1].startswith("disk tool asked") and len([g for g in got if "installed" not in g]) == 2
def test_real_restart_checks():
    assert isinstance(system.restart_blockers(["nope.service"]), list) and isinstance(system.remote_sessions(), list)

def test_debian_point_release_kernel(feeds):
    feeds.kev = False; g = lambda eco, exp: feeds.s.package_findings("linux-image-amd64", "old", "new", eco, exp, False)
    assert g("Debian:13", True) and not g("Debian:13", False) and not g("Ubuntu:24.04:LTS", True)

@pytest.mark.parametrize("v,r,want", [("1.2.3", "1.2.3", True), ("1.2.4", "1.2.3", False), ("1.2.3", "*", True), ("1.2.3", "All versions", True),
    ("2.0.0", "!= 2.0.0", False), ("2.0.0", "== 2.0.0", True), ("1.2.3", ">= 1.0.0, < 1.3.0", True), ("1.2.3", "", False)])
def test_ranges_without_bounds(v, r, want): assert sec.affected(v, r) is want

def test_full_keeps_packages_that_became_unused(monkeypatch):
    ran = []; monkeypatch.setattr(system, "stream", lambda cmd, *a, **k: ran.append(cmd[len(system.APT):]))
    monkeypatch.setattr(system, "simulate", lambda *a: ([], [] if a[0] == "dist-upgrade" else ["seen"] if a[0] == "purge" else ["seen", "fresh"]))
    system.full_upgrade([], False, print, ["seen"]); assert ran == [["dist-upgrade"], ["purge", "seen"], ["clean"]]
    ran.clear(); system.full_upgrade([], False, print, ["seen", "fresh"]); assert ["autoremove", "--purge"] in ran
    ran.clear(); system.full_upgrade([], False, print); assert ["autoremove", "--purge"] in ran  # scheduled: unused means unused

def test_vanished_container_is_looked_up_again(monkeypatch):
    from upkeep import docker
    calls = []
    def capture(cmd, **k):
        calls.append(cmd[1])
        if cmd[1] == "ps": return "a\nb\n" if calls.count("ps") == 1 else "a\n"
        if "b" in cmd: raise system.CommandError("Error: No such object: b")
        return '[{"Image": "sha256:1"}]'
    monkeypatch.setattr(docker, "capture", capture); assert docker.used_images() == {"sha256:1"} and calls == ["ps", "inspect", "ps", "inspect"]

def test_advisories_follow_pages():
    urls = []
    def gh(req):
        urls.append(str(req.url))
        if req.headers.get("if-none-match") == "e1": return httpx.Response(304)
        if "after" in str(req.url): return httpx.Response(200, json=[{"ghsa_id": "old"}])
        return httpx.Response(200, json=[{"ghsa_id": "new"}], headers={"etag": "e1", "link": '<https://api.github.com/repositories/1/security-advisories?after=x>; rel="next"'})
    s = sec.Security(None, httpx.MockTransport(gh), ttl=0)
    assert [a["ghsa_id"] for a in s.advisories("o/r")] == ["new", "old"] and len(urls) == 2
    assert [a["ghsa_id"] for a in s.advisories("o/r")] == ["new", "old"] and len(urls) == 3  # unchanged: one cheap request
