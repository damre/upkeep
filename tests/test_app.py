import time, jwt, pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from upkeep.app import create_app
H = {"X-Upkeep": "1"}
@pytest.fixture
def c(tmp_path): return TestClient(create_app(tmp_path / "d", background=False), base_url="http://localhost:8787", headers=H)
def test_fails_closed_without_access(c):
    assert c.get("/").status_code == 200 and c.get("/api/state").json()["protected"] is False
    for h in ({"cf-ray": "1"}, {"host": "up.example.com"}, {"x-forwarded-for": "1.2.3.4"}): assert c.get("/api/state", headers=h).status_code == 403
    assert c.post("/api/check", json={}, headers={"X-Upkeep": ""}).status_code == 403
def test_access_tokens(tmp_path):
    k, bad = (rsa.generate_private_key(65537, 2048) for _ in range(2))
    class Keys:
        def get_signing_key_from_jwt(s, t): return type("K", (), {"key": k.public_key()})
    c = TestClient(create_app(tmp_path / "d", False, "team", "AUD", Keys()), base_url="http://localhost")
    tok = lambda key=k, **o: jwt.encode({"aud": "AUD", "iss": "https://team.cloudflareaccess.com", "exp": time.time() + 60, **o}, key, "RS256")
    get = lambda t: c.get("/api/state", headers={"cf-access-jwt-assertion": t} if t else {}).status_code
    assert get(tok()) == 200
    assert [get(t) for t in (None, "junk", tok(bad), tok(aud="x"), tok(iss="https://evil"), tok(exp=1))] == [403] * 6
    with pytest.raises(SystemExit): create_app(tmp_path / "e", False, "team", "")
def test_validation(c, tmp_path):
    assert c.put("/api/settings", json={"check_cron": "bad"}).status_code == 422 and c.put("/api/settings", json={"check_cron": "* * * * * *"}).status_code == 422
    assert c.put("/api/settings", json={"nope": 1}).status_code == 422
    assert c.put("/api/settings", json={"telegram_token": "1:abc", "check_cron": "0 5 * * *"}).status_code == 200
    s = c.get("/api/state").json()["settings"]; assert s["telegram_token"] == "saved" and s["check_cron"] == "0 5 * * *"
    for p in ("rel", "/etc/passwd", str(tmp_path)): assert c.post("/api/sources", json={"path": p}).status_code == 422
    (tmp_path / "p").mkdir(); (tmp_path / "p/compose.yaml").write_text("services: {}")
    r = c.post("/api/sources", json={"path": str(tmp_path / "p")}); assert r.status_code == 200
    assert c.patch(f"/api/sources/{r.json()['id']}", json={"rule": "patch", "cron": ""}).status_code == 200
    assert c.patch("/api/sources/1", json={"path": "/x"}).status_code == 422 and c.patch("/api/images/9", json={}).status_code == 404
    assert c.put("/api/settings", json={"restart_blockers": "a; rm"}).status_code == 422 and "blockers" in c.get("/api/restart/check").json()
    assert c.post("/api/full", json={}).status_code == 200 and c.post("/api/check", json={}).status_code == 409
    c.put("/api/settings", json={"critical_watch": ""}); assert "openssh" in c.get("/api/state").json()["settings"]["critical_watch"]
def test_assets_are_versioned_and_private(c):
    import re
    urls = re.findall(r'"(/static/[^"]+)"', c.get("/").text)
    assert len(urls) == 4 and all("?v=" in u for u in urls)
    for u in urls: r = c.get(u); assert r.status_code == 200 and r.headers["cache-control"].startswith("private")
def test_hourly_default_moves_once(tmp_path):
    from upkeep.db import DB
    p = tmp_path / "x.db"; d = DB(p); assert d.get("critical_cron") == "15 */3 * * *"
    d.run("DELETE FROM settings"); d.set("critical_cron", "15 * * * *"); d = DB(p); assert d.get("critical_cron") == "15 */3 * * *"
    d.set("critical_cron", "15 * * * *"); assert DB(p).get("critical_cron") == "15 * * * *"  # a later choice is kept
def test_activity_filter_and_settings_history(c, tmp_path):
    c.put("/api/settings", json={"rule": "patch", "telegram_token": "1:secret", "auto_easy": True}); c.put("/api/settings", json={"rule": "patch"})
    j = c.app.state.engine.enqueue("check", "Look"); c.app.state.db.update("jobs", j, status="failed")
    g = lambda o, **k: c.get("/api/activity", params={"only": o, **k}).json()
    a = g("changes")["jobs"]; assert len(a) == 1 and {(x["item"], x["before"], x["after"]) for x in a[0]["changes"]} == {("settings: rule", "minor", "patch"), ("settings: telegram_token", "empty", "set")}
    assert "secret" not in c.get("/api/activity").text and len(g("all")["jobs"]) == 2 and [x["id"] for x in g("failed")["jobs"]] == [j]
    r = [g("all", limit=1, page=p) for p in (1, 2, 99)]; assert [x["page"] for x in r] == [1, 2, 2] and r[0]["total"] == 2 and r[0]["jobs"][0]["id"] > r[1]["jobs"][0]["id"] == r[2]["jobs"][0]["id"]
    assert g("cleanups") == {"jobs": [], "total": 0, "page": 1} and c.get("/api/activity?page=0").status_code == c.get("/api/activity?limit=500").status_code == 422
    assert c.get("/api/activity?only=x").status_code == 422
def test_older_jobs_are_marked_once(tmp_path):
    from upkeep.db import DB
    d = DB(tmp_path / "x.db"); d.run("DELETE FROM settings")
    for s in ("1 container update available; 2 updated", "0 packages waiting", "0 updated, failed: x"): d.run("INSERT INTO jobs(kind,title,trigger,params,status,summary,created) VALUES('c','c','c','{}','done',?,1)", s)
    assert len(DB(tmp_path / "x.db").all("SELECT * FROM changes")) == 1

def test_cleanup_filter(c):
    e, db = c.app.state.engine, c.app.state.db; ids = [e.enqueue(k, k) for k in ("check", "upgrade", "cleanup")]
    e.changed("container", "a/b", "1", "2", job=ids[0]); e.changed("image", "x:1", "abc", None, "deleted", job=ids[1])
    assert {j["id"] for j in c.get("/api/activity?only=cleanups").json()["jobs"]} == set(ids[1:])

def test_ntfy(c, monkeypatch):
    import httpx, json as J
    from upkeep import ntfy
    got, reply = [], [httpx.Response(200, json={"event": "message"})]
    monkeypatch.setattr(ntfy.httpx, "post", lambda url, **k: got.append((url, k)) or reply[0])
    e, put, test = c.app.state.engine, lambda **k: c.put("/api/settings", json=k).status_code, lambda: c.post("/api/ntfy/test")
    e.notify("x"); assert not got and test().status_code == 422  # off, and no topic yet
    for bad in ({"ntfy_server": "ftp://x"}, {"ntfy_server": "https://u:p@x"}, {"ntfy_topic": "a/b"}, {"ntfy_token": "a b"}): assert put(**bad) == 422
    assert put(ntfy_topic="my_topic", ntfy_token="tk_secret", ntfy_enabled=True) == 200 and test().status_code == 200
    e.notify("é" * 5000); url, k = got[-1]
    assert url == "https://ntfy.sh" and k["json"]["topic"] == "my_topic" and k["headers"] == {"Authorization": "Bearer tk_secret"} and len(k["json"]["message"].encode()) <= 3900
    assert "tk_secret" not in c.get("/api/state").text + c.get("/api/activity").text
    put(ntfy_token=""); test(); assert got[-1][1]["headers"] == {}
    for r, word in ((httpx.Response(403, json={"error": "forbidden"}), "forbidden"), (httpx.Response(301), "redirects"), (httpx.Response(200, text="<html>"), "not like"), (httpx.Response(502, json=[]), "502")):
        reply[0] = r; x = test(); assert x.status_code == 422 and word in x.text
def test_pause(c):
    assert c.put("/api/settings", json={"paused": True}).status_code == 200 and c.get("/api/state").json()["settings"]["paused"]
    r = c.post("/api/cleanup"); assert r.status_code == 409 and "paused" in r.text and c.post("/api/critical").status_code == 200
    assert any(x["item"] == "settings: paused" for j in c.get("/api/activity?only=changes").json()["jobs"] for x in j["changes"])
def test_full_schedule_settings(c):
    s = c.get("/api/state").json(); assert s["settings"]["auto_full"] is False and s["settings"]["full_cron"] == "0 3 * * 0" and s["next"]["full"] is None
    put = lambda v: c.put("/api/settings", json={"full_cron": v}).status_code
    assert [put(v) for v in ("* * * * *", "0 3,15 * * 0", "0 */12 * * *", "", "x", "0 3 31 2 *")] == [422] * 6 and [put(v) for v in ("0 3 * * *", "30 4 1 * *", "0 3 * * 0")] == [200] * 3
    c.put("/api/settings", json={"auto_full": True}); assert time.localtime(c.get("/api/state").json()["next"]["full"])[3:7] == (3, 0, 0, 6)
