import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest
from upkeep import engine as em, ntfy, system
from upkeep.db import DB


class Server(BaseHTTPRequestHandler):
    """Enough of ntfy: publish as JSON or to a topic, and listen since a time or message."""
    def log_message(self, *a): pass
    def reply(self, code, body=None): self.send_response(code); self.end_headers(); self.wfile.write(json.dumps(body or {}).encode())
    def do_POST(self):
        s = self.server; raw = self.rfile.read(int(self.headers["Content-Length"])).decode()
        m = json.loads(raw) if self.path == "/" else {"topic": self.path[1:], "message": raw}
        m |= {"event": "message", "id": f"m{len(s.msgs)}", "auth": self.headers.get("Authorization")}; s.msgs.append(m); self.reply(200, m)
    def do_GET(self):
        s = self.server; path, _, q = self.path.partition("?"); topic, since = path.split("/")[1], q.removeprefix("since=")
        s.asked.append((topic, since, self.headers.get("Authorization")))
        if s.status != 200: return self.reply(s.status)
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"event":"open"}\n')
        old = [m for m in s.msgs if m["topic"] == topic]
        ids = [m["id"] for m in old]; old = old[ids.index(since) + 1:] if since in ids else old
        for m in old: self.wfile.write(json.dumps(m).encode() + b"\n")
        self.wfile.flush(); time.sleep(0.3)

@pytest.fixture
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), Server); s.msgs, s.asked, s.status = [], [], 200
    threading.Thread(target=s.serve_forever, daemon=True).start(); yield s; s.shutdown()

@pytest.fixture
def e(tmp_path, monkeypatch, srv):
    monkeypatch.setattr(system, "boot_id", lambda: "boot1"); e = em.Engine(DB(tmp_path / "x.db"), tmp_path)
    for k, v in {"ntfy_enabled": True, "ntfy_restart": True, "ntfy_server": f"http://127.0.0.1:{srv.server_port}/", "ntfy_topic": "mine", "ntfy_token": "tk_x"}.items(): e.db.set(k, v)
    return e

def tap(action):
    """What a phone does: no login, only what the button says."""
    import httpx
    assert action["action"] == "http" and httpx.request(action["method"], action["url"], content=action["body"]).status_code == 200
def jobs(e): return e.db.all("SELECT * FROM jobs")

def test_button_restarts_once(e, srv):
    e.notify("plain"); assert "actions" not in srv.msgs[0] and e.listen_ntfy(1) == 5 and not srv.asked
    e.notify("needed", restart=True); a = srv.msgs[1]["actions"][0]; assert a["label"] == "Restart now" and "tk_x" not in json.dumps(a) and "//upkeep" not in a["url"].split("://")[1]
    e.listen_ntfy(1); assert not jobs(e) and srv.asked[-1][2] == "Bearer tk_x"  # nobody pressed yet
    tap(a); assert srv.msgs[-1]["auth"] is None; e.listen_ntfy(1)
    assert [j["kind"] for j in jobs(e)] == ["restart"] and json.loads(jobs(e)[0]["params"]) == {}
    e.db.run("DELETE FROM jobs"); tap(a); assert e.listen_ntfy(1) == 5 and not jobs(e)

def test_old_topics_and_other_texts_do_nothing(e, srv, monkeypatch):
    e.notify("a", restart=True); e.notify("b", restart=True); old, new = (m["actions"][0] for m in srv.msgs)
    tap(old); tap({**new, "body": "hello"}); e.listen_ntfy(1); assert not jobs(e)
    tap(new); monkeypatch.setattr(system, "boot_id", lambda: "boot2"); assert e.listen_ntfy(1) == 5 and not jobs(e)

def test_replaced_while_listening(e, srv, monkeypatch):
    e.offer_restart(); monkeypatch.setattr(ntfy, "press", lambda *a: (e.offer_restart(), "m9")[1:] + (None,)); e.listen_ntfy(1); assert not jobs(e)

def test_refused_press_is_not_repeated(e, srv):
    e.notify("needed", restart=True); a = srv.msgs[0]["actions"][0]; e.db.set("paused", True); tap(a); e.listen_ntfy(1)
    assert "Not restarted" in srv.msgs[-1]["message"] and srv.msgs[-1]["actions"] and not jobs(e)
    e.db.set("paused", False); e.listen_ntfy(1); assert not jobs(e)
    tap(srv.msgs[-1]["actions"][0]); e.listen_ntfy(1); assert len(jobs(e)) == 1

def test_using_one_ends_the_other(e):
    for k, v in {"telegram_enabled": True, "telegram_restart": True, "telegram_token": "1:abc", "telegram_chat": "42"}.items(): e.db.set(k, v)
    o = e.offer_restart(); q = {"from": {"id": 42}, "data": o["telegram"], "message": {"chat": {"id": 42}}}
    assert e.live_offer("ntfy") and e.pressed(q)[1] and not e.live_offer("ntfy") and not e.live_offer("telegram")

def test_off_and_errors(e, srv, caplog):
    e.offer_restart(); srv.status = 403; assert e.listen_ntfy(1) == 60 and "HTTP 403" in caplog.text and "tk_x" not in caplog.text
    e.db.set("ntfy_server", "http://127.0.0.1:1"); assert e.listen_ntfy(1) == 60
    for k in ("ntfy_restart", "ntfy_enabled", "ntfy_topic"):
        old = e.db.get(k); e.db.set(k, "" if k == "ntfy_topic" else False); assert e.offer_restart() is None and e.listen_ntfy(1) == 5; e.db.set(k, old)
