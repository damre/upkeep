import json, time
import httpx, pytest
from upkeep import engine as em, system, telegram
from upkeep.db import DB


@pytest.fixture
def e(tmp_path, monkeypatch):
    monkeypatch.setattr(system, "boot_id", lambda: "boot1")
    e = em.Engine(DB(tmp_path / "x.db"), tmp_path)
    for k, v in {"telegram_enabled": True, "telegram_restart": True, "telegram_token": "1:abc", "telegram_chat": "42"}.items(): e.db.set(k, v)
    return e

def press(code, sender=42, chat=42): return {"id": "q", "from": {"id": sender}, "data": code, "message": {"message_id": 7, "chat": {"id": chat}}}
def jobs(e): return e.db.all("SELECT * FROM jobs")

def test_button_restarts_once(e):
    code = e.offer_restart()["telegram"]; assert len(code) <= 64
    assert e.pressed(press(code))[1] and [j["kind"] for j in jobs(e)] == ["restart"] and json.loads(jobs(e)[0]["params"]) == {}
    e.db.run("DELETE FROM jobs"); assert "no longer works" in e.pressed(press(code))[0] and not jobs(e)

def test_strangers_and_old_buttons_do_nothing(e, monkeypatch):
    code = e.offer_restart()["telegram"]
    assert e.pressed(press(code, sender=9)) is None and e.pressed(press(code, chat=-5)) is None and e.pressed({"id": "q", "data": code}) is None
    new = e.offer_restart()["telegram"]; assert "no longer works" in e.pressed(press(code))[0] and "no longer works" in e.pressed(press(None))[0]
    monkeypatch.setattr(system, "boot_id", lambda: "boot2"); assert "no longer works" in e.pressed(press(new))[0]
    monkeypatch.setattr(system, "boot_id", lambda: "boot1"); e.db.set("restart_offer", {"telegram": new, "boot": "boot1", "at": time.time() - 25 * 3600})
    assert "no longer works" in e.pressed(press(new))[0] and not jobs(e)
    e.db.set("restart_offer", {"telegram": new, "boot": "boot1", "at": time.time() - 23 * 3600}); assert e.live_offer("telegram")

@pytest.mark.parametrize("k,v", [("telegram_restart", False), ("telegram_enabled", False), ("telegram_chat", "-100123"), ("telegram_chat", "@group"), ("telegram_token", "")])
def test_no_button_unless_private_and_on(e, k, v):
    code = e.offer_restart()["telegram"]; e.db.set(k, v); assert e.offer_restart() is None and e.live_offer("telegram") is None and e.listen() == 5
    assert e.pressed(press(code)) is None or "no longer works" in e.pressed(press(code))[0]
    assert not jobs(e)

def test_paused_or_busy_keeps_the_button(e):
    code = e.offer_restart()["telegram"]; e.db.set("paused", True); assert e.pressed(press(code)) == ("Upkeep is paused. Resume it in Settings first", False)
    e.db.set("paused", False); j = e.enqueue("full", "f"); assert "in progress" in e.pressed(press(code))[0]
    e.db.update("jobs", j, status="done"); assert e.pressed(press(code))[1] and len(jobs(e)) == 2

def test_messages_and_presses_over_http(e, monkeypatch):
    calls, updates = [], []
    def post(url, timeout, json):
        m = url.rsplit("/", 1)[1]; calls.append((m, json))
        return httpx.Response(200, json={"ok": True, "result": updates if m == "getUpdates" else True})
    monkeypatch.setattr(telegram.httpx, "post", post)
    e.notify("hello"); assert "reply_markup" not in calls[0][1] and e.listen() == 5 and len(calls) == 1  # nothing waiting, so nothing asked
    e.notify("restart needed", restart=True); code = calls[1][1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    updates.append({"update_id": 10, "callback_query": press(code)}); assert e.listen() == 0
    assert calls[2][1] == {"offset": 0, "timeout": 25, "allowed_updates": ["callback_query"]} and [c[0] for c in calls[3:]] == ["answerCallbackQuery", "editMessageReplyMarkup"]
    assert len(jobs(e)) == 1 and e.listen() == 5
    e.offer_restart(); updates.clear(); e.listen(); assert calls[-1][1]["offset"] == 11

def test_errors_never_show_the_token(e, monkeypatch, caplog):
    def post(url, **k): raise httpx.ConnectError(url)
    monkeypatch.setattr(telegram.httpx, "post", post); e.offer_restart(); assert e.listen() == 60 and "1:abc" not in caplog.text and "ConnectError" in caplog.text
    monkeypatch.setattr(telegram.httpx, "post", lambda url, **k: httpx.Response(409, json={"ok": False, "description": "Conflict"})); assert e.listen() == 60
    assert telegram.send(e.db, "x") == "Telegram refused the message: Conflict"
    monkeypatch.setattr(telegram.httpx, "post", lambda url, **k: httpx.Response(502, text="<html>")); assert telegram.send(e.db, "x") == "Telegram returned HTTP 502"

def test_only_restart_messages_ask(world, monkeypatch):
    w = world; w.blockers = ["restic-backup.service is running"]; monkeypatch.setattr(system, "reboot", lambda: None)
    w.e.run_job(w.e.enqueue("restart", "r")); assert "Restart held" in w.sent[-1] and w.asked[-1]
    w.blockers = []; w.e.run_job(w.e.enqueue("restart", "r")); assert "Restarting now" in w.sent[-1] and not w.asked[-1]
