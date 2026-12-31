from __future__ import annotations
import json, time
import httpx


def send(db, text: str, title: str = "Upkeep", force: bool = False, button: tuple[str, str] | None = None) -> str | None:
    """Send a message, with an optional (label, topic) button that posts to that topic. Returns an error description, never the token."""
    if not force and not db.get("ntfy_enabled"):
        return None
    server, topic, token = db.get("ntfy_server"), db.get("ntfy_topic"), db.get("ntfy_token")
    if not server or not topic:
        return "Add a server and a topic first"
    # ntfy turns messages over 4096 bytes into attachments
    body = {"topic": topic, "title": title, "message": text.encode()[:3900].decode(errors="ignore")}
    if button:
        body["actions"] = [{"action": "http", "label": button[0], "url": f"{server.rstrip('/')}/{button[1]}",
                            "method": "POST", "body": "restart", "clear": True}]
    try:
        r = httpx.post(server, json=body, timeout=15, headers={"Authorization": f"Bearer {token}"} if token else {})
    except (httpx.HTTPError, httpx.InvalidURL) as e:
        return f"Could not reach the ntfy server ({type(e).__name__})"
    if r.is_redirect:
        return "The ntfy server redirects to another address. Enter its final address, usually with https"
    try:
        reply = r.json()
    except ValueError:
        reply = None
    reply = reply if isinstance(reply, dict) else {}
    if r.status_code != 200:
        return f"ntfy refused the message: {reply.get('error') or f'HTTP {r.status_code}'}"
    return None if reply.get("event") == "message" else "That address answered, but not like an ntfy server"


def press(db, topic: str, since: str, wait: float) -> tuple[str | None, str | None]:
    """Listen on a button's own topic. Returns (id of the press, error), both None if nobody pressed in time.

    One open connection, because asking again and again would use up the request limit of ntfy.sh.
    """
    server, token = db.get("ntfy_server").rstrip("/"), db.get("ntfy_token")
    end = time.time() + wait
    try:
        with httpx.stream("GET", f"{server}/{topic}/json", params={"since": since}, timeout=httpx.Timeout(15, read=wait),
                          headers={"Authorization": f"Bearer {token}"} if token else {}) as r:
            if r.status_code != 200:
                return None, f"ntfy refused to listen: HTTP {r.status_code}"
            for line in r.iter_lines():
                m = json.loads(line) if line.strip() else {}
                if isinstance(m, dict) and m.get("event") == "message" and m.get("message") == "restart":
                    return str(m["id"]), None
                if time.time() >= end:
                    break
    except httpx.ReadTimeout:
        pass  # nothing said for a while
    except (httpx.HTTPError, httpx.InvalidURL) as e:
        return None, f"Could not listen to the ntfy server ({type(e).__name__})"
    except (ValueError, KeyError):
        return None, "That address answered, but not like an ntfy server"
    return None, None
