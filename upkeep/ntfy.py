from __future__ import annotations
import httpx


def send(db, text: str, title: str = "Upkeep", force: bool = False) -> str | None:
    """Send a message. Returns an error description, never the token."""
    if not force and not db.get("ntfy_enabled"):
        return None
    server, topic, token = db.get("ntfy_server"), db.get("ntfy_topic"), db.get("ntfy_token")
    if not server or not topic:
        return "Add a server and a topic first"
    # ntfy turns messages over 4096 bytes into attachments
    body = {"topic": topic, "title": title, "message": text.encode()[:3900].decode(errors="ignore")}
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
