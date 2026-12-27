from __future__ import annotations
import httpx


def send(db, text: str, force: bool = False) -> str | None:
    """Send a message. Returns an error description, never the token."""
    if not force and not db.get("telegram_enabled"):
        return None
    token, chat = db.get("telegram_token"), db.get("telegram_chat")
    if not token or not chat:
        return "Add a bot token and a chat ID first"
    try:
        r = httpx.post(f"https://api.telegram.org/bot{token}/sendMessage", timeout=15,
                       json={"chat_id": chat, "text": text[:4000], "disable_web_page_preview": True})
    except httpx.HTTPError as e:
        return f"Could not reach Telegram ({type(e).__name__})"
    if r.status_code != 200:
        try:
            return f"Telegram refused the message: {r.json().get('description', r.status_code)}"
        except ValueError:
            return f"Telegram returned HTTP {r.status_code}"
    return None
