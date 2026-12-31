from __future__ import annotations
import httpx


def call(token: str, method: str, http_timeout: float = 15, **params) -> tuple[object, str | None]:
    """Returns (result, error). The error never contains the token."""
    try:
        r = httpx.post(f"https://api.telegram.org/bot{token}/{method}", timeout=http_timeout, json=params)
    except httpx.HTTPError as e:
        return None, f"Could not reach Telegram ({type(e).__name__})"
    try:
        body = r.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return None, f"Telegram returned HTTP {r.status_code}"
    if r.status_code != 200 or not body.get("ok"):
        return None, f"Telegram refused the message: {body.get('description', r.status_code)}"
    return body.get("result"), None


def send(db, text: str, force: bool = False, button: tuple[str, str] | None = None) -> str | None:
    """Send a message, with an optional (label, data) button. Returns an error description."""
    if not force and not db.get("telegram_enabled"):
        return None
    token, chat = db.get("telegram_token"), db.get("telegram_chat")
    if not token or not chat:
        return "Add a bot token and a chat ID first"
    more = {"reply_markup": {"inline_keyboard": [[{"text": button[0], "callback_data": button[1]}]]}} if button else {}
    return call(token, "sendMessage", chat_id=chat, text=text[:4000], disable_web_page_preview=True, **more)[1]


def presses(token: str, offset: int, wait: int) -> tuple[list[dict], str | None]:
    """Wait for button presses. Asking with a higher offset confirms the earlier ones."""
    res, err = call(token, "getUpdates", http_timeout=wait + 15, offset=offset, timeout=wait, allowed_updates=["callback_query"])
    return res or [], err


def answer(token: str, query: dict, text: str, remove_button: bool):
    """Show a short reply to the person who pressed, and take the button away once it is used."""
    call(token, "answerCallbackQuery", callback_query_id=query["id"], text=text[:200], show_alert=True)
    if remove_button:
        m = query["message"]
        call(token, "editMessageReplyMarkup", chat_id=m["chat"]["id"], message_id=m["message_id"],
             reply_markup={"inline_keyboard": []})
