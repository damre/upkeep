"""Who may talk to the dashboard. It has no login of its own and can act as root, so it fails closed.

With Cloudflare Access configured, every request needs a valid Access token, including local ones.
Without it, only direct local use works (for example through `ssh -L`); tunnelled requests are refused.
"""
from __future__ import annotations
import jwt
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import PlainTextResponse

LOCAL = {"localhost", "127.0.0.1", "[::1]"}


class AccessGuard:
    def __init__(self, app, team: str = "", aud: str = "", keys=None):
        self.app, self.aud = app, aud.strip()
        team = team.strip().removeprefix("https://").rstrip("/")
        self.issuer = f"https://{team if '.' in team else team + '.cloudflareaccess.com'}" if team else ""
        self.keys = keys or (jwt.PyJWKClient(self.issuer + "/cdn-cgi/access/certs", cache_keys=True,
                                             headers={"User-Agent": "upkeep"}) if self.issuer else None)

    def verify(self, token: str) -> bool:
        try:
            key = self.keys.get_signing_key_from_jwt(token).key
            jwt.decode(token, key, algorithms=["RS256"], audience=self.aud, issuer=self.issuer,
                       options={"require": ["exp", "iss", "aud"]})
            return True
        except jwt.PyJWTError:
            return False

    async def refuse(self, req: Request) -> str | None:
        if self.issuer:
            token = req.headers.get("cf-access-jwt-assertion", "")
            if not token or not await run_in_threadpool(self.verify, token):
                return "Sign in through Cloudflare Access to use this page."
        else:
            host = req.headers.get("host", "").rsplit(":", 1)[0]
            forwarded = any(h.startswith("cf-") or h in ("x-forwarded-for", "forwarded") for h in req.headers.keys())
            if forwarded or host not in LOCAL:
                return ("Upkeep is not protected yet, so it only answers local requests. "
                        "Set up Cloudflare Access first: see the README.")
        # Other websites cannot send this header, which stops them from submitting forms here
        if req.method not in ("GET", "HEAD") and req.headers.get("x-upkeep") != "1":
            return "Missing X-Upkeep header."
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            why = await self.refuse(Request(scope))
            if why:
                return await PlainTextResponse(why, status_code=403)(scope, receive, send)
        elif scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        await self.app(scope, receive, send)
