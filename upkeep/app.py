from __future__ import annotations
import hashlib, json, logging, os, re, time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Literal
from croniter import croniter
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator
from . import composefile as cf, ntfy, system, telegram
from .access import AccessGuard
from .db import DB, DEFAULTS
from .engine import Busy, Engine, Paused, next_run
from .run import CommandError
from .security import EXPOSED

STATIC = Path(__file__).parent / "static"
Rule = Literal["notify", "rebuild", "patch", "minor", "nonmajor", "always"]
Lock = Literal["none", "major", "minor", "full"]


def check_cron(v):
    if v and (len(v.split()) != 5 or not croniter.is_valid(v)):
        raise ValueError("Use five cron fields, for example 30 4 * * *")
    return v


def check_full_cron(v):
    """At most once a day: this can restart the server."""
    runs = croniter(check_cron(v), datetime(2026, 1, 1))
    times = [runs.get_next(float) for _ in range(60)]
    if any(b - a < 86400 for a, b in zip(times, times[1:])):
        raise ValueError("The full upgrade can run once a day at most, for example 0 3 * * 0")
    return v


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Policy(Body):
    rule: Rule | None = None
    lock: Lock | None = None
    cron: str | None = None
    min_age: float | None = Field(None, ge=0, le=365)

    @field_validator("cron")
    @classmethod
    def _cron(cls, v):
        return check_cron((v or "").strip()) or None


class ImagePolicy(Policy):
    tag_regex: str | None = Field(None, max_length=200)
    advisory_repo: str | None = Field(None, max_length=200)

    @field_validator("tag_regex")
    @classmethod
    def _regex(cls, v):
        try:
            re.compile(v or "")
        except re.error as e:
            raise ValueError(f"Not a valid pattern: {e}") from e
        return v or None

    @field_validator("advisory_repo")
    @classmethod
    def _repo(cls, v):
        if v and not re.fullmatch(r"[\w.-]+/[\w.-]+", v):
            raise ValueError("Use owner/repository")
        return v or None


class Source(Body):
    path: str
    depth: int = Field(2, ge=0, le=5)


class Settings(Body):
    check_cron: str | None = None
    system_cron: str | None = None
    critical_cron: str | None = None
    rule: Rule | None = None
    lock: Lock | None = None
    min_age: float | None = Field(None, ge=0, le=365)
    auto_containers: bool | None = None
    auto_easy: bool | None = None
    auto_critical: bool | None = None
    critical_watch: str | None = Field(None, max_length=5000)
    hold_packages: str | None = Field(None, max_length=5000)
    rollback: bool | None = None
    health_timeout: int | None = Field(None, ge=15, le=3600)
    prune_images: bool | None = None
    min_free_gb: float | None = Field(None, ge=0, le=10000)
    restart_blockers: str | None = Field(None, max_length=2000, pattern=r"^[\w@.:\\ \n-]*$")
    snap_refresh: bool | None = None
    telegram_enabled: bool | None = None
    telegram_token: str | None = Field(None, pattern=r"^(\d+:[\w-]+)?$")
    telegram_chat: str | None = Field(None, pattern=r"^(-?\d+|@\w+)?$")
    telegram_restart: bool | None = None
    ntfy_restart: bool | None = None
    paused: bool | None = None
    auto_full: bool | None = None
    full_cron: str | None = None
    full_always_restart: bool | None = None
    ntfy_enabled: bool | None = None
    ntfy_server: str | None = Field(None, max_length=300, pattern=r"^(https?://[\w.-]+(:\d+)?/?)?$")
    ntfy_topic: str | None = Field(None, pattern=r"^[\w-]{0,64}$")
    ntfy_token: str | None = Field(None, max_length=200, pattern=r"^[\w-]*$")

    @field_validator("full_cron")
    @classmethod
    def _full_cron(cls, v):
        v = (v or "").strip()
        if not v:
            raise ValueError("A schedule is required")
        return check_full_cron(v)

    @field_validator("check_cron", "system_cron", "critical_cron")
    @classmethod
    def _cron(cls, v, info):
        v = (v or "").strip()
        if not v and info.field_name != "system_cron":
            raise ValueError("A schedule is required")
        return check_cron(v)


class CheckBody(Body):
    project_id: int | None = None


class UpgradeBody(Body):
    ids: list[int] | None = None
    major: bool = False


class RestartBody(Body):
    force: bool = False


class FullBody(Body):
    reboot: bool = True
    removals: list[str] = []
    unused: list[str] = []


def create_app(data: Path, background: bool = True, team: str = "", aud: str = "", keys=None) -> FastAPI:
    if bool(team.strip()) != bool(aud.strip()):
        raise SystemExit("Set both UPKEEP_ACCESS_TEAM and UPKEEP_ACCESS_AUD, or neither")
    data.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = DB(data / "upkeep.db")
    os.chmod(data / "upkeep.db", 0o600)
    eng = Engine(db, data)

    @asynccontextmanager
    async def life(_):
        if background:
            eng.start()
        yield

    app = FastAPI(title="Upkeep", lifespan=life, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.engine, app.state.db = eng, db
    app.add_middleware(AccessGuard, team=team, aud=aud, keys=keys)

    @app.exception_handler(Paused)
    @app.exception_handler(Busy)
    async def busy(_, e):
        return JSONResponse({"detail": str(e)}, 409)

    def need(table, id_):
        row = db.one(f"SELECT * FROM {table} WHERE id=?", id_)
        if not row:
            raise HTTPException(404, "Not found. Reload the page")
        return row

    # A new address for each version of a file, so no browser or CDN can serve an old one
    page = re.sub(r"/static/([\w.]+)", lambda m: f"{m[0]}?v={hashlib.sha256((STATIC / m[1]).read_bytes()).hexdigest()[:12]}",
                  (STATIC / "index.html").read_text())

    @app.get("/")
    def index():
        return HTMLResponse(page, headers={
            "Cache-Control": "no-cache", "X-Frame-Options": "DENY",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"})

    class Private(StaticFiles):
        def file_response(self, *a, **k):
            r = super().file_response(*a, **k)
            r.headers["Cache-Control"] = "private, max-age=31536000"  # private: Cloudflare must not store it
            return r

    app.mount("/static", Private(directory=STATIC), name="static")

    @app.get("/api/state")
    def state():
        now = time.time()
        settings = db.settings()
        for k in ("telegram_token", "ntfy_token"):
            settings[k] = "saved" if settings[k] else ""
        projects = {}
        for p in db.all("SELECT * FROM projects WHERE enabled=1 ORDER BY name"):
            p["files"], p["images"] = json.loads(p["files"]), []
            p.pop("env_files")
            projects[p["id"]] = p
        for i in eng.images():
            if i["project_id"] not in projects:
                continue
            pol, best, top = i["policy"], eng.next_target(i), i["targets"][-1] if i["targets"] else None
            projects[i["project_id"]]["images"].append({
                "id": i["id"], "service": i["service"], "ref": i["ref"], "error": i["error"],
                "running": i["state"].get("running", False), "health": i["state"].get("health"),
                "built": i["state"].get("built", False), "version": i["state"].get("version"),
                "last_check": i["last_check"], "next_check": next_run(pol["cron"], max(i["last_sched"], now)),
                "policy": pol, "own": {k: i[k] for k in ("rule", "lock", "cron", "min_age", "tag_regex", "advisory_repo")},
                "target": best, "major": eng.next_target(i, True) if top and top["level"] == "major" else None,
                "held_back": top if top and top != best else None,
                "failed": bool(best and best["digest"] == i["failed_digest"]), "security": i["security"]})
        sys_ = db.get("system_status") or {"checked": None, "packages": [], "removals": [], "stale_services": []}
        try:
            host = system.host_info()
        except OSError:
            host = {}
        jobs = db.all("SELECT id,kind,title,trigger,status,summary,created,started,finished FROM jobs ORDER BY id DESC LIMIT 60")
        return {"settings": settings, "sources": db.all("SELECT * FROM sources ORDER BY path"),
                "ignored": db.all("SELECT id, name, main_file FROM projects WHERE enabled=0 ORDER BY name"),
                "projects": list(projects.values()), "system": sys_, "reboot": system.reboot_required(), "host": host,
                "jobs": jobs, "critical": db.get("critical_status"), "protected": bool(team and aud),
                "held": db.get("held_restart"), "needrestart": system.ARCH or system.has_needrestart(), "old_images": db.get("old_image_space"),
                "next": {"containers": next_run(settings["check_cron"], now),
                         "system": next_run(settings["system_cron"] or settings["check_cron"], now),
                         "critical": next_run(settings["critical_cron"], now),
                         "full": next_run(settings["full_cron"], now) if settings["auto_full"] else None}}

    @app.get("/api/activity")
    def activity(only: Literal["all", "changes", "cleanups", "failed"] = "all",
                 limit: int = Query(50, ge=1, le=200), page: int = Query(1, ge=1, le=10**9)):
        where = {"all": "1", "changes": "id IN (SELECT job_id FROM changes)",
                 "cleanups": "kind='cleanup' OR id IN (SELECT job_id FROM changes WHERE kind='image')",
                 "failed": "status IN ('failed','held')"}[only]
        total = db.one(f"SELECT COUNT(*) n FROM jobs WHERE {where}")["n"]
        page = min(page, max(1, -(-total // limit)))  # an old link may point past the end
        jobs = db.all("SELECT id,kind,title,trigger,status,summary,created,started,finished FROM jobs "
                      f"WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?", limit, (page - 1) * limit)
        for j in jobs:
            j["changes"] = db.all("SELECT kind,item,before,after,result,detail FROM changes WHERE job_id=? ORDER BY id", j["id"])
        return {"jobs": jobs, "total": total, "page": page}

    @app.get("/api/jobs/{jid}")
    def job(jid: int, after: int = 0):
        j = need("jobs", jid)
        return {**j, "log": db.all("SELECT id, ts, line FROM job_log WHERE job_id=? AND id>? ORDER BY id LIMIT 2000", jid, after)}

    @app.post("/api/check")
    def check(b: CheckBody):
        if b.project_id is None:
            return {"job": eng.enqueue("check", "Check for updates")}
        p = need("projects", b.project_id)
        ids = [r["id"] for r in db.all("SELECT id FROM images WHERE project_id=?", p["id"])]
        return {"job": eng.enqueue("check", f"Check {p['name']}", ids=ids, packages=False)}

    @app.post("/api/critical")
    def critical():
        return {"job": eng.enqueue("critical", "Critical security check")}

    @app.post("/api/upgrade")
    def upgrade(b: UpgradeBody):
        title = "Update all containers"
        if b.ids is not None:
            names = [i["service"] for i in eng.images() if i["id"] in b.ids]
            if not names:
                raise HTTPException(404, "Not found. Reload the page")
            title = "Update " + ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        return {"job": eng.enqueue("upgrade", title, ids=b.ids, major=b.major)}

    @app.post("/api/system/easy")
    def easy():
        return {"job": eng.enqueue("easy", "Install easy packages")}

    @app.get("/api/full/preview")
    def preview():
        try:
            plan = system.preview()
        except CommandError as e:
            raise HTTPException(503, f"Could not read the package state: {e}") from e
        return {**plan, **restart_check()}

    @app.get("/api/restart/check")
    def restart_check():
        return {"blockers": system.restart_blockers(db.get("restart_blockers").split()),
                "sessions": system.remote_sessions()}

    @app.post("/api/restart")
    def restart(b: RestartBody):
        return {"job": eng.enqueue("restart", "Restart the server", force=b.force)}

    @app.post("/api/restart/dismiss")
    def dismiss():
        db.set("held_restart", None)
        return {}

    @app.post("/api/cleanup")
    def cleanup():
        return {"job": eng.enqueue("cleanup", "Delete old images")}

    @app.post("/api/full")
    def full(b: FullBody):
        return {"job": eng.enqueue("full", "Full upgrade" + (" and restart" if b.reboot else ""), **b.model_dump())}

    @app.get("/api/discover")
    def discover():
        try:
            return eng.unmonitored()
        except CommandError as e:
            raise HTTPException(503, f"Cannot talk to Docker: {e}") from e

    @app.post("/api/sources")
    def add_source(b: Source):
        path = Path(os.path.normpath(b.path.strip()))
        if not path.is_absolute():
            raise HTTPException(422, "Use a full path that starts with /")
        if path.is_dir():
            kind = "folder"
            if not cf.scan(path, b.depth):
                raise HTTPException(422, f"No compose files found in {path} within {b.depth} levels")
        elif path.is_file() and path.suffix in (".yml", ".yaml"):
            kind = "file"
        else:
            raise HTTPException(422, "That is not a folder or a .yml or .yaml file on this server")
        if db.one("SELECT 1 FROM sources WHERE path=?", str(path)):
            raise HTTPException(409, "That path is already added")
        eng.ensure_idle()
        sid = db.run("INSERT INTO sources(path,kind,depth) VALUES(?,?,?)", str(path), kind, b.depth)
        eng.settings_changed("folders and files", {"added": None}, {"added": str(path)})
        # A first check only looks. Automatic updates start with the next scheduled one
        return {"id": sid, "job": eng.enqueue("check", f"Scan {path}", packages=False)}

    @app.patch("/api/sources/{sid}")
    def edit_source(sid: int, b: Policy):
        row, vals = need("sources", sid), b.model_dump(exclude_unset=True)
        db.update("sources", sid, **vals)
        eng.settings_changed(f"rules for {row['path']}", row, vals)
        return {}

    @app.delete("/api/sources/{sid}")
    def del_source(sid: int):
        row = need("sources", sid)
        db.run("DELETE FROM sources WHERE id=?", sid)
        eng.settings_changed("folders and files", {"removed": None}, {"removed": row["path"]})
        return {}

    @app.patch("/api/projects/{pid}")
    def edit_project(pid: int, b: Policy):
        row, vals = need("projects", pid), b.model_dump(exclude_unset=True)
        db.update("projects", pid, **vals)
        eng.settings_changed(f"rules for {row['name']}", row, vals)
        return {}

    @app.post("/api/projects/{pid}/{action}")
    def toggle_project(pid: int, action: Literal["ignore", "monitor"]):
        row = need("projects", pid)
        eng.ensure_idle()
        db.update("projects", pid, enabled=int(action == "monitor"))
        eng.settings_changed(row["name"], {"monitored": bool(row["enabled"])}, {"monitored": action == "monitor"})
        return {"job": eng.enqueue("check", "Check for updates", packages=False)} if action == "monitor" else {}

    @app.patch("/api/images/{iid}")
    def edit_image(iid: int, b: ImagePolicy):
        row = need("images", iid)
        vals = {k: v for k, v in b.model_dump(exclude_unset=True).items() if row[k] != v}
        eng.ensure_idle()
        db.update("images", iid, **vals)
        eng.settings_changed(f"rules for {need('projects', row['project_id'])['name']}/{row['service']}", row, vals)
        if {"tag_regex", "lock", "advisory_repo"} & vals.keys():  # these change what a check finds
            return {"job": eng.enqueue("check", "Check for updates", ids=[iid], packages=False)}
        return {}

    @app.put("/api/settings")
    def put_settings(b: Settings):
        vals = {k: v for k, v in b.model_dump(exclude_unset=True).items() if v is not None and k in DEFAULTS}
        if vals.get("critical_watch", None) == "":
            vals["critical_watch"] = EXPOSED
        before = db.settings()
        for k, v in vals.items():
            db.set(k, v)
        eng.settings_changed("settings", before, vals)
        return {}

    @app.post("/api/telegram/test")
    def test_telegram():
        err = telegram.send(db, "Upkeep test message. Notifications work.", force=True)
        if err:
            raise HTTPException(422, err)
        return {}

    @app.post("/api/ntfy/test")
    def test_ntfy():
        err = ntfy.send(db, "Test message. Notifications work.", force=True)
        if err:
            raise HTTPException(422, err)
        return {}

    return app


def main():
    import uvicorn
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its request lines contain the bot token
    app = create_app(Path(os.environ.get("UPKEEP_DATA", "/var/lib/upkeep")),
                     team=os.environ.get("UPKEEP_ACCESS_TEAM", ""), aud=os.environ.get("UPKEEP_ACCESS_AUD", ""))
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("UPKEEP_PORT", "8787")),
                access_log=False, proxy_headers=False)


if __name__ == "__main__":
    main()
