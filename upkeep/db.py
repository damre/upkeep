from __future__ import annotations
import json, re, sqlite3, threading, time
from pathlib import Path
from .security import EXPOSED

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sources(
  id INTEGER PRIMARY KEY, path TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, depth INTEGER NOT NULL DEFAULT 2,
  rule TEXT, lock TEXT, cron TEXT, min_age REAL);
CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
  main_file TEXT UNIQUE NOT NULL, name TEXT NOT NULL, workdir TEXT NOT NULL, files TEXT NOT NULL,
  env_files TEXT NOT NULL, fingerprint TEXT, enabled INTEGER NOT NULL DEFAULT 1, error TEXT,
  rule TEXT, lock TEXT, cron TEXT, min_age REAL);
CREATE TABLE IF NOT EXISTS images(
  id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  service TEXT NOT NULL, ref TEXT, state TEXT NOT NULL DEFAULT '{}', targets TEXT NOT NULL DEFAULT '[]',
  error TEXT, last_check REAL, last_sched REAL NOT NULL, failed_digest TEXT, notified_digest TEXT,
  rule TEXT, lock TEXT, cron TEXT, min_age REAL, tag_regex TEXT,
  security TEXT NOT NULL DEFAULT '{}', advisory_repo TEXT, UNIQUE(project_id, service));
CREATE TABLE IF NOT EXISTS seen(
  repo TEXT, digest TEXT, first_seen REAL NOT NULL, version TEXT, PRIMARY KEY(repo, digest));
CREATE TABLE IF NOT EXISTS tag_versions(
  repo TEXT, digest TEXT, version TEXT NOT NULL, PRIMARY KEY(repo, digest));
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL, trigger TEXT NOT NULL, params TEXT NOT NULL,
  status TEXT NOT NULL, summary TEXT, created REAL NOT NULL, started REAL, finished REAL);
CREATE TABLE IF NOT EXISTS changes(
  id INTEGER PRIMARY KEY, job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE, ts REAL NOT NULL,
  kind TEXT NOT NULL, item TEXT NOT NULL, before TEXT, after TEXT, result TEXT NOT NULL, detail TEXT);
CREATE INDEX IF NOT EXISTS changes_job ON changes(job_id);
CREATE TABLE IF NOT EXISTS job_log(
  id INTEGER PRIMARY KEY, job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE, ts REAL, line TEXT);
CREATE INDEX IF NOT EXISTS job_log_job ON job_log(job_id, id);
"""

DEFAULTS = {
    "check_cron": "30 4 * * *", "system_cron": "",
    "rule": "minor", "lock": "none", "min_age": 0,
    "auto_containers": True, "auto_easy": True, "hold_packages": "",
    "auto_critical": True, "critical_cron": "15 */3 * * *",
    "critical_watch": EXPOSED,
    "rollback": True, "health_timeout": 180, "prune_images": True, "min_free_gb": 5,
    "restart_blockers": "restic-backup.service apt-daily.service apt-daily-upgrade.service", "snap_refresh": True,
    "telegram_enabled": False, "telegram_token": "", "telegram_chat": "", "telegram_restart": False,
    "auto_full": False, "full_cron": "0 3 * * 0", "full_always_restart": False,
    "paused": False, "ntfy_enabled": False, "ntfy_server": "https://ntfy.sh", "ntfy_topic": "", "ntfy_token": "",
    "ntfy_restart": False,
}


class DB:
    def __init__(self, path: Path):
        self.lock = threading.RLock()
        self.c = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.c.row_factory = sqlite3.Row
        self.c.execute("PRAGMA journal_mode=WAL")
        self.c.execute("PRAGMA foreign_keys=ON")
        self.c.executescript(SCHEMA)
        # The default was hourly at first. Saving the settings page stored it, so move it once
        if not self.get("moved_critical_cron"):
            if self.get("critical_cron") == "15 * * * *":
                self.set("critical_cron", DEFAULTS["critical_cron"])
            self.set("moved_critical_cron", True)
        if not self.get("marked_old_changes"):  # jobs from before changes were recorded
            for j in self.all("SELECT id, summary, created FROM jobs WHERE summary IS NOT NULL"):
                if re.search(r"\b[1-9]\d* (containers |packages |old images )?(updated|installed|deleted)|packages upgraded", j["summary"]):
                    self.run("INSERT INTO changes(job_id,ts,kind,item,result) VALUES(?,?,'other',?,'see log')",
                             j["id"], j["created"], j["summary"])
            self.set("marked_old_changes", True)

    def all(self, sql, *a) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.c.execute(sql, a)]

    def one(self, sql, *a) -> dict | None:
        rows = self.all(sql, *a)
        return rows[0] if rows else None

    def run(self, sql, *a) -> int:
        with self.lock:
            return self.c.execute(sql, a).lastrowid

    def update(self, table: str, id_: int, **kv):
        """Column names always come from code, never from a request."""
        if kv:
            self.run(f"UPDATE {table} SET {', '.join(k + '=?' for k in kv)} WHERE id=?", *kv.values(), id_)

    def get(self, key: str, default=None):
        r = self.one("SELECT value FROM settings WHERE key=?", key)
        return json.loads(r["value"]) if r else DEFAULTS.get(key, default)

    def set(self, key: str, value):
        self.run("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 key, json.dumps(value))

    def settings(self) -> dict:
        return {k: self.get(k) for k in DEFAULTS}

    def log(self, job_id: int, line: str):
        self.run("INSERT INTO job_log(job_id, ts, line) VALUES(?,?,?)", job_id, time.time(), line)
