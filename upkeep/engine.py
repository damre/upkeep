"""Checks, upgrades and the single job queue that runs them one at a time."""
from __future__ import annotations
import contextlib, json, logging, os, queue, secrets, socket, threading, time, traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from croniter import croniter
from . import composefile as cf, docker, ntfy, system, telegram
from .db import DB
from .registry import Registry, RegistryError
from .run import CommandError
from .security import FeedError, Security, image_repo, on_list
from .versions import LOCKS, RANK, RULES, default_lock, moved_tag_level, newer_tags, parse_ref, parse_tag, pick, release_tags

ERRORS = (CommandError, cf.ComposeError, RegistryError)
POLICY = ("rule", "lock", "cron", "min_age")
logger = logging.getLogger("upkeep")
EXCLUSIVE = "kind IN ('full','restart') AND status IN ('queued','running','rebooting')"


OFFER_LIFE = 86400  # how long a restart button in a message works


class Paused(CommandError):
    """Upkeep is paused: look, but change nothing."""


class Busy(Exception):
    pass


def next_run(cron: str, after: float) -> float:
    return croniter(cron, datetime.fromtimestamp(after).astimezone()).get_next(float)


def freed(size: int) -> str:
    """Images can share layers, so their size is the most that deleting them can free."""
    return f"Freed up to {size / 1e9:.1f} GB" if size >= 1e9 else f"Freed up to {size / 1e6:.0f} MB"


class Engine:
    def __init__(self, db: DB, data: Path):
        self.db, self.data = db, data
        self.q: queue.Queue[int] = queue.Queue()
        self.sync_lock = threading.Lock()
        self.queue_lock = threading.Lock()
        self.settle = 10.0
        self.full_seen: float | None = None
        self.clear_wait, self.clear_poll = 7200.0, 30.0
        self.heard = ("", 0)  # bot token and the next Telegram update to ask for
        self.job: int | None = None  # the job being run, which changes are recorded against
        self.make_registry = Registry
        self.security = Security(db)

    # ---- record of changes -----------------------------------------------------------
    def changed(self, kind: str, item: str, before=None, after=None, result="updated", detail=None, job: int | None = None):
        job = job or self.job
        if job:
            self.db.run("INSERT INTO changes(job_id,ts,kind,item,before,after,result,detail) VALUES(?,?,?,?,?,?,?,?)",
                        job, time.time(), kind, item, before, after, result, detail)

    @contextlib.contextmanager
    def package_changes(self):
        """Record what really changed, also when the installation fails halfway."""
        old = system.installed()
        try:
            yield
        finally:
            try:
                new = system.installed()
                for n in sorted(old.keys() | new.keys()):
                    a, b = old.get(n), new.get(n)
                    if a != b:
                        self.changed("package", n, a, b, "updated" if a and b else "installed" if b else "removed")
            except CommandError as e:
                logger.warning("Could not record package changes: %s", e)

    def settings_changed(self, what: str, before: dict, after: dict):
        """Settings are changed directly, not by a job, but belong in the same history."""
        diff = {k: (before.get(k), v) for k, v in after.items() if before.get(k) != v}
        if not diff:
            return
        show = lambda k, v: ("set" if v else "empty") if k in ("telegram_token", "ntfy_token") else "not set" if v is None else \
            {True: "on", False: "off"}.get(v, str(v)) if isinstance(v, bool) else str(v)
        now, lines = time.time(), [f"{k}: {show(k, a)} -> {show(k, b)}" for k, (a, b) in diff.items()]
        jid = self.db.run("INSERT INTO jobs(kind,title,trigger,params,status,summary,created,started,finished) "
                          "VALUES('settings',?,'manual','{}','done',?,?,?,?)", f"Changed {what}", "; ".join(lines)[:500], now, now, now)
        for k, (a, b) in diff.items():
            self.changed("setting", f"{what}: {k}", show(k, a), show(k, b), "changed", job=jid)
            self.db.log(jid, f"{k}: {show(k, a)} -> {show(k, b)}")

    # ---- policy ----------------------------------------------------------------
    def policy(self, img: dict, proj: dict, src: dict) -> dict:
        """The most specific setting wins: image, compose project, folder, global."""
        out = {}
        for k in POLICY:
            levels = ((img, "image"), (proj, "project"), (src, "source"))
            v, origin = next(((lv[k], n) for lv, n in levels if lv[k] is not None), (None, "global"))
            out[k] = self.db.get("check_cron" if k == "cron" else k) if v is None else v
            out[k + "_from"] = origin
        return out

    def images(self, where: str = "1", *args) -> list[dict]:
        """Images with their project and effective policy attached."""
        projs = {p["id"]: p for p in self.db.all("SELECT * FROM projects")}
        srcs = {s["id"]: s for s in self.db.all("SELECT * FROM sources")}
        out = []
        for i in self.db.all(f"SELECT * FROM images WHERE {where} ORDER BY service", *args):
            p = projs[i["project_id"]]
            i["project"], i["policy"] = p, self.policy(i, p, srcs[p["source_id"]])
            for k in ("state", "targets", "security"):
                i[k] = json.loads(i[k])
            out.append(i)
        return out

    @staticmethod
    def next_target(img: dict, major: bool = False) -> dict | None:
        return pick(img["targets"], RANK["major" if major else "unknown"], img["policy"]["lock"])

    # ---- discovery ---------------------------------------------------------------
    def compose(self, p: dict) -> docker.Compose:
        return docker.Compose(p["workdir"], json.loads(p["files"]), json.loads(p["env_files"]), p["name"])

    def sync(self, log=lambda s: None, quick: bool = False):
        """Refresh what is known about each project. quick: skip projects that look unchanged."""
        with self.sync_lock:
            self._sync(log, quick)

    @staticmethod
    def _fingerprint(files: list[str], workdir: str, lp) -> str:
        paths = [*files, *(lp.env_files if lp else []), os.path.join(workdir, ".env")]
        stats = [(s.st_mtime_ns, s.st_size) if (s := os.stat(p) if os.path.exists(p) else None) else None for p in paths]
        cs = sorted((c["Id"], docker.is_running(c), docker.health(c)) for v in lp.services.values() for c in v) if lp else []
        return json.dumps([files, stats, cs])

    def _sync(self, log, quick):
        try:
            live = docker.live_projects()
        except CommandError as e:
            raise CommandError(f"Cannot talk to Docker: {e}") from e
        found: dict[str, tuple] = {}  # main file -> (source, live project or None, files)
        for s in self.db.all("SELECT * FROM sources ORDER BY kind='file' DESC, id"):
            path = Path(s["path"])
            sets = [[str(path)]] if s["kind"] == "file" else cf.scan(path, s["depth"])
            if s["kind"] == "folder":  # also projects started with file names compose would not guess
                for lp in live.values():
                    if lp.files and self._inside(lp.files[0], path, s["depth"]):
                        sets.append(lp.files)
            for files in sets:
                lp = next((x for x in live.values() if files[0] in x.files), None)
                main = lp.files[0] if lp else files[0]
                found.setdefault(main, (s["id"], lp, lp.files if lp else files))
        for main, (sid, lp, files) in found.items():
            row = self.db.one("SELECT * FROM projects WHERE main_file=?", main)
            if row and not row["enabled"]:
                continue
            missing = [f for f in files if not os.path.isfile(f)]
            c = docker.Compose(lp.workdir if lp else os.path.dirname(main), files, lp.env_files if lp else [],
                               lp.name if lp else None)
            print_ = self._fingerprint(files, c.workdir, lp)
            if quick and row and row["fingerprint"] == print_ and not row["error"]:
                continue
            error, config = None, None
            try:
                if missing:
                    raise CommandError("File not found: " + ", ".join(missing))
                config = c.config()
            except (CommandError, ValueError) as e:
                error = str(e)
                log(f"{main}: {error}")
            vals = dict(source_id=sid, workdir=c.workdir, files=json.dumps(files), env_files=json.dumps(c.env_files),
                        error=error, fingerprint=print_, name=(config or {}).get("name") or c.name or os.path.basename(c.workdir))
            if row:
                pid = row["id"]
                self.db.update("projects", pid, **vals)
            else:
                pid = self.db.run(f"INSERT INTO projects(main_file,{','.join(vals)}) VALUES(?{',?' * len(vals)})",
                                  main, *vals.values())
            if config:
                self._sync_images(pid, config, lp)
        for p in self.db.all("SELECT id, main_file, source_id FROM projects WHERE enabled=1"):
            if p["main_file"] not in found:
                src = self.db.one("SELECT * FROM sources WHERE id=?", p["source_id"])
                if os.path.exists(p["main_file"]) or not os.path.exists(src["path"]):
                    # Another file now leads this project, or a disk is not mounted: keep the settings
                    self.db.update("projects", p["id"], error="Not found in the last scan")
                else:
                    self.db.run("DELETE FROM projects WHERE id=?", p["id"])

    @staticmethod
    def _inside(file: str, folder: Path, depth: int) -> bool:
        try:
            return len(Path(file).relative_to(folder).parts) - 1 <= depth
        except ValueError:
            return False

    def _sync_images(self, pid: int, config: dict, lp):
        services = config.get("services") or {}
        for name, svc in services.items():
            ref = svc.get("image")
            cs = lp.services.get(name, []) if lp else []
            state = {"running": any(docker.is_running(c) for c in cs), "built": bool(svc.get("build")),
                     "health": next((docker.health(c) for c in cs), None)}
            if cs and ref:
                # Trust the container, not the file: the file may have been edited since
                try:
                    info = docker.image_info(cs[0]["Image"])
                    state |= {"digests": info["digests"], "version": info["version"], "source": info["source"],
                              "live_ref": cs[0]["Config"]["Image"]}
                except (CommandError, KeyError, IndexError):
                    pass
            row = self.db.one("SELECT * FROM images WHERE project_id=? AND service=?", pid, name)
            if row:
                if row["ref"] != ref:
                    self.db.update("images", row["id"], targets="[]", error=None, failed_digest=None)
                self.db.update("images", row["id"], ref=ref, state=json.dumps(state))
            else:
                self.db.run("INSERT INTO images(project_id,service,ref,state,last_sched,lock) VALUES(?,?,?,?,?,?)",
                            pid, name, ref, json.dumps(state), time.time(),
                            default_lock(parse_ref(ref)) if ref else None)
        for r in self.db.all("SELECT id, service FROM images WHERE project_id=?", pid):
            if r["service"] not in services:
                self.db.run("DELETE FROM images WHERE id=?", r["id"])

    def unmonitored(self) -> list[dict]:
        known = {f for p in self.db.all("SELECT files FROM projects WHERE enabled=1") for f in json.loads(p["files"])}
        return [{"name": p.name, "path": p.files[0], "services": len(p.services)}
                for p in docker.live_projects().values()
                if p.files and p.files[0] not in known and os.path.isfile(p.files[0])]

    # ---- checking ----------------------------------------------------------------
    def check_image(self, img: dict, reg: Registry):
        st, ref_s = img["state"], img["ref"]
        targets: list[dict] = []
        if pending := self.unapplied(ref_s, st.get("live_ref")):
            # Its digest differs from the container's, which would look like a small rebuild of the same tag
            img["targets"] = []
            self.db.update("images", img["id"], targets="[]", error=pending, last_check=time.time())
            return
        if ref_s and not st["built"] and img["policy"]["lock"] != "full":
            ref = parse_ref(ref_s)
            if ref.tag:
                dirs = docker.config_dirs(img["project"]["workdir"])
                now = reg.digest(ref, ref.tag, dirs)
                have = ([ref.digest] if ref.digest else []) + (st.get("digests") or [])
                unversioned = not parse_tag(ref.tag)
                if have and now not in have:
                    new_label = self._label(ref, now, dirs, reg) if unversioned else None
                    level = moved_tag_level(ref.tag, st.get("version"), new_label)
                    if level == "unknown":  # no usable labels: compare with the numbered tags instead
                        old_v, new_v = self._tag_version(ref, have, dirs, reg), self._tag_version(ref, [now], dirs, reg, True)
                        new_label = new_v or new_label
                        if old_v and new_v:
                            level = moved_tag_level(ref.tag, old_v, new_v)
                    targets.append(self._target(ref, ref.tag, now, level, new_label))
                elif have and unversioned and not st.get("version"):
                    self._tag_version(ref, [now], dirs, reg)  # remember it now, to judge the next update
                if parse_tag(ref.tag):
                    found = newer_tags(ref.tag, reg.tags(ref, dirs), img["tag_regex"])
                    for lvl in ("rebuild", "patch", "minor", "major"):
                        if lvl in found:
                            targets.append(self._target(ref, found[lvl], reg.digest(ref, found[lvl], dirs), lvl))
        img["targets"] = targets
        self.db.update("images", img["id"], targets=json.dumps(targets), error=None, last_check=time.time())

    @staticmethod
    def unapplied(ref: str | None, live: str | None) -> str | None:
        """The compose file names another image than the container runs: someone edited it and has not applied it."""
        if not ref or not live:
            return None
        a, b = parse_ref(ref), parse_ref(live)
        if (a.host, a.repo, a.tag, a.digest) == (b.host, b.repo, b.tag, b.digest):
            return None
        return (f"The compose file says {ref}, but the container runs {live}. Upkeep does not apply your edits: "
                "run docker compose up -d yourself, or undo the edit, then check again")

    def watch(self) -> list[str]:
        return self.db.get("critical_watch").split()

    def assess_image(self, img: dict) -> dict:
        """Is the running version seriously vulnerable, and which allowed update is the smallest fix?"""
        sec: dict = {"repo": None, "version": None, "findings": [], "fix": None}
        if img["ref"] and not img["state"].get("built"):
            ref = parse_ref(img["state"].get("live_ref") or img["ref"])  # what runs, not what the file says
            sec["repo"] = image_repo(ref.repo, img["state"].get("source"), img["advisory_repo"])
            tag_v = parse_tag(ref.tag)
            # A full version in the tag is certain; labels can come from a base image
            sec["version"] = ref.tag if tag_v and len(tag_v.nums) >= 3 else img["state"].get("version") \
                or self._known_version(ref, img["state"].get("digests") or [])
            if sec["repo"] and sec["version"]:
                exposed = on_list([img["service"], img["project"]["name"], ref.repo.rsplit("/", 1)[-1]], self.watch())
                try:
                    sec["findings"] = self.security.repo_findings(sec["repo"], sec["version"], None, exposed)
                    if sec["findings"]:
                        for t in img["targets"]:
                            new = t["version"] or (t["tag"] if t["tag"] != ref.tag else None)
                            fixed = self.security.repo_findings(sec["repo"], sec["version"], new, exposed) if new else []
                            if fixed:
                                sec["fix"] = {"target": t, "fixes": fixed}
                                break
                except FeedError as e:
                    sec["error"] = str(e)
        img["security"] = sec
        self.db.update("images", img["id"], security=json.dumps(sec))
        return sec

    def _target(self, ref, tag, digest, level, version=None) -> dict:
        repo = f"{ref.host}/{ref.repo}"
        self.db.run("INSERT OR IGNORE INTO seen(repo,digest,first_seen) VALUES(?,?,?)", repo, digest, time.time())
        first = self.db.one("SELECT first_seen FROM seen WHERE repo=? AND digest=?", repo, digest)["first_seen"]
        return {"tag": tag, "digest": digest, "level": level, "version": version, "first_seen": first}

    def _known_version(self, ref, digests: list[str]) -> str | None:
        """None if never looked up, empty if no numbered tag matched."""
        for d in digests:
            if row := self.db.one("SELECT version FROM tag_versions WHERE repo=? AND digest=?", f"{ref.host}/{ref.repo}", d):
                return row["version"]
        return None

    def _tag_version(self, ref, digests: list[str], dirs, reg, retry: bool = False) -> str | None:
        """The numbered tag that is the same image as one of these digests."""
        known = self._known_version(ref, digests)
        if known or (known == "" and not retry):
            return known or None
        repo, by_digest = f"{ref.host}/{ref.repo}", {}
        try:
            for t in release_tags(reg.tags(ref, dirs)):
                by_digest.setdefault(reg.digest(ref, t, dirs), t)
                if by_digest.keys() & set(digests):
                    break
        except RegistryError:
            return None
        rows = {**{d: "" for d in digests}, **by_digest}
        for d, v in rows.items():
            self.db.run("INSERT INTO tag_versions VALUES(?,?,?) ON CONFLICT(repo,digest) DO UPDATE SET version=excluded.version",
                        repo, d, v)
        return next((by_digest[d] for d in digests if d in by_digest), None)

    def _label(self, ref, digest, dirs, reg) -> str | None:
        repo = f"{ref.host}/{ref.repo}"
        row = self.db.one("SELECT version FROM seen WHERE repo=? AND digest=?", repo, digest)
        if row and row["version"] is not None:
            return row["version"] or None
        v = reg.version_label(ref, digest, dirs)
        self.db.run("INSERT INTO seen VALUES(?,?,?,?) ON CONFLICT(repo,digest) DO UPDATE SET version=excluded.version",
                    repo, digest, time.time(), v or "")
        return v

    def check(self, log, ids: set[int] | None = None, synced: bool = False):
        if not synced:
            self.sync(log)
        imgs = [i for i in self.images() if i["project"]["enabled"] and i["ref"] and (ids is None or i["id"] in ids)]
        reg = self.make_registry()

        def one(i):
            label = f"{i['project']['name']}/{i['service']}"
            try:
                self.check_image(i, reg)
                self.assess_image(i)
            except Exception as e:  # one bad image must not stop the rest
                msg = str(e) if isinstance(e, ERRORS) else f"Unexpected error: {type(e).__name__}: {e}"
                self.db.update("images", i["id"], error=msg, last_check=time.time())
                log(f"{label}: {msg}")
        try:
            with ThreadPoolExecutor(6) as ex:
                list(ex.map(one, imgs))
        finally:
            reg.close()
        n = 0
        for i in self.images():
            if (ids is None or i["id"] in ids) and i["state"].get("running") and (t := self.next_target(i, True)):
                n += 1
                log(f"{i['project']['name']}/{i['service']}: {i['ref']} -> {t['tag']} ({t['level']})")
        return f"{n} container update{'s' * (n != 1)} available"

    def check_system(self, log, quick: bool = False):
        """quick: when apt offers exactly what it did last time, reuse the last assessment."""
        system.refresh(log)
        if quick:
            key = [system.fingerprint(), self.db.get("critical_watch"), self.db.get("hold_packages")]
            known = self.db.get("system_status")
            if known and self.db.get("system_key") == key and time.time() - self.db.get("system_key_at", 0) < 6 * 3600 \
                    and not any(p.get("critical_unknown") for p in known["packages"]):
                known["checked"] = time.time()
                self.db.set("system_status", known)
                log("No package changes since the last check")
                return known
            s = self.read_system()
            self.db.set("system_key", key)
            self.db.set("system_key_at", time.time())
            return s
        return self.read_system()

    def read_system(self) -> dict:
        s = system.status(self.db.get("hold_packages").split())
        self.security.mark_packages(s["packages"], self.watch())
        self.db.set("system_status", s)
        return s

    # ---- critical security updates -----------------------------------------------------
    def picks_critical(self) -> tuple[dict[int, dict], list[str]]:
        """Smallest fixing update per image, and the ones that need the user. Rules and delays are
        ignored; locks and major versions are not, because crossing those can destroy data."""
        picks, blocked = {}, []
        for i in self.images():
            sec = i["security"]
            if not sec.get("findings") or not i["project"]["enabled"] or not i["state"].get("running"):
                continue
            fix = sec.get("fix")
            ids = ", ".join(f["id"] for f in (fix["fixes"] if fix else sec["findings"])[:4])
            name = f"{i['project']['name']}/{i['service']}"
            if fix and pick([fix["target"]], RANK["unknown"], i["policy"]["lock"]):
                if fix["target"]["digest"] != i["failed_digest"]:
                    picks[i["id"]] = fix["target"]
                else:
                    blocked.append(f"{name}: {ids}. The fix was tried and failed")
            else:
                why = "the fix is a major version or locked" if fix else "no fixed version found yet" \
                    if i["policy"]["lock"] != "full" else "it is locked"
                blocked.append(f"{name}: {ids}. Not installed because {why}")
        return picks, blocked

    def apply_critical(self, log, status: dict | None) -> tuple[list[str], list[str]]:
        """Returns (news, failures)."""
        news, bad = [], []
        tried = self.db.get("critical_failed", [])
        pkgs = [p for p in (status or {}).get("packages", []) if p.get("critical")
                and f"{p['name']}={p['new']}" not in tried]
        waiting = []
        if pkgs and system.ARCH:  # nothing can be installed by itself there
            waiting = [f"{p['name']} {p['new']}: {', '.join(f['id'] for f in p['critical'][:4])}. Needs the full upgrade" for p in pkgs]
            pkgs = []
        paused = "Upkeep is paused" if self.db.get("paused") else \
            None if self.db.get("auto_critical") else "automatic installation is off"
        if paused:
            waiting += [f"{p['name']} {p['new']}: {', '.join(f['id'] for f in p['critical'][:4])}. Not installed because {paused}" for p in pkgs]
            pkgs = []
        if pkgs:
            ids = sorted({f["id"] for p in pkgs for f in p["critical"]})
            names = [p["name"] for p in pkgs]
            log(f"Critical fixes for {', '.join(names)}: {', '.join(ids)}")
            try:
                with self.package_changes():
                    system.install_critical(names, log)
                why = system.reboot_required()
                news.append(f"Critical fixes installed: {', '.join(names[:15])} ({', '.join(ids[:8])})"
                            + (f". NOT ACTIVE until you restart the server: {why}" if why else "")
                            + ("" if system.has_needrestart() else ". Running services may still use the old "
                               "version, because needrestart is not installed. Restart them to be safe"))
                if why:
                    self.db.set("reboot_notified", system.boot_id())
            except CommandError as e:
                # Try each version once, not every hour
                self.db.set("critical_failed", (tried + [f"{p['name']}={p['new']}" for p in pkgs])[-200:])
                bad.append(f"Critical fix failed for {', '.join(names)}: {e}")
        picks, blocked = self.picks_critical()
        blocked += waiting
        if paused:
            blocked += [f"{i['project']['name']}/{i['service']}: {', '.join(f['id'] for f in i['security']['findings'][:4])}. "
                        f"Not installed because {paused}" for i in self.images() if i["id"] in picks]
            picks = {}
        if picks:
            done, failed, _ = self.upgrade(picks, log)
            news += ["Critical container fixes installed:\n" + "\n".join(done)] * bool(done)
            bad += [f"Critical fix failed: {f}" for f in failed]
            self.sync(log)
            for i in self.images():
                if i["id"] in picks:
                    self.assess_image(i)
        # Hourly checks repeat, messages should not
        told = self.db.get("critical_notified", [])
        fresh = [b for b in blocked if b not in told]
        if fresh:
            news.append("Vulnerable, needs your decision:\n" + "\n".join(fresh))
        new_bad = [b for b in bad if b not in told]
        for line in set(bad) - set(new_bad):
            log(line)
        bad = new_bad
        if fresh or bad:
            self.db.set("critical_notified", (told + fresh + bad)[-300:])
        for line in news + bad:
            log(line)
        return news, bad

    def job_critical(self, log, jid, auto=False):
        """Frequent, light check: only vulnerable containers are looked up in their registry."""
        self.security.errors.clear()
        self.warn_disk()
        errors = []
        status = None
        try:
            status = self.check_system(log, quick=True)
        except CommandError as e:
            errors.append(f"Packages: {e}")
        try:
            self.sync(log, quick=True)
            hit = {i["id"] for i in self.images() if i["project"]["enabled"] and i["state"].get("running")
                   and self.assess_image(i)["findings"]}
            if hit:
                self.check(log, hit, synced=True)
        except CommandError as e:
            errors.append(f"Containers: {e}")
        errors += [f"{w} is unavailable" for w in sorted(self.security.errors)]
        news, bad = self.apply_critical(log, status)  # only reports when installing is off or paused
        if any(p.get("critical") for p in (status or {}).get("packages", [])) and news:
            self.read_system()
        self.db.set("critical_status", {"checked": time.time(), "errors": errors})
        if news or bad:
            self.notify("\n\n".join(news + bad), restart=any("NOT ACTIVE until" in n for n in news))
        if not (news or bad or errors) and auto:
            return "quiet", ""
        text = "; ".join(x.splitlines()[0] for x in news + bad + errors) or "No critical fixes waiting"
        return ("failed" if bad or errors else "done"), text

    # ---- container upgrades --------------------------------------------------------
    def ensure_active(self):
        if self.db.get("paused"):
            raise Paused("Upkeep is paused. Resume it in Settings first")

    def upgrade(self, picks: dict[int, dict], log) -> tuple[list[str], list[str], bool]:
        """Apply targets grouped by project. Returns (done, failed, everything still healthy)."""
        self.ensure_active()
        done, failed, intact = [], [], True
        groups: dict[int, list[dict]] = {}
        for i in self.images():
            if i["id"] in picks and i["project"]["enabled"]:
                groups.setdefault(i["project_id"], []).append(i)
        for imgs in groups.values():
            if self.db.get("paused"):  # paused halfway: finish the project being updated, start no other
                log("Paused, so the remaining projects are left as they are")
                break
            p = imgs[0]["project"]
            log(f"--- {p['name']}")
            names = [f"{p['name']}/{i['service']}" for i in imgs]
            self.edited: dict[str, str] = {}

            def record(result):
                for n, i in zip(names, imgs):
                    t = picks[i["id"]]
                    a, b = i["state"].get("version") or parse_ref(i["ref"]).tag, t.get("version") or t["tag"]
                    if a == b:  # same version, other build
                        a, b = f"{a} ({(i['state'].get('digests') or ['?'])[0][7:19]})", f"{b} ({t['digest'][7:19]})"
                    self.changed("container", n, a, b, result, self.edited.get(i["service"]))
            try:
                self._upgrade_project(p, imgs, picks, log)
                record("updated")
                done += [f"{n} -> {picks[i['id']].get('version') or picks[i['id']]['tag']}" for n, i in zip(names, imgs)]
            except Exception as e:
                msg = str(e) if isinstance(e, (*ERRORS, OSError)) else f"{type(e).__name__}: {e}"
                log(f"FAILED {p['name']}: {msg}")
                failed.append(f"{', '.join(names)}: {msg}")
                intact = intact and not getattr(e, "broken", False)
                if getattr(e, "tried", False):
                    record("failed" if getattr(e, "broken", False) else "rolled back")
                for i in imgs:
                    self.db.update("images", i["id"], error=msg)
                    if getattr(e, "tried", False):  # a failed download or a full disk may work next time
                        self.db.update("images", i["id"], failed_digest=picks[i["id"]]["digest"])
        self.clean_old(log)
        return done, failed, intact

    # ---- disk space ----------------------------------------------------------------
    def low_disk(self) -> str | None:
        need = self.db.get("min_free_gb")
        for path in dict.fromkeys((docker.data_root(), "/")):
            free = system.free_gb(path)
            if free < need:
                return f"Only {free:.1f} GB free on the disk holding {path}, less than the {need:g} GB you want kept free"
        return None

    def warn_disk(self):
        """One message each time space runs low, not one per check."""
        low = self.low_disk()
        if low and not self.db.get("disk_notified"):
            self.notify(f"{low}. Updates are paused until there is more space")
        if bool(low) != bool(self.db.get("disk_notified")):
            self.db.set("disk_notified", bool(low))

    def remember_old(self, image_id: str, ref: str):
        old = [o for o in self.db.get("old_images", []) if o["id"] != image_id]
        self.db.set("old_images", (old + [{"id": image_id, "ref": ref}])[-300:])

    def clean_old(self, log, force: bool = False):
        """Delete exactly the images Upkeep replaced. Any still in use are tried again next time."""
        old = self.db.get("old_images", [])
        if self.db.get("paused"):
            return
        if not old or not (force or self.db.get("prune_images")):
            return
        try:
            used = docker.used_images()
            keep = []
            for o in old:
                size = (docker.inspect_image(o["id"]) or {}).get("Size")  # None if someone else deleted it already
                if not docker.drop_image(o["id"], o["ref"], used, log):
                    keep.append(o)
                elif size is not None and not docker.inspect_image(o["id"]):
                    self.changed("image", o["ref"], o["id"][7:19], None, "deleted", freed(size))
            self.db.set("old_images", keep)
        except CommandError as e:  # tidying up must never fail an update
            log(f"Could not delete old images: {e}")

    def measure_old(self) -> dict:
        used, found = docker.used_images(), {i["Id"]: i for i in docker.untagged_images()}
        for o in self.db.get("old_images", []):
            if info := docker.inspect_image(o["id"]):
                found[o["id"]] = info
        sizes = [i.get("Size", 0) for k, i in found.items() if k not in used]
        self.db.set("old_image_space", v := {"count": len(sizes), "bytes": sum(sizes)})
        return v

    def job_cleanup(self, log, jid):
        self.ensure_active()
        before = self.measure_old()
        self.clean_old(log, force=True)
        loose = {i["Id"]: i.get("Size", 0) for i in docker.untagged_images()}
        docker.prune_untagged(log)
        if gone := loose.keys() - {i["Id"] for i in docker.untagged_images()}:
            self.changed("image", f"{len(gone)} untagged image{'s' * (len(gone) != 1)}", result="deleted",
                         detail=freed(sum(loose[i] for i in gone)))
        after = self.measure_old()
        return "done", f"{before['count'] - after['count']} old images deleted"

    def _upgrade_project(self, p: dict, imgs: list[dict], picks: dict, log):
        if self.low_disk():  # fixed text, so that hourly checks do not repeat the message
            raise CommandError("Skipped because free disk space is low")
        lp = docker.live_projects().get(p["name"])
        if not lp or lp.files != json.loads(p["files"]):
            raise CommandError("The project was stopped or restarted with other files. Check for updates again")
        c = self.compose(p)
        before = c.config()["services"]
        order = self._ordered(before, [i["service"] for i in imgs])
        by_name = {i["service"]: i for i in imgs}
        old, want = {}, {}
        for s in order:
            i, cs = by_name[s], [x for x in lp.services.get(s, []) if docker.is_running(x)]
            if not cs:
                raise CommandError(f"{s} is not running")
            if before[s].get("image") != i["ref"]:
                raise CommandError(f"The image of {s} was edited since the last check. Check for updates again")
            if pending := self.unapplied(i["ref"], cs[0]["Config"].get("Image")):
                raise CommandError(pending)
            ref, t = parse_ref(i["ref"]), picks[i["id"]]
            old[s] = {"id": cs[0]["Image"], "ref": i["ref"], "healthy": all(docker.health(x) == "healthy" for x in cs)}
            want[s] = i["ref"] if t["tag"] == ref.tag and not ref.digest \
                else ref.with_(t["tag"], t["digest"] if ref.digest else None)
        # Services sharing another container's network must be recreated with it
        riders = [n for n, svc in before.items() if n not in want and n in lp.services
                  and any(docker.is_running(x) for x in lp.services[n])
                  and svc.get("network_mode", "").removeprefix("service:") in want]
        saved = cf.backup([*c.files, *c.env_paths],
                          self.data / "backups" / f"{datetime.now():%Y%m%d-%H%M%S}-{p['name']}")
        cf.prune_backups(self.data / "backups")
        started = False
        try:
            for s in order:
                if want[s] != old[s]["ref"]:
                    path = cf.set_image(c.files, c.env_paths, s, want[s])
                    if path:
                        log(f"{s}: wrote {want[s]} to {path}")
                        self.edited[s] = f"Edited {path}"
            after = c.config()["services"]
            for n, svc in after.items():
                expect = want.get(n, before.get(n, {}).get("image"))
                if svc.get("image") != expect:
                    raise CommandError(f"Changing this version would also change {n}. Update both together or edit by hand")
            c.pull(order, log)
            started = True
            timeout = int(self.db.get("health_timeout"))
            for s in order:
                c.up([s], log)
                docker.wait_healthy(c, s, timeout, old[s]["healthy"], self.settle)
                log(f"{s}: running" + (" and healthy" if old[s]["healthy"] else ""))
            for s in riders:
                c.up([s], log)
                docker.wait_healthy(c, s, timeout, False, self.settle)
        except Exception as e:
            e.tried = started
            if started and not self.db.get("rollback"):
                e.broken = True  # leave files and containers for the user to inspect
                raise
            cf.restore(saved)
            if not started:
                raise
            log(f"Problem: {e}")
            log("Rolling back to the previous images")
            bad = {s: (docker.inspect_image(want[s]) or {}).get("Id") for s in order}
            try:
                for s in order:
                    if not parse_ref(old[s]["ref"]).digest:
                        docker.tag_image(old[s]["id"], old[s]["ref"])
                for s in order + riders:
                    c.up([s], log)
                    docker.wait_healthy(c, s, int(self.db.get("health_timeout")),
                                        s in old and old[s]["healthy"], self.settle)
            except Exception as e2:
                err = CommandError(f"{e}. The rollback also failed: {e2}")
                err.broken = err.tried = True
                raise err from e2
            for s, image in bad.items():
                if image and image != old[s]["id"]:
                    self.remember_old(image, want[s])
            err = CommandError(f"{e}. Rolled back to the previous version")
            err.tried = True
            raise err from e
        for s in order:
            self.remember_old(old[s]["id"], old[s]["ref"])
        for i in imgs:
            # Anything newer than what was installed is still on offer
            left = i["targets"][i["targets"].index(picks[i["id"]]) + 1:] if picks[i["id"]] in i["targets"] else []
            failed = i["failed_digest"] if any(t["digest"] == i["failed_digest"] for t in left) else None
            self.db.update("images", i["id"], failed_digest=failed, error=None, ref=want[i["service"]], targets=json.dumps(left))

    @staticmethod
    def _ordered(services: dict, names: list[str]) -> list[str]:
        out: list[str] = []

        def visit(n, trail=()):
            if n in out or n in trail:
                return
            for d in (services.get(n, {}).get("depends_on") or {}):
                visit(d, (*trail, n))
            out.append(n)
        for n in sorted(names):
            visit(n)
        return [n for n in out if n in names]

    def picks_manual(self, ids: set[int] | None, major: bool) -> dict[int, dict]:
        return {i["id"]: t for i in self.images() if (ids is None or i["id"] in ids) and i["project"]["enabled"]
                and i["state"].get("running") and (t := self.next_target(i, major))}

    def picks_auto(self, ids: set[int]) -> dict[int, dict]:
        out = {}
        for i in self.images():
            if i["id"] not in ids or not i["state"].get("running") or not i["project"]["enabled"]:
                continue
            pol = i["policy"]
            # Never retry a version that failed, but still install a smaller one
            tried = [t for t in i["targets"] if t["digest"] != i["failed_digest"]]
            if t := pick(tried, RULES[pol["rule"]], pol["lock"], time.time(), pol["min_age"]):
                out[i["id"]] = t
        return out

    # ---- jobs ----------------------------------------------------------------------
    def ensure_idle(self):
        if self.db.one(f"SELECT 1 FROM jobs WHERE {EXCLUSIVE}"):
            raise Busy("A full upgrade or restart is in progress. Try again when it has finished")

    def enqueue(self, kind: str, title: str, trigger: str = "manual", **params) -> int:
        if kind not in ("check", "critical"):
            self.ensure_active()
        with self.queue_lock:
            self.ensure_idle()
            jid = self.db.run("INSERT INTO jobs(kind,title,trigger,params,status,created) VALUES(?,?,?,?,'queued',?)",
                              kind, title, trigger, json.dumps(params), time.time())
            self.q.put(jid)
        return jid

    def notify(self, text: str, restart: bool = False):
        """restart: the message is about a needed restart, so offer a button for it."""
        host = socket.gethostname()
        offer = self.offer_restart() if restart else None
        button = lambda channel: ("Restart now", offer[channel]) if offer and self.can_offer(channel) else None
        for name, err in (("Telegram", telegram.send(self.db, f"[{host}] {text}", button=button("telegram"))),
                          ("ntfy", ntfy.send(self.db, text, f"Upkeep on {host}", button=button("ntfy")))):
            if err:
                logger.warning("%s: %s", name, err)

    # ---- restart button in messages ----------------------------------------------------
    def can_offer(self, channel: str) -> bool:
        if not (self.db.get(f"{channel}_enabled") and self.db.get(f"{channel}_restart")):
            return False
        if channel == "ntfy":
            return bool(self.db.get("ntfy_server") and self.db.get("ntfy_topic"))
        # Private chats have the person's own ID. In a group, anyone could press the button
        return bool(self.db.get("telegram_token") and (self.db.get("telegram_chat") or "").isdigit())

    def offer_restart(self) -> dict | None:
        """Buttons that work once, for this boot only. Newer ones replace them, and using one ends both."""
        if not (self.can_offer("telegram") or self.can_offer("ntfy")):
            return None
        now = time.time()
        o = {"telegram": "restart:" + secrets.token_urlsafe(24), "ntfy": "upkeep-" + secrets.token_urlsafe(24),
             "since": str(int(now)), "boot": system.boot_id(), "at": now}
        self.db.set("restart_offer", o)
        return o

    def live_offer(self, channel: str) -> dict | None:
        o = self.db.get("restart_offer")
        if o and o.get(channel) and self.can_offer(channel) and o["boot"] == system.boot_id() \
                and 0 <= time.time() - o["at"] < OFFER_LIFE:
            return o
        return None

    def use_offer(self, where: str) -> tuple[str, bool]:
        """Restart because a button was pressed. Returns (reply, whether it was accepted)."""
        try:
            self.enqueue("restart", f"Restart the server (from {where})")
        except (Paused, Busy) as e:
            return str(e), False
        self.db.set("restart_offer", None)
        return "Restarting the server as soon as it is safe", True

    def pressed(self, q: dict) -> tuple[str, bool] | None:
        """Handle a press in Telegram. Returns (reply, remove the button), or None to ignore a stranger."""
        chat = self.db.get("telegram_chat")
        if str((q.get("from") or {}).get("id")) != chat or str(((q.get("message") or {}).get("chat") or {}).get("id")) != chat:
            return None
        o = self.live_offer("telegram")
        if not o or not secrets.compare_digest(str(q.get("data")).encode(), o["telegram"].encode()):
            return "This button no longer works. Open Upkeep to restart", True
        return self.use_offer("Telegram")

    def listen(self, wait: int = 25) -> float:
        """Look for a press in Telegram while a button is waiting. Returns how long to rest before the next look."""
        if not self.live_offer("telegram"):
            return 5
        token = self.db.get("telegram_token")
        if self.heard[0] != token:
            self.heard = (token, 0)
        found, err = telegram.presses(token, self.heard[1], wait)
        if err:
            logger.warning("Telegram button: %s", err)
            return 60
        for u in found:
            self.heard = (token, u["update_id"] + 1)
            q = u.get("callback_query")
            if q and (reply := self.pressed(q)):
                telegram.answer(token, q, *reply)
        return 0

    def listen_ntfy(self, wait: float = 120) -> float:
        """The same for ntfy. Only someone who can read the message knows the button's topic."""
        if not (o := self.live_offer("ntfy")):
            return 5
        mid, err = ntfy.press(self.db, o["ntfy"], o["since"], wait)
        if err:
            logger.warning("ntfy button: %s", err)
            return 60
        now = self.live_offer("ntfy")
        if mid and now and now["ntfy"] == o["ntfy"]:  # still the current button
            self.db.set("restart_offer", {**now, "since": mid})  # never act on the same press twice
            text, ok = self.use_offer("ntfy")
            if not ok:
                self.notify(f"Not restarted. {text}", restart=True)
        return 1

    def run_job(self, jid: int):
        job = self.db.one("SELECT * FROM jobs WHERE id=?", jid)
        params, log = json.loads(job["params"]), lambda s: self.db.log(jid, s)
        self.db.update("jobs", jid, status="running", started=time.time())
        self.job = jid
        try:
            status, summary = getattr(self, "job_" + job["kind"])(log, jid=jid, **params)
        except Exception as e:
            if not isinstance(e, ERRORS):
                log(traceback.format_exc())
            status, summary = "failed", str(e) or type(e).__name__
            log(f"Failed: {summary}")
            self.notify(f"{job['title']} failed: {summary}")
        self.job = None
        if status == "quiet":  # an hourly check that found nothing is not worth a history entry
            self.db.run("DELETE FROM jobs WHERE id=?", jid)
            return
        self.db.update("jobs", jid, status=status, summary=summary,
                       finished=None if status == "rebooting" else time.time())

    def job_check(self, log, jid, ids=None, containers=True, packages=True, auto=False):
        out, bad, news = [], [], []
        self.warn_disk()
        if containers:
            try:
                only = set(ids) if ids is not None else None
                out.append(self.check(log, only))
                if auto and self.db.get("auto_containers") and not self.db.get("paused"):
                    picks = self.picks_auto(only if only is not None else {i["id"] for i in self.images()})
                    if picks:
                        done, failed, _ = self.upgrade(picks, log)
                        self.sync(log)
                        out += [f"{len(done)} updated"] * bool(done)
                        news += ["Updated:\n" + "\n".join(done)] * bool(done)
                        news += ["Update failed:\n" + "\n".join(failed)] * bool(failed)
                        bad += failed
                news += self._new_updates()
                self.clean_old(log)
                self.measure_old()
            except ERRORS as e:
                bad.append(str(e))
                log(f"Containers: {e}")
        if packages:
            try:
                s = self.check_system(log)
                if auto and self.db.get("auto_easy") and not self.db.get("paused") and not self.low_disk():
                    with self.package_changes():
                        names = system.install_easy(s, log)
                    if names:
                        out.append(f"{len(names)} packages installed")
                        news.append(f"Installed {len(names)} packages: {', '.join(names[:20])}")
                        s = self.read_system()
                out.append(f"{len(s['packages'])} packages waiting")
                why = system.reboot_required()
                if why and self.db.get("reboot_notified") != system.boot_id():
                    news.append(f"Restart needed: {why}")
                    self.db.set("reboot_notified", system.boot_id())
            except ERRORS as e:
                bad.append(str(e))
                log(f"Packages: {e}")
        if news or (auto and bad):
            self.notify("\n\n".join(news or bad), restart=any(n.startswith("Restart needed") for n in news))
        return ("failed" if bad else "done"), "; ".join(out + bad)

    def _new_updates(self) -> list[str]:
        lines = []
        for i in self.images():
            t = self.next_target(i, True)
            if t and i["state"].get("running") and i["notified_digest"] != t["digest"]:
                lines.append(f"{i['project']['name']}/{i['service']}: {t.get('version') or t['tag']} ({t['level']})")
                self.db.update("images", i["id"], notified_digest=t["digest"])
        return ["Waiting for you:\n" + "\n".join(lines)] if lines else []

    def job_upgrade(self, log, jid, ids=None, major=False):
        picks = self.picks_manual(set(ids) if ids is not None else None, major)
        if not picks:
            return "done", "Nothing to update"
        done, failed, _ = self.upgrade(picks, log)
        self.sync(log)
        if failed:
            self.notify("Update failed:\n" + "\n".join(failed))
        return ("failed" if failed else "done"), f"{len(done)} updated" + (f", failed: {'; '.join(failed)}" if failed else "")

    def job_easy(self, log, jid):
        if low := self.low_disk():
            raise CommandError(low)
        status = self.check_system(log)
        self.ensure_active()
        with self.package_changes():
            names = system.install_easy(status, log)
        self.read_system()
        return "done", f"{len(names)} packages installed" if names else "No easy packages to install"

    def job_full(self, log, jid, reboot=True, removals=(), unused=(), auto=False):
        """Packages only. Containers have their own page, rules and buttons.

        auto: on a schedule. Nothing may be removed that is still in use, and it restarts only if needed.
        """
        self.db.set("held_restart", None)
        if auto and (why := self.wait_until_clear(log)):
            text = "Scheduled full upgrade skipped because " + "; ".join(why)
            self.notify(f"{text}. It tries again next time")
            return "held", text
        if low := self.low_disk():
            raise CommandError(low)
        self.ensure_active()
        log("Upgrading system packages")
        system.refresh(log)
        self.ensure_active()
        with self.package_changes():
            system.full_upgrade(list(removals), self.db.get("snap_refresh"), log, None if auto else list(unused))
        self.read_system()
        summary = "Packages upgraded"
        if auto:
            n = self.db.one("SELECT COUNT(*) n FROM changes WHERE job_id=? AND kind='package'", jid)["n"]
            summary = f"Scheduled full upgrade: {n} package{'s' * (n != 1)} changed" if n else "Scheduled full upgrade: nothing to upgrade"
            why = self.restart_reason(n)
            if not why:
                if n:
                    self.notify(f"{summary}. No restart needed")
                return "done", f"{summary}. No restart needed"
            log(f"Restart needed: {why}")
            summary += f". Restart needed: {why}"
            self.wait_until_clear(log)  # a backup may have started meanwhile. If it never ends, the restart is held
        if not reboot:
            self.notify(f"Full upgrade finished. {summary}", restart=bool(system.reboot_required()))
            return "done", summary
        log("Restarting the server")
        return self._restart(log, jid, summary)

    def wait_until_clear(self, log) -> list[str]:
        """Give backups and other listed work time to finish. Returns what is still running at the end."""
        end, said = time.time() + self.clear_wait, None
        while why := system.restart_blockers(self.db.get("restart_blockers").split()):
            if time.time() >= end or self.db.get("paused"):
                return why
            if why != said:
                log("Waiting because " + "; ".join(why))
                said = why
            time.sleep(self.clear_poll)
        return []

    def restart_reason(self, changed: int) -> str | None:
        if self.db.get("full_always_restart"):
            return "you chose to always restart"
        if why := system.reboot_required():
            return why
        if stale := system.stale_services():
            return f"{len(stale)} services still use old libraries"
        if changed and not system.ARCH and not system.has_needrestart():
            return "without needrestart, services using old libraries cannot be found"
        return None

    def await_reboot(self, jid: int, wait: float = 900):
        """Start nothing while the server shuts down. Carry on only if it never does."""
        if (self.db.one("SELECT status FROM jobs WHERE id=?", jid) or {}).get("status") != "rebooting":
            return
        time.sleep(wait)
        self.db.set("pending_reboot", None)
        self.db.update("jobs", jid, status="failed", finished=time.time(), summary="The server did not restart")
        self.notify("The server was told to restart but did not")

    def _restart(self, log, jid: int, summary: str, force: bool = False) -> tuple[str, str]:
        self.ensure_active()
        why = system.restart_blockers(self.db.get("restart_blockers").split())
        if why and not force:
            text = "Restart held because " + "; ".join(why)
            log(text)
            self.db.set("held_restart", {"why": why, "since": time.time()})
            self.notify(f"{summary}. {text}. Restart when it is done", restart=True)
            return "held", f"{summary}. {text}"
        if why:
            log("Restarting anyway, although " + "; ".join(why))
        self.db.set("held_restart", None)
        running = sorted(c["Name"].lstrip("/") for p in docker.live_projects().values()
                         for cs in p.services.values() for c in cs if docker.is_running(c))
        self.db.set("pending_reboot", {"job": jid, "boot": system.boot_id(), "running": running, "summary": summary})
        self.notify(f"{summary}. Restarting now")
        self.changed("server", "Restart", result="restarted")
        try:
            system.reboot()
        except CommandError:
            self.db.set("pending_reboot", None)
            raise
        return "rebooting", summary

    def job_restart(self, log, jid, force=False):
        return self._restart(log, jid, "Restart requested", force)

    def after_start(self, wait: float = 600, poll: float = 5):
        """Finish the record of a job that ended in a reboot, and close interrupted ones."""
        pend = self.db.get("pending_reboot")
        held = self.db.get("held_restart")
        if held and held["since"] < time.time() - system.uptime():
            self.db.set("held_restart", None)  # the server has restarted since
        self.db.set("pending_reboot", None)
        self.db.run("UPDATE jobs SET status='failed', finished=?, summary='Upkeep restarted while this was running. "
                    "Check the log, then run it again' WHERE status IN ('running','queued')", time.time())
        if not pend:
            self.db.run("UPDATE jobs SET status='failed', finished=? WHERE status='rebooting'", time.time())
            return
        jid = pend["job"]
        if pend["boot"] == system.boot_id():
            self.db.update("jobs", jid, status="failed", finished=time.time(),
                           summary=pend["summary"] + ". The server did not restart")
            return
        self.db.log(jid, f"Server is back on kernel {os.uname().release}. Waiting for containers")
        missing, end = pend["running"], time.time() + wait
        while time.time() < end:
            try:
                up = {c["Name"].lstrip("/") for p in docker.live_projects().values()
                      for cs in p.services.values() for c in cs if docker.is_running(c)}
                missing = [n for n in pend["running"] if n not in up]
            except CommandError:
                pass
            if not missing:
                break
            time.sleep(poll)
        summary = pend["summary"] + (f". Not running after the restart: {', '.join(missing)}" if missing
                                     else ". Server restarted and all containers are running")
        self.db.log(jid, summary)
        self.db.update("jobs", jid, status="failed" if missing else "done", finished=time.time(), summary=summary)
        self.notify(summary)

    # ---- schedule --------------------------------------------------------------------
    def tick(self, now: float | None = None):
        now = now or time.time()
        if self.db.one(f"SELECT 1 FROM jobs WHERE {EXCLUSIVE}"):
            return  # still due afterwards
        if self.db.one("SELECT 1 FROM jobs WHERE trigger='schedule' AND status IN ('queued','running')"):
            return
        if self.tick_full(now):
            return
        last = self.db.get("critical_last_sched")
        if last is None:
            self.db.set("critical_last_sched", now)
        elif next_run(self.db.get("critical_cron"), last) <= now:
            self.db.set("critical_last_sched", now)
            self.enqueue("critical", "Critical security check", "schedule", auto=True)
            return  # anything else due is picked up on the next tick
        due = [i["id"] for i in self.images() if i["project"]["enabled"]
               and next_run(i["policy"]["cron"], i["last_sched"]) <= now]
        last = self.db.get("system_last_sched")
        if last is None:
            self.db.set("system_last_sched", now)
            last = now
        sys_due = next_run(self.db.get("system_cron") or self.db.get("check_cron"), last) <= now
        if not due and not sys_due:
            return
        for i in due:
            self.db.update("images", i, last_sched=now)
        if sys_due:
            self.db.set("system_last_sched", now)
        self.enqueue("check", "Scheduled check", "schedule", ids=due, containers=bool(due), packages=sys_due, auto=True)

    def tick_full(self, now: float) -> bool:
        """Start the scheduled full upgrade. The last look is only kept in memory, and a late run is dropped,
        so that a server that was off at the time never restarts at an unexpected hour."""
        last, self.full_seen = self.full_seen or now, now
        if not self.db.get("auto_full") or (due := next_run(self.db.get("full_cron"), last)) > now:
            return False
        if now - due > 3600:
            self.notify("Scheduled full upgrade skipped because another job ran for too long. It tries again next time")
        elif self.db.get("paused"):
            self.notify("Scheduled full upgrade skipped because Upkeep is paused")
        elif system.ARCH:
            self.notify("Time for your scheduled full upgrade. Read the Arch news, then start it on the System page")
        else:
            self.enqueue("full", "Scheduled full upgrade", "schedule", auto=True)
            return True
        return False

    def forget_old(self):
        """Checks are kept for 90 days, anything that changed the system for two years."""
        now = time.time()
        self.db.run("DELETE FROM jobs WHERE finished IS NOT NULL AND created < ? AND (created < ? OR id NOT IN "
                    "(SELECT job_id FROM changes))", now - 90 * 86400, now - 730 * 86400)

    def start(self):
        def worker():
            try:
                self.after_start()
            except Exception:
                logger.exception("Startup check failed")
            while True:
                jid = self.q.get()
                try:
                    self.run_job(jid)
                    self.await_reboot(jid)
                except Exception:
                    logger.exception("Job %s crashed", jid)
                if not os.path.exists(os.__file__):  # the upgrade replaced Python itself
                    logger.warning("Python was upgraded, starting again")
                    os._exit(1)  # systemd restarts the service, and start.sh rebuilds the environment

        def clock():
            while True:
                time.sleep(20)
                try:
                    self.tick()
                    self.forget_old()
                except Exception:
                    logger.exception("Scheduler error")

        def ears(listen):
            while True:
                try:
                    rest = listen()
                except Exception:
                    logger.exception("Restart button error")
                    rest = 60
                time.sleep(rest)
        threading.Thread(target=worker, daemon=True).start()
        for listen in (self.listen, self.listen_ntfy):
            threading.Thread(target=ears, args=(listen,), daemon=True).start()
        threading.Thread(target=clock, daemon=True).start()
