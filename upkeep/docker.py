"""Everything that talks to Docker, always through its own command line."""
from __future__ import annotations
import json, os, pwd, time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from .run import CommandError, capture, stream
from .versions import parse_ref

L = "com.docker.compose."


@dataclass
class Live:
    """A compose project as Docker is running it now."""
    name: str
    workdir: str
    files: list[str]
    env_files: list[str]
    services: dict[str, list[dict]] = field(default_factory=lambda: defaultdict(list))


def all_containers(*filters: str) -> list[dict]:
    """Every container, running or stopped. One that is removed between the two commands, such as a
    `docker run --rm` from cron, makes the second fail, so look again."""
    for attempt in range(3):
        ids = capture(["docker", "ps", "-aq", "--no-trunc", *filters]).split()
        if not ids:
            return []
        try:
            return json.loads(capture(["docker", "inspect", *ids]))
        except CommandError as e:
            if attempt == 2 or "no such" not in str(e).lower():
                raise
    return []


def live_projects() -> dict[str, Live]:
    by_project = defaultdict(list)
    for c in all_containers("--filter", f"label={L}project"):
        labels = c["Config"].get("Labels") or {}
        if labels.get(L + "oneoff", "False").lower() != "true":
            by_project[labels[L + "project"]].append((c.get("Created", ""), labels, c))
    out = {}
    for name, items in by_project.items():
        items.sort(key=lambda x: x[0], reverse=True)
        labels = items[0][1]  # the most recently created container knows the current file list
        wd = labels.get(L + "project.working_dir", "")
        split = lambda k: [os.path.normpath(os.path.join(wd, f)) for f in labels.get(L + k, "").split(",") if f]
        live = Live(name, wd, split("project.config_files"), split("project.environment_file"))
        for _, lb, c in items:
            live.services[lb.get(L + "service", "")].append(c)
        out[name] = live
    return out


def client_env(path: str) -> dict:
    """Use the registry logins of whoever owns the project, if they have any."""
    for d in config_dirs(path):
        if os.access(d / "config.json", os.R_OK):
            return {"DOCKER_CONFIG": str(d)}
    return {}


def config_dirs(path: str) -> list[Path]:
    dirs = []
    try:
        dirs.append(Path(pwd.getpwuid(os.stat(path).st_uid).pw_dir) / ".docker")
    except (OSError, KeyError):
        pass
    return dirs + [Path("/root/.docker")]


@dataclass
class Compose:
    workdir: str
    files: list[str]
    env_files: list[str]
    name: str | None = None

    def cmd(self, *args: str) -> list[str]:
        c = ["docker", "compose", "--project-directory", self.workdir]
        if self.name:
            c += ["-p", self.name]
        for f in self.files:
            c += ["-f", f]
        for f in self.env_files:
            c += ["--env-file", f]
        return c + list(args)

    @property
    def env_paths(self) -> list[str]:
        return self.env_files or [os.path.join(self.workdir, ".env")]

    def config(self) -> dict:
        return json.loads(capture(self.cmd("--profile", "*", "config", "--format", "json")))

    def pull(self, services: list[str], log):
        stream(self.cmd("pull", *services), log, env={**client_env(self.workdir), "COMPOSE_PROGRESS": "plain"})

    def up(self, services: list[str], log):
        # --no-deps leaves other services alone; --pull never uses exactly what was just pulled or restored
        stream(self.cmd("up", "-d", "--no-deps", "--pull", "never", *services), log,
               env={"COMPOSE_PROGRESS": "plain"}, timeout=900)

    def containers(self, service: str) -> list[dict]:
        ids = capture(self.cmd("ps", "-aq", "--no-trunc", service)).split()
        return json.loads(capture(["docker", "inspect", *ids])) if ids else []


def image_info(image_id: str) -> dict:
    d = json.loads(capture(["docker", "image", "inspect", image_id]))[0]
    labels = (d.get("Config") or {}).get("Labels") or {}
    return {"digests": [x.split("@", 1)[1] for x in d.get("RepoDigests") or []],
            "version": labels.get("org.opencontainers.image.version"),
            "source": labels.get("org.opencontainers.image.source")}


def tag_image(image_id: str, ref: str):
    capture(["docker", "tag", image_id, ref])


def is_running(c: dict) -> bool:
    return bool(c["State"].get("Running")) and not c["State"].get("Restarting")


def health(c: dict) -> str | None:
    return (c["State"].get("Health") or {}).get("Status")


def wait_healthy(compose: Compose, service: str, timeout: int, need_health: bool, settle: float = 10, poll: float = 2):
    """Wait until a service stays up and, if it had a passing health check, passes it again."""
    end, good_since, seen = time.time() + timeout, None, None
    why = "did not start"
    while time.time() < end:
        cs = compose.containers(service)
        restarts = [(c["Id"], c.get("RestartCount", 0)) for c in cs]
        up = bool(cs) and all(is_running(c) for c in cs)
        status = [health(c) for c in cs]
        ok = up and (not need_health or all(s in (None, "healthy") for s in status))
        if need_health and "unhealthy" in status:
            raise CommandError(f"{service} failed its health check")
        why = f"{service} keeps stopping" if not up else f"{service} did not become healthy"
        if not ok or restarts != seen:
            good_since = None
        seen = restarts
        if ok:
            good_since = good_since or time.time()
            if time.time() - good_since >= settle:
                return
        time.sleep(poll)
    raise CommandError(f"{why} within {timeout} seconds")


def used_images() -> set[str]:
    """Images any container needs, running or stopped, inside or outside compose."""
    return {c["Image"] for c in all_containers()}


def inspect_image(name: str) -> dict | None:
    try:
        return json.loads(capture(["docker", "image", "inspect", name]))[0]
    except CommandError as e:
        if "no such image" in str(e).lower():
            return None
        raise


def drop_image(image_id: str, ref: str, used: set[str], log) -> bool:
    """Delete an image that was replaced. False means it is still in use, so try again later."""
    info = inspect_image(image_id)
    if not info:
        return True
    if image_id in used:
        return False
    old, tags = parse_ref(ref), info.get("RepoTags") or []
    same = lambda t: (p := parse_ref(t)).host == old.host and p.repo == old.repo and p.tag == old.tag
    mine = next((t for t in tags if not old.digest and same(t)), None)
    if tags and not mine:
        return True  # it also carries a tag that someone else gave it, so it is not ours to delete
    try:
        capture(["docker", "image", "rm", mine or image_id])
        log(f"Deleted old image {ref}")
    except CommandError as e:
        log(f"Kept old image {ref}: {e}")
        return False
    return True


def untagged_images() -> list[dict]:
    ids = sorted(set(capture(["docker", "image", "ls", "-q", "--no-trunc", "--filter", "dangling=true"]).split()))
    return json.loads(capture(["docker", "image", "inspect", *ids])) if ids else []


def prune_untagged(log):
    stream(["docker", "image", "prune", "-f"], log)


def data_root() -> str:
    try:
        return capture(["docker", "info", "--format", "{{.DockerRootDir}}"]).strip() or "/"
    except CommandError:
        return "/"
