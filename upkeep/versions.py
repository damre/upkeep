"""Image references, tag versions, and the rules that decide which update is allowed."""
from __future__ import annotations
import re
from dataclasses import dataclass

# How big a change is. "unknown" is a moved tag such as `latest` with no usable version.
RANK = {"rebuild": 0, "patch": 1, "minor": 2, "unknown": 3, "major": 4}
# Rule: the biggest change that is installed automatically.
RULES = {"notify": -1, "rebuild": 0, "patch": 1, "minor": 2, "nonmajor": 3, "always": 4}
# Lock: the biggest change that anything, including the buttons, may install.
LOCKS = {"none": 4, "major": 2, "minor": 1, "full": -1}

DATABASES = ("postgres", "postgis", "pgvector", "timescale", "mysql", "mariadb", "mongo", "redis",
             "valkey", "keydb", "elasticsearch", "opensearch", "clickhouse", "influxdb", "cassandra",
             "couchdb", "neo4j", "rabbitmq", "minio", "seaweedfs", "mssql", "cockroach")


@dataclass(frozen=True)
class Ref:
    host: str
    repo: str
    tag: str | None
    digest: str | None
    name: str  # as written, without tag or digest

    def with_(self, tag: str | None, digest: str | None) -> str:
        return self.name + (f":{tag}" if tag else "") + (f"@{digest}" if digest else "")


def parse_ref(ref: str) -> Ref:
    rest, _, digest = ref.partition("@")
    head, slash, last = rest.rpartition("/")
    last, _, tag = last.partition(":")
    name = head + slash + last
    first, _, remainder = name.partition("/")
    if remainder and ("." in first or ":" in first or first == "localhost"):
        host, repo = first, remainder
    else:
        host, repo = "docker.io", name
    if host in ("docker.io", "index.docker.io"):
        host = "docker.io"
        if "/" not in repo:
            repo = "library/" + repo
    if not tag and not digest:
        tag = "latest"
    return Ref(host, repo, tag or None, digest or None, name)


_VER = re.compile(r"^(?P<prefix>v|V|version-|release-)?(?P<nums>\d+(?:\.\d+){0,3})(?P<suffix>[-_+].*)?$")
_BUILD = re.compile(r"(?<=[-_])(ls|r)(\d+)$")  # 1.2.3-ls45: a build counter, not a variant


@dataclass(frozen=True)
class Version:
    nums: tuple[int, ...]
    build: int
    shape: tuple  # prefix, component count and variant: only equal shapes are comparable

    @property
    def key(self):
        return self.nums, self.build


def parse_tag(tag: str | None) -> Version | None:
    m = _VER.match(tag or "")
    if not m:
        return None
    nums = tuple(int(n) for n in m["nums"].split("."))
    suffix, build = m["suffix"] or "", 0
    b = _BUILD.search(suffix)
    if b:
        build, suffix = int(b[2]), suffix[: b.start()] + b[1] + "#"
    return Version(nums, build, (m["prefix"] or "", len(nums), suffix))


def level_between(old: Version, new: Version) -> str:
    for i, name in enumerate(("major", "minor")):
        a = old.nums[i] if i < len(old.nums) else 0
        b = new.nums[i] if i < len(new.nums) else 0
        if a != b:
            return name
    return "patch" if old.nums != new.nums else "rebuild"


def moved_tag_level(tag: str, old_label: str | None, new_label: str | None) -> str:
    """The same tag now points at another image. How big can the change be?"""
    v = parse_tag(tag)
    if v:  # `16` can move by a minor version, `2.11` by a patch, `1.2.3` only by a rebuild
        return {1: "minor", 2: "patch"}.get(len(v.nums), "rebuild")
    old, new = parse_tag(old_label), parse_tag(new_label)
    # Equal labels are often inherited from the base image, so they prove nothing.
    if not old or not new or old.nums == new.nums or len(old.nums) != len(new.nums) or new.nums < old.nums:
        return "unknown"
    return level_between(old, new)


def newer_tags(tag: str, tags: list[str], pattern: str | None = None) -> dict[str, str]:
    """Best newer tag for each change size, comparing only tags of the same shape."""
    cur = parse_tag(tag)
    if not cur:
        return {}
    rx = re.compile(pattern) if pattern else None
    best: dict[str, tuple] = {}
    for t in tags:
        v = parse_tag(t)
        if not v or v.shape != cur.shape or v.key <= cur.key or (rx and not rx.search(t)):
            continue
        if cur.nums[0] < 1000 <= v.nums[0]:  # a date or build number among normal versions
            continue
        lvl = level_between(cur, v)
        if lvl not in best or v.key > best[lvl][0]:
            best[lvl] = (v.key, t)
    return {lvl: t for lvl, (_, t) in best.items()}


def release_tags(tags: list[str], limit: int = 12) -> list[str]:
    """The newest plain release tags, such as 1.2.3 or v1.2.3."""
    found = [(v.key, t) for t in tags if (v := parse_tag(t)) and v.shape[1] == 3 and v.shape[0] in ("", "v")
             and not v.shape[2] and v.nums[0] < 1000]
    return [t for _, t in sorted(found, reverse=True)[:limit]]


def pick(targets: list[dict], ceiling: int, lock: str, now: float = 0, min_age_days: float = 0) -> dict | None:
    """The newest target allowed by a ceiling and the lock. Targets are ordered oldest first."""
    limit = min(ceiling, LOCKS[lock])
    ok = [t for t in targets if RANK[t["level"]] <= limit
          and (not min_age_days or now - t["first_seen"] >= min_age_days * 86400)]
    return ok[-1] if ok else None


def default_lock(ref: Ref) -> str | None:
    if ref.digest:
        return "full"  # someone pinned this on purpose
    name = ref.repo.rsplit("/", 1)[-1].lower()
    if "meilisearch" in name:
        return "minor"  # its data files are not compatible across minor versions
    # Exporters and admin tools mention a database but hold no data
    if any(x in name for x in ("exporter", "admin", "express", "backup", "commander")):
        return None
    return "major" if any(d in name for d in DATABASES) else None
