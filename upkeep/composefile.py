"""Find compose files and change image versions in them without touching anything else."""
from __future__ import annotations
import os, re, shutil, tempfile, time
from pathlib import Path
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError
from .versions import parse_ref, parse_tag

NAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
OVERRIDES = ("compose.override.yaml", "compose.override.yml",
             "docker-compose.override.yaml", "docker-compose.override.yml")
SKIP = {"node_modules", "vendor", "__pycache__", "venv"}


class ComposeError(Exception):
    pass


def _choose(folder: str, names: set[str]) -> list[str]:
    """The files `docker compose` itself would use in this folder."""
    main = next((n for n in NAMES if n in names), None)
    if not main:
        return []
    extra = next((n for n in OVERRIDES if n in names), None)
    return [os.path.join(folder, n) for n in (main, extra) if n]


def scan(folder: Path, depth: int) -> list[list[str]]:
    found = []

    def walk(d: str, left: int):
        names, subs = set(), []
        try:
            with os.scandir(d) as entries:
                for e in entries:
                    if e.name in NAMES or e.name in OVERRIDES:
                        if e.is_file():
                            names.add(e.name)
                    elif left > 0 and not e.name.startswith(".") and e.name not in SKIP \
                            and e.is_dir(follow_symlinks=False):
                        subs.append(e.path)
        except OSError:  # unreadable folder, or one that vanished meanwhile
            return
        if files := _choose(d, names):
            found.append(files)
        for s in sorted(subs):
            walk(s, left - 1)

    walk(str(folder), depth)
    return found


_VAR = re.compile(r"\$\{(\w+)(?:(:?-)([^{}]*))?\}|\$(\w+)")


def read_env(paths: list[str]) -> dict[str, str]:
    env = {}
    for p in paths:
        try:
            lines = Path(p).read_text().splitlines()
        except OSError:
            continue
        for line in lines:
            m = re.match(r"\s*(?:export\s+)?(\w+)\s*=\s*(.*?)\s*$", line)
            if m:
                v = m[2]
                q = re.match(r"""(["'])(.*?)\1""", v)
                env[m[1]] = q[2] if q else re.split(r"\s+#", v)[0]
    return env


def interpolate(raw: str, env: dict[str, str]) -> str:
    def sub(m):
        name, op, default = m[1] or m[4], m[2], m[3]
        if name in env and (env[name] or op != ":-"):
            return env[name]
        return default or ""
    return _VAR.sub(sub, raw)


def _bump(text: str, old, new) -> list[str]:
    """Possible new spellings of `text` when moving from one ref to another."""
    out = [text]
    if old.tag and new.tag:
        pairs = [(old.tag, new.tag)]
        a, b = parse_tag(old.tag), parse_tag(new.tag)
        if a and b:
            pairs.append((".".join(map(str, a.nums)), ".".join(map(str, b.nums))))
        # The tag is the last match before any digest: `myreg:5000/app:5` has two 5s, and only one is the tag
        head, at, tail = text.partition("@")
        last = lambda x, y: y.join(head.rsplit(x, 1)) + at + tail
        out = [last(x, y) for x, y in pairs] + [text.replace(x, y) for x, y in pairs]
    if old.digest and new.digest:
        out = [o.replace(old.digest, new.digest) for o in out]
    return out


def locate(files: list[str], service: str):
    """(path, line, column, raw text) of the image value that wins for a service."""
    for path in reversed(files):
        try:
            data = YAML().load(Path(path).read_text())
        except (OSError, YAMLError) as e:
            raise ComposeError(f"Cannot read {path}: {type(e).__name__}") from e
        svc = ((data or {}).get("services") or {}).get(service)
        # `image` may be visible through a YAML merge; only accept it where it is written
        if svc is not None and "image" in (svc.lc.data or {}):
            line, col = svc.lc.value("image")
            return path, line, col, str(svc["image"])
    return None


def write_keeping_owner(path: str, text: str):
    real = os.path.realpath(path)
    st = os.stat(real)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(real), prefix=".upkeep-")
    try:
        with os.fdopen(fd, "w", newline="") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, st.st_mode & 0o7777)
        if os.geteuid() == 0:
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, real)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _read(path):
    with open(path, newline="") as f:  # keep CRLF files as they are
        return f.read()


def set_image(files: list[str], env_files: list[str], service: str, new_ref: str) -> str | None:
    """Point a service at new_ref. Returns the file changed, or None if it already matches."""
    loc = locate(files, service)
    if not loc:
        raise ComposeError(f"The image of {service} comes from an include, extends or anchor, so edit it by hand")
    path, line, col, raw = loc
    env = read_env(env_files)
    current = interpolate(raw, env)
    if current == new_ref:
        return None
    old, new = parse_ref(current), parse_ref(new_ref)

    def edit_yaml(new_raw: str):
        lines = _read(path).splitlines(keepends=True)
        rest = lines[line][col:]
        q = rest[0] if rest[:1] in "\"'" else ""
        if not rest.startswith(q + raw):
            raise ComposeError(f"The image of {service} is written in an unusual way, so edit it by hand")
        lines[line] = lines[line][:col] + q + new_raw + rest[len(q + raw):]
        write_keeping_owner(path, "".join(lines))
        return path

    for cand in _bump(raw, old, new):  # the version is written in the compose file
        if interpolate(cand, env) == new_ref:
            return edit_yaml(cand)
    for m in _VAR.finditer(raw):  # the version is in a variable
        name = m[1] or m[4]
        if name not in env:
            continue
        for cand in _bump(env[name], old, new):
            if interpolate(raw, {**env, name: cand}) != new_ref:
                continue
            for ef in reversed(env_files):
                if name in read_env([ef]):
                    text = _read(ef)
                    pat = re.compile(rf"^(\s*(?:export\s+)?{name}\s*=\s*[\"']?){re.escape(env[name])}", re.M)
                    if len(pat.findall(text)) != 1:
                        break
                    write_keeping_owner(ef, pat.sub(lambda k: k[1] + cand, text))
                    return ef
    raise ComposeError(f"Could not work out how to change {raw!r} for {service}, so edit it by hand")


def backup(paths: list[str], dest: Path) -> dict[str, str]:
    """Copy files aside and return their contents for an exact restore."""
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    saved = {}
    for i, p in enumerate(paths):
        if os.path.isfile(p):
            saved[p] = _read(p)
            shutil.copy2(p, dest / f"{i}-{os.path.basename(p)}")
    return saved


def prune_backups(root: Path, days: int = 90):
    """Backups hold copies of .env files, so they are not kept for ever."""
    try:
        for d in root.iterdir():
            if d.is_dir() and not d.is_symlink() and time.time() - d.stat().st_mtime > days * 86400:
                shutil.rmtree(d, ignore_errors=True)
    except OSError:
        pass


def restore(saved: dict[str, str]):
    for p, text in saved.items():
        if _read(p) != text:
            write_keeping_owner(p, text)
