import json, os, shutil, uuid
from pathlib import Path
import pytest
from upkeep import run, system
from upkeep.db import DB
from upkeep.engine import Engine
from upkeep.registry import RegistryError

REAL = shutil.which("docker")


class World:
    """Compose projects on disk, a fake daemon and a fake registry."""

    def __init__(self, tmp):
        self.tmp, self.f = tmp, tmp / "docker.json"
        self.s = {"real": REAL, "containers": [], "images": {}, "tags": {}, "remote": {}, "broken": []}
        self.tags, self.labels = {}, {}

    def save(self): self.f.write_text(json.dumps(self.s))
    def load(self): self.s = json.loads(self.f.read_text()); return self.s

    def image(self, ref, dig, version=None, source=None):
        repo = ref.split("@")[0].rsplit(":", 1)[0]
        iid = "sha256:img-" + dig
        self.s["images"][iid] = {"RepoDigests": [f"{repo}@sha256:{dig}"], "Config": {"Labels": {
            k: v for k, v in {"org.opencontainers.image.version": version, "org.opencontainers.image.source": source}.items() if v}}}
        return iid

    def project(self, name, text, running: dict, health=(), files=None, env=None):
        d = self.tmp / name; d.mkdir(exist_ok=True)
        files = files or {"compose.yaml": text}
        for n, t in files.items(): (d / n).write_text(t)
        if env is not None: (d / ".env").write_text(env)
        for svc, (ref, iid) in running.items():
            self.s["tags"][ref] = iid
            self.s["containers"].append({"Id": uuid.uuid4().hex, "Name": f"/{name}-{svc}", "Image": iid, "Created": "2026", "RestartCount": 0,
                "State": {"Running": True, **({"Health": {"Status": "healthy"}} if svc in health else {})},
                "Config": {"Image": ref, "Labels": {"com.docker.compose.project": name, "com.docker.compose.service": svc,
                    "com.docker.compose.oneoff": "False", "com.docker.compose.project.working_dir": str(d),
                    "com.docker.compose.project.config_files": ",".join(str(d / n) for n in files)}}})
        self.save(); return d

    def release(self, ref, dig, version=None, source=None):
        """Publish an image in the registry."""
        repo, tag = ref.rsplit(":", 1)
        self.s["remote"][ref] = self.image(ref, dig, version, source)
        self.s["remote"][f"{ref}@sha256:{dig}"] = self.s["remote"][ref]
        self.tags.setdefault(repo, {})[tag] = "sha256:" + dig
        self.labels["sha256:" + dig] = version; self.save()

    def registry(self):
        w = self
        class R:
            calls = []
            def digest(s, ref, tag, dirs):
                s.calls.append((ref.name, tag))
                try: return w.tags[ref.name][tag]
                except KeyError: raise RegistryError("not found in the registry")
            def tags(s, ref, dirs): return list(w.tags.get(ref.name, {}))
            def version_label(s, ref, digest, dirs): return w.labels.get(digest)
            def close(s): pass
        self.reg = R; return R()


class NoFeeds:
    errors = set()
    advisories = {}
    def repo_findings(self, repo, old, new, exposed): return []
    def mark_packages(self, pkgs, watch):
        for p in pkgs: p.setdefault("critical", [])
        return pkgs


@pytest.fixture
def world(tmp_path, monkeypatch):
    if not REAL: pytest.skip("docker CLI is needed for compose config")
    w = World(tmp_path); w.save()
    monkeypatch.setitem(run.BASE_ENV, "PATH", f"{Path(__file__).parent / 'bin'}:{os.environ['PATH']}")
    monkeypatch.setitem(run.BASE_ENV, "FAKE_DOCKER", str(w.f))
    e = Engine(DB(tmp_path / "t.db"), tmp_path / "data")
    e.settle, e.make_registry, e.security = 0, w.registry, NoFeeds()
    e.db.set("health_timeout", 1)
    e.db.set("min_free_gb", 0)
    monkeypatch.setattr(system, "restart_blockers", lambda s: list(w.blockers)); w.blockers = []
    w.sent = []; w.asked = []; e.notify = lambda t, restart=False: (w.sent.append(t), w.asked.append(restart))
    w.e = e
    w.add = lambda p, depth=2: e.db.run("INSERT INTO sources(path,kind,depth) VALUES(?,?,?)", str(p), "folder" if Path(p).is_dir() else "file", depth)
    w.img = lambda s: next(i for i in e.images() if i["service"] == s)
    w.log = []
    return w
