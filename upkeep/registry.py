"""Minimal OCI registry client: tags, digests and version labels, without pulling images."""
from __future__ import annotations
import json, platform, re, threading, time
from pathlib import Path
from urllib.parse import urljoin
import httpx
from .versions import Ref

INDEX = ["application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"]
SINGLE = ["application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"]
ARCH = {"x86_64": "amd64", "aarch64": "arm64", "armv7l": "arm"}.get(platform.machine(), platform.machine())


class RegistryError(Exception):
    pass


def credentials(host: str, config_dirs: list[Path]) -> str | None:
    keys = {host, f"https://{host}"}
    if host == "docker.io":
        keys |= {"https://index.docker.io/v1/", "index.docker.io", "registry-1.docker.io"}
    for d in config_dirs:
        try:
            auths = json.loads((d / "config.json").read_text()).get("auths", {})
        except (OSError, ValueError):
            continue
        for k in keys:
            if auths.get(k, {}).get("auth"):
                return auths[k]["auth"]
    return None


class Registry:
    """One instance per check run: tokens and tag lists are cached for its lifetime."""

    def __init__(self, transport: httpx.BaseTransport | None = None):
        self.http = httpx.Client(timeout=30, follow_redirects=True, transport=transport,
                                 headers={"User-Agent": "upkeep"})
        self.tokens: dict = {}
        self.tag_cache: dict = {}
        self.lock = threading.Lock()

    def close(self):
        self.http.close()

    def _send(self, method: str, url: str, headers: dict) -> httpx.Response:
        """Registries throttle short bursts, so wait briefly and try again."""
        for pause in (0.3, 1, 3, 8, None):
            r = self.http.request(method, url, headers=headers)
            if r.status_code != 429 or pause is None:
                return r
            asked = r.headers.get("retry-after", "")
            if asked.isdigit() and int(asked) > 30:  # a real quota, not a burst limit
                return r
            time.sleep(max(pause, int(asked) if asked.isdigit() else 0))
        return r

    def _get(self, ref: Ref, path: str, accept: list[str] | None, dirs: list[Path], method="GET"):
        base = "https://registry-1.docker.io" if ref.host == "docker.io" else f"https://{ref.host}"
        url = path if path.startswith("http") else f"{base}/v2/{ref.repo}/{path}"
        cred = credentials(ref.host, dirs)
        key = (ref.host, ref.repo, cred)
        headers = {"Accept": ", ".join(accept)} if accept else {}
        with self.lock:
            auth = self.tokens.get(key)
        try:
            r = self._send(method, url, {**headers, **({"Authorization": auth} if auth else {})})
            if r.status_code == 401:
                auth = self._login(r.headers.get("www-authenticate", ""), ref, cred)
                with self.lock:
                    self.tokens[key] = auth
                r = self._send(method, url, {**headers, "Authorization": auth})
        except httpx.HTTPError as e:
            raise RegistryError(f"{ref.host} did not respond: {type(e).__name__}") from e
        if r.status_code in (401, 403):
            raise RegistryError(f"{ref.host} refused access: the image is private or no longer exists")
        if r.status_code == 404:
            raise RegistryError("not found in the registry")
        if r.status_code == 429:
            raise RegistryError(f"{ref.host} rate limit reached; it will be checked again next time")
        if r.status_code >= 400:
            raise RegistryError(f"{ref.host} returned HTTP {r.status_code}")
        return r

    def _login(self, challenge: str, ref: Ref, cred: str | None) -> str:
        if challenge.lower().startswith("basic"):
            if not cred:
                raise RegistryError(f"{ref.host} needs a login: run docker login")
            return f"Basic {cred}"
        p = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if not p.get("realm", "").startswith("https://"):
            raise RegistryError(f"{ref.host} sent an unsupported login request")
        params = {"scope": p.get("scope") or f"repository:{ref.repo}:pull"}
        if p.get("service"):
            params["service"] = p["service"]
        r = self.http.get(p["realm"], params=params, headers={"Authorization": f"Basic {cred}"} if cred else {})
        if r.status_code >= 400:
            raise RegistryError(f"{ref.host} refused access: the image is private or no longer exists")
        body = r.json()
        return "Bearer " + (body.get("token") or body.get("access_token") or "")

    def tags(self, ref: Ref, dirs: list[Path]) -> list[str]:
        key = (ref.host, ref.repo)
        if key not in self.tag_cache:
            out, path = [], "tags/list?n=1000"
            for _ in range(60):
                r = self._get(ref, path, None, dirs)
                out += r.json().get("tags") or []
                m = re.search(r'<([^>]+)>;\s*rel="?next', r.headers.get("link", ""))
                if not m:
                    break
                path = urljoin(str(r.url), m[1])
            self.tag_cache[key] = out
        return self.tag_cache[key]

    def digest(self, ref: Ref, tag: str, dirs: list[Path]) -> str:
        r = self._get(ref, f"manifests/{tag}", INDEX + SINGLE, dirs, "HEAD")
        d = r.headers.get("docker-content-digest")
        if not d:
            raise RegistryError(f"{ref.host} did not report a digest")
        return d

    def version_label(self, ref: Ref, digest: str, dirs: list[Path]) -> str | None:
        try:
            m = self._get(ref, f"manifests/{digest}", INDEX + SINGLE, dirs).json()
            if "manifests" in m:
                sub = next((x for x in m["manifests"] if x.get("platform", {}).get("architecture") == ARCH
                            and x["platform"].get("os") == "linux"), None)
                if not sub:
                    return None
                m = self._get(ref, f"manifests/{sub['digest']}", SINGLE, dirs).json()
            cfg = self._get(ref, f"blobs/{m['config']['digest']}", None, dirs).json()
            return ((cfg.get("config") or {}).get("Labels") or {}).get("org.opencontainers.image.version")
        except (RegistryError, KeyError, ValueError):
            return None
