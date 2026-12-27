"""Decide whether an available update fixes a critical vulnerability.

An update counts when the installed version is affected, the new version is not, and the flaw is
  - rated critical (CVSS 9+ or the distro's or vendor's own rating), or
  - on CISA's list of vulnerabilities known to be exploited, or
  - rated high (CVSS 7+), for systems on the user's "exposed" list. A kernel on that list counts
    whenever the new one comes from the distro's security archive or fixes one of its advisories.

Distro packages are looked up in OSV.dev, which covers Ubuntu and Debian, or in Arch's own tracker,
which is far from complete. Vendor packages and
containers use the security advisories the project publishes on GitHub.
"""
from __future__ import annotations
import fnmatch, platform, re, time
from concurrent.futures import ThreadPoolExecutor
import httpx
from cvss import CVSS3, CVSS4
from .run import CommandError, capture

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
VENDOR_PACKAGES = {"docker-ce": "moby/moby", "containerd.io": "containerd/containerd", "runc": "opencontainers/runc",
                   "cloudflared": "cloudflare/cloudflared", "jellyfin": "jellyfin/jellyfin",
                   "jellyfin-server": "jellyfin/jellyfin", "docker-compose-plugin": "docker/compose",
                   "docker-buildx-plugin": "docker/buildx"}
# Arch ships these unmodified, under the upstream version number
ARCH_PACKAGES = {"docker": "moby/moby", "containerd": "containerd/containerd", "docker-compose": "docker/compose",
                 "docker-buildx": "docker/buildx", "grafana": "grafana/grafana",
                 "prometheus": "prometheus/prometheus", "caddy": "caddyserver/caddy", "traefik": "traefik/traefik",
                 "tailscale": "tailscale/tailscale"}
ARCH_TRACKER = "https://security.archlinux.org/issues/all.json"
# Images whose source label is missing or points at a packaging repository
IMAGE_REPOS = {"linuxserver/bazarr": "morpheus65535/bazarr", "linuxserver/sonarr": "Sonarr/Sonarr",
               "linuxserver/radarr": "Radarr/Radarr", "linuxserver/prowlarr": "Prowlarr/Prowlarr",
               "linuxserver/jellyfin": "jellyfin/jellyfin", "grafana/grafana": "grafana/grafana",
               "grafana/grafana-enterprise": "grafana/grafana", "prom/prometheus": "prometheus/prometheus",
               "shlinkio/shlink": "shlinkio/shlink", "immich-app/immich-server": "immich-app/immich",
               "immich-app/immich-machine-learning": "immich-app/immich", "library/caddy": "caddyserver/caddy",
               "library/traefik": "traefik/traefik", "library/nextcloud": "nextcloud/security-advisories"}


# Default "exposed" list: things that face the network or guard root. Names may not be installed.
EXPOSED = """linux-image* linux-generic* linux-virtual* linux linux-lts linux-zen linux-hardened
openssh* dropbear* openssl libssl* libgnutls*
wireguard* openvpn* strongswan* libstrongswan* tailscale cloudflared
nginx* apache2* haproxy* caddy* traefik* varnish* lighttpd* php*-fpm libnghttp2*
docker-ce* docker.io docker containerd* runc podman*
sudo sudo-rs polkitd* libpolkit* polkit libpam* pam gnutls apache php-legacy
bind9* bind unbound* dnsmasq* postfix* exim4* dovecot* samba* vsftpd* proftpd* xrdp*
jellyfin* fail2ban"""


class FeedError(Exception):
    pass


# ---- versions in advisories -------------------------------------------------------
_V = re.compile(r"v?(\d+(?:\.\d+)*)(?:[-_.]?((?:alpha|beta|rc|pre|dev)[\w.]*))?", re.I)
_BOUND = re.compile(r"(<=|>=|<|>|(?<![!=])==?)\s*(v?\d[\w.\-]*)")


def vkey(s: str | None):
    m = _V.match((s or "").strip())
    if not m:
        return None
    nums = tuple(int(x) for x in m[1].split("."))
    pre = tuple(int(x) for x in re.findall(r"\d+", m[2] or ""))
    return (nums + (0,) * (5 - len(nums)))[:5], 0 if m[2] else 1, pre


def affected(version: str | None, ranges: str | None) -> bool:
    """Is a version inside a free-form range such as `>= 3.6.0 and <3.11.3; < 3.5.3`?"""
    v = vkey(version)
    if v is None or not ranges or not ranges.strip():
        return False
    whole = ranges.strip().lower()
    if whole in ("*", "all", "all versions"):
        return True
    if re.fullmatch(r"v?\d[\w.\-]*", whole):  # one exact version, written without `=`
        return vkey(whole) == v
    test = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
            ">=": lambda a, b: a >= b, "=": lambda a, b: a == b}
    groups: list[list] = []
    for op, b in _BOUND.findall(ranges):
        op = "=" if op == "==" else op
        opens = op in (">", ">=", "=")
        # A lower bound starts a new interval, and so does an upper bound after a complete one
        if opens or not groups or groups[-1][-1][0] not in (">", ">="):
            groups.append([])
        groups[-1].append((op, vkey(b)))
    return any(all(b and test[op](v, b) for op, b in g) for g in groups)


def cvss_score(vector: str) -> float:
    try:
        if vector.startswith("CVSS:4"):
            return float(CVSS4(vector).base_score)
        if vector.startswith("CVSS:3"):
            return float(CVSS3(vector).scores()[0])
    except Exception:  # malformed vectors exist in the wild
        pass
    return 0.0


def grade(rating: str | None, score: float, exploited: bool, exposed: bool) -> str | None:
    """Why this counts as critical, or None."""
    rating = (rating or "").lower()
    if exploited:
        return "exploited in the wild"
    if rating == "critical" or score >= 9:
        return "critical"
    if exposed and (rating == "high" or score >= 7):
        return "high, on an exposed system"
    return None


def on_list(names: list[str], patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(n.lower(), p.lower()) for n in names for p in patterns)


def ecosystem(rel: dict | None = None) -> str | None:
    rel = rel or platform.freedesktop_os_release()
    vid = rel.get("VERSION_ID", "")
    if rel.get("ID") == "arch":
        return "Arch"
    if rel.get("ID") == "debian" and vid:
        return f"Debian:{vid.split('.')[0]}"
    if rel.get("ID") == "ubuntu" and vid:
        year, _, month = vid.partition(".")
        return f"Ubuntu:{vid}" + (":LTS" if month == "04" and int(year) % 2 == 0 else "")
    return None


def vercmp(a: str, b: str) -> int:
    """Compare two versions the way pacman does."""
    return int(capture(["vercmp", a, b]))


def source_of(name: str, version: str) -> tuple[str, str]:
    """Source package and version, as used by the security trackers."""
    src, sver = name.split(":")[0], version
    try:
        m = re.search(r"^Source: (\S+)(?: \((\S+)\))?", capture(["apt-cache", "show", f"{name}={version}"]), re.M)
        if m:
            src, sver = m[1], m[2] or version
    except CommandError:
        pass
    return kernel_source(src, sver)


def kernel_source(src: str, ver: str) -> tuple[str, str]:
    """Kernel images are built from helper packages, but fixes are recorded against `linux`."""
    m = re.match(r"^linux-(?:meta|signed)(-.*)?$", src)
    if not m:
        return src, ver
    flavour = m[1] or ""
    if flavour in ("-amd64", "-arm64", "-i386"):  # Debian: 6.12.122+1 is built from 6.12.122-1
        return "linux", re.sub(r"\+(\d+)$", r"-\1", ver)
    return "linux" + flavour, ver


class Security:
    """Feed lookups. Lives as long as the service, so results are cached between checks."""

    def __init__(self, db, transport: httpx.BaseTransport | None = None, ttl: int = 3000):
        self.db, self.ttl = db, ttl
        self.http = httpx.Client(timeout=30, follow_redirects=True, transport=transport,
                                 headers={"User-Agent": "upkeep"})
        self.cache: dict[str, tuple[float, object]] = {}
        self.errors: set[str] = set()
        self.etags: dict[str, tuple[str, object]] = {}

    def _json(self, key: str, ttl: int, fn, what: str):
        hit = self.cache.get(key)
        if hit and time.time() - hit[0] < ttl:
            return hit[1]
        try:
            v = fn()
        except (httpx.HTTPError, ValueError, KeyError) as e:
            self.errors.add(what)
            if hit:  # an old answer is better than none
                return hit[1]
            raise FeedError(f"{what} is unavailable") from e
        self.cache[key] = (time.time(), v)
        return v

    def _changed(self, url: str, params: dict | None = None):
        """GET that costs nothing when the feed has not changed since last time."""
        old = self.etags.get(url)
        r = self.http.get(url, params=params, headers={"If-None-Match": old[0]} if old else {})
        if r.status_code == 304 and old:
            return old[1]
        if r.status_code == 404:
            return None
        r.raise_for_status()
        body = r.json()
        if r.headers.get("etag"):
            self.etags[url] = (r.headers["etag"], body)
        return body

    def kev(self) -> set[str]:
        def load():
            return {v["cveID"] for v in (self._changed(KEV_URL) or {})["vulnerabilities"]}
        try:
            return self._json("kev", 6 * 3600, load, "CISA exploited list")
        except FeedError:
            return set()

    def osv_ids(self, source: str, version: str, eco: str) -> set[str]:
        """IDs of flaws affecting a version. Only IDs: full kernel records run to hundreds of MB."""
        def load():
            out, token = set(), None
            for _ in range(60):
                q = {"package": {"name": source, "ecosystem": eco}, "version": version}
                r = self.http.post("https://api.osv.dev/v1/querybatch",
                                   json={"queries": [q | ({"page_token": token} if token else {})]})
                r.raise_for_status()
                body = r.json()["results"][0]
                out |= {v["id"] for v in body.get("vulns") or []}
                token = body.get("next_page_token")
                if not token:
                    return out
            raise ValueError("too many pages")  # a partial list would give wrong differences
        # Kernel lists are long and slow to fetch, and any security release counts anyway
        days = 7 if source.startswith("linux") else 0.25
        return self._json(f"osv {eco} {source} {version}", int(days * 86400), load, "OSV.dev")

    def osv_severity(self, vid: str) -> tuple[str | None, float]:
        def load():
            r = self.http.get(f"https://api.osv.dev/v1/vulns/{vid}")
            r.raise_for_status()
            sev = r.json().get("severity") or []
            return (next((s["score"] for s in sev if s["type"] == "Ubuntu"), None),
                    max((cvss_score(s["score"]) for s in sev if s["type"].startswith("CVSS")), default=0.0))
        return self._json(f"sev {vid}", 6 * 3600, load, "OSV.dev")

    def advisories(self, repo: str) -> list[dict]:
        def load():
            # Newest first, 100 a page. Projects such as Nextcloud have more than one page
            url = f"https://api.github.com/repos/{repo}/security-advisories"
            old = self.etags.get(url)
            r = self.http.get(url, params={"state": "published", "per_page": 100},
                              headers={"If-None-Match": old[0]} if old else {})
            if r.status_code == 304 and old:
                return old[1]
            if r.status_code == 404:
                return []
            r.raise_for_status()
            out, etag = list(r.json()), r.headers.get("etag")
            for _ in range(9):
                more = re.search(r'<([^>]+)>;\s*rel="next"', r.headers.get("link", ""))
                if not more or not more[1].startswith("https://api.github.com/"):
                    break
                r = self.http.get(more[1])
                r.raise_for_status()
                out += r.json()
            if etag:
                self.etags[url] = (etag, out)
            return out
        return self._json(f"gh {repo}", self.ttl, load, "GitHub advisories")

    def repo_findings(self, repo: str, old: str, new: str | None, exposed: bool) -> list[dict]:
        """Serious advisories that affect `old`. With `new`, only those that `new` fixes."""
        kev, out = self.kev(), []
        for a in self.advisories(repo):
            ranges = [v.get("vulnerable_version_range") for v in a.get("vulnerabilities") or []]
            if not any(affected(old, r) for r in ranges):
                continue
            if new is not None and (vkey(new) is None or any(affected(new, r) for r in ranges)):
                continue
            score = float((a.get("cvss") or {}).get("score") or 0)
            why = grade(a.get("severity"), score, a.get("cve_id") in kev, exposed)
            if why:
                out.append({"id": a.get("cve_id") or a["ghsa_id"], "why": why, "url": a.get("html_url")})
        return out

    def package_findings(self, name: str, old: str, new: str, eco: str | None, exposed: bool,
                         from_security: bool = False) -> list[dict]:
        if eco == "Arch":
            return self.arch_findings(name, old, new, exposed)
        if name in VENDOR_PACKAGES:
            strip = lambda v: re.sub(r"^\d+:", "", v)
            return self.repo_findings(VENDOR_PACKAGES[name], strip(old), strip(new), exposed)
        if not eco:
            return []
        (src, new_v), (_, old_v) = source_of(name, new), source_of(name, old)
        kernel = src == "linux" or src.startswith("linux-")
        if kernel and not name.startswith(("linux-image", "linux-generic", "linux-virtual")):
            return []  # headers and tools are not the running kernel
        try:
            fixed = self.osv_ids(src, old_v, eco) - self.osv_ids(src, new_v, eco)
        except FeedError:
            if not (kernel and exposed and from_security):
                raise
            fixed = set()
        by_cve = {m[0]: vid for vid in fixed if (m := re.search(r"CVE-\d+-\d+", vid))}
        finding = lambda cve, why: {"id": cve, "why": why, "url": f"https://osv.dev/vulnerability/{by_cve[cve]}"}
        out = [finding(c, "exploited in the wild") for c in sorted(self.kev() & by_cve.keys())]
        if kernel:
            # Every kernel security release fixes many serious flaws, too many to rate one by one
            # Debian also ships fixes in point releases, which do not come from the security archive
            advisory = any(v.startswith(("DSA-", "USN-")) for v in fixed)
            if not out and exposed and (from_security or advisory):
                n = f"{len(by_cve)} fixes" if by_cve else "security release"
                out = [{"id": f"kernel {new_v}", "why": f"{n}, on an exposed system", "url": None}]
            return out[:10]
        rest = sorted(by_cve.keys() - {f["id"] for f in out}, reverse=True)
        with ThreadPoolExecutor(6) as ex:
            for cve, (rating, score) in zip(rest, ex.map(lambda c: self.osv_severity(by_cve[c]), rest)):
                if why := grade(rating, score, False, exposed):
                    out.append(finding(cve, why))
        return out[:10]

    def arch_findings(self, name: str, old: str, new: str, exposed: bool) -> list[dict]:
        groups = self._json("arch", self.ttl, lambda: self._changed(ARCH_TRACKER) or [], "Arch security tracker")
        out, kev = [], self.kev()
        for g in groups:
            if name not in g["packages"] or g["status"] != "Fixed" or not g.get("fixed"):
                continue
            if not (vercmp(g["affected"], old) <= 0 and vercmp(old, g["fixed"]) < 0 <= vercmp(new, g["fixed"])):
                continue
            hit = [c for c in g["issues"] if c in kev]
            if why := grade(g.get("severity"), 0, bool(hit), exposed):
                out += [{"id": c, "why": why, "url": f"https://security.archlinux.org/{c}"} for c in hit or g["issues"]]
        if repo := ARCH_PACKAGES.get(name) or VENDOR_PACKAGES.get(name):
            strip = lambda v: re.sub(r"^\d+:|-[\d.]+$", "", v)
            known = {f["id"] for f in out}
            out += [f for f in self.repo_findings(repo, strip(old), strip(new), exposed) if f["id"] not in known]
        return out[:10]

    def mark_packages(self, pkgs: list[dict], watch: list[str]) -> list[dict]:
        """Add `critical` findings to pending packages. Raises FeedError if nothing could be checked."""
        eco = ecosystem()

        def one(p):
            p["critical"] = []
            if p["old"] is None:
                return
            try:
                p["critical"] = self.package_findings(p["name"], p["old"], p["new"], eco,
                                                      on_list([p["name"].split(":")[0]], watch), p["security"])
            except FeedError:
                p["critical_unknown"] = True
        with ThreadPoolExecutor(6) as ex:
            list(ex.map(one, pkgs))
        return pkgs


def image_repo(repo: str, source_label: str | None, override: str | None) -> str | None:
    if override:
        return override
    if repo in IMAGE_REPOS:
        return IMAGE_REPOS[repo]
    m = re.match(r"^(?:https?://|git@)github\.com[/:]([\w.-]+/[\w.-]+?)(?:\.git)?(?:[/#].*)?$", source_label or "")
    return m[1] if m else None
