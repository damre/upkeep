import pytest
from upkeep.versions import *

def test_refs():
    r = parse_ref("postgres:16-alpine"); assert (r.host, r.repo, r.tag) == ("docker.io", "library/postgres", "16-alpine")
    r = parse_ref("localhost:5000/a/b@sha256:x"); assert (r.host, r.repo, r.tag, r.digest) == ("localhost:5000", "a/b", None, "sha256:x")
    assert parse_ref("ghcr.io/a/b").tag == "latest"
    assert parse_ref("a/b:1@sha256:x").with_("2", "sha256:y") == "a/b:2@sha256:y"

def test_newer_tags_compares_only_like_with_like():
    tags = ["16-alpine", "17-alpine", "18", "16.4-alpine", "20201111-alpine", "18rc1-alpine", "18-alpine3.22"]
    assert newer_tags("16-alpine", tags) == {"major": "17-alpine"}
    t = ["11.1.3", "11.1.9", "11.6.0", "12.0.1", "11.1.10-ubuntu", "12.1.0-rc1", "11.1.10"]
    assert newer_tags("11.1.3", t) == {"patch": "11.1.10", "minor": "11.6.0", "major": "12.0.1"}
    assert newer_tags("1.2.3-ls9", ["1.2.3-ls10", "1.2.4-ls1"]) == {"rebuild": "1.2.3-ls10", "patch": "1.2.4-ls1"}
    assert newer_tags("latest", ["1.0"]) == {}
    assert newer_tags("1.0.0", ["1.0.1", "1.0.2"], r"1$") == {"patch": "1.0.1"}

@pytest.mark.parametrize("tag,a,b,want", [("16", None, None, "minor"), ("v4", None, None, "minor"), ("2.11-alpine", None, None, "patch"),
    ("1.2.3", None, None, "rebuild"), ("latest", "1.2.3", "1.3.0", "minor"), ("latest", "1.2.3", "2.0.0", "major"),
    ("latest", "24.04", "24.04", "unknown"), ("latest", None, "1.2", "unknown"), ("latest", "2.0.0", "1.9.0", "unknown")])
def test_moved_tag(tag, a, b, want): assert moved_tag_level(tag, a, b) == want

def T(*levels): return [{"level": l, "tag": l, "first_seen": 0} for l in levels]
def test_pick_rules_and_locks():
    t = T("patch", "minor", "major")
    assert pick(t, RULES["notify"], "none") is None
    assert pick(t, RULES["patch"], "none")["tag"] == "patch"
    assert pick(t, RULES["always"], "none")["tag"] == "major"
    assert pick(t, RULES["always"], "major")["tag"] == "minor"
    assert pick(t, RULES["always"], "full") is None
    assert pick(T("unknown"), RULES["minor"], "none") is None
    assert pick(T("unknown"), RULES["always"], "major") is None
    assert pick(t, 4, "none", now=86400, min_age_days=2) is None

def test_default_locks():
    d = lambda r: default_lock(parse_ref(r))
    assert d("postgres:16") == d("ghcr.io/immich-app/postgres:19-x") == d("valkey/valkey:9") == "major"
    assert d("a/b:1@sha256:x") == "full" and d("getmeili/meilisearch:v1.53") == "minor"
    assert d("prometheuscommunity/postgres-exporter:v1") is None and d("grafana/grafana:1") is None
