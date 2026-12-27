import httpx, pytest
from upkeep import registry as reg
from upkeep.versions import parse_ref

def make(handler, monkeypatch):
    monkeypatch.setattr(reg.time, "sleep", lambda s: None)
    return reg.Registry(httpx.MockTransport(handler))

def test_login_paging_and_burst_limit(monkeypatch):
    hits = []
    def h(q):
        u = str(q.url); hits.append(u)
        if "auth.example" in u: return httpx.Response(200, json={"token": "T"})
        if q.headers.get("authorization") != "Bearer T":
            return httpx.Response(401, headers={"www-authenticate": 'Bearer realm="https://auth.example/token",service="s"'})
        if "last=b" in u:
            return httpx.Response(429) if hits.count(u) == 1 else httpx.Response(200, json={"tags": ["c"]})
        return httpx.Response(200, json={"tags": ["a", "b"]}, headers={"link": '</v2/x/y/tags/list?last=b&n=2>; rel="next"'})
    r = make(h, monkeypatch); ref = parse_ref("ghcr.io/x/y:1")
    assert r.tags(ref, []) == ["a", "b", "c"]
    n = len(hits); r.tags(ref, []); assert len(hits) == n

@pytest.mark.parametrize("code,text", [(404, "not found"), (403, "private"), (429, "rate limit"), (500, "HTTP 500")])
def test_errors(code, text, monkeypatch):
    r = make(lambda q: httpx.Response(code, headers={"retry-after": "3600"}), monkeypatch)
    with pytest.raises(reg.RegistryError, match=text): r.digest(parse_ref("ghcr.io/x/y:1"), "1", [])
