import os, pytest
from upkeep import composefile as cf

def mk(tmp, text, env=""):
    f, e = tmp / "compose.yaml", tmp / ".env"; f.write_text(text); e.write_text(env); return [str(f)], [str(e)]

def test_edit_keeps_everything_else(tmp_path):
    src = '# top\nservices:\n  web:   # note\n    image: "nginx:1.2.3"   # keep\n    ports: ["80:80"]\n  b: {image: nginx:1.2.3}\n'
    f, e = mk(tmp_path, src); os.chmod(f[0], 0o640)
    assert cf.set_image(f, e, "web", "nginx:1.2.4") == f[0]
    assert open(f[0]).read() == src.replace('"nginx:1.2.3"', '"nginx:1.2.4"')
    assert os.stat(f[0]).st_mode & 0o777 == 0o640
    cf.set_image(f, e, "b", "nginx:1.3.0"); assert "b: {image: nginx:1.3.0}" in open(f[0]).read()

@pytest.mark.parametrize("raw,env,new,want_file,want", [
    ("x/y:${V:-v1.2.3}", "", "x/y:v1.2.4", "compose.yaml", "x/y:${V:-v1.2.4}"),
    ("x/y:${V:-release}", "A=1\nV=v1.2.3\nB=v1.2.3\n", "x/y:v1.3.0", ".env", "A=1\nV=v1.3.0\nB=v1.2.3\n"),
    ("x/y:v${V}", 'V="1.2.3"\n', "x/y:v1.3.0", ".env", 'V="1.3.0"\n'),
    ("${IMG:-x/y:1.0.0@sha256:aa}", "", "x/y:1.0.1@sha256:bb", "compose.yaml", "${IMG:-x/y:1.0.1@sha256:bb}")])
def test_variables(tmp_path, raw, env, new, want_file, want):
    f, e = mk(tmp_path, f"services:\n  a:\n    image: {raw}\n", env)
    assert cf.set_image(f, e, "a", new).endswith(want_file)
    assert want in (tmp_path / want_file).read_text()
    assert cf.interpolate(cf.locate(f, "a")[3], cf.read_env(e)) == new
    assert cf.set_image(f, e, "a", new) is None

def test_override_wins_and_anchor_refused(tmp_path):
    a, b = tmp_path / "a.yml", tmp_path / "b.yml"
    a.write_text("x: &d\n  image: q:1.0.0\nservices:\n  s:\n    image: q:1.0.0\n  t:\n    <<: *d\n"); b.write_text("services:\n  s:\n    image: q:1.1.0\n")
    assert cf.set_image([str(a), str(b)], [], "s", "q:1.2.0") == str(b)
    with pytest.raises(cf.ComposeError): cf.set_image([str(a)], [], "t", "q:1.2.0")

def test_crlf_and_restore(tmp_path):
    f = tmp_path / "compose.yaml"; raw = b"services:\r\n  a:\r\n    image: q:1.0.0\r\n"; f.write_bytes(raw)
    saved = cf.backup([str(f)], tmp_path / "bk"); cf.set_image([str(f)], [], "a", "q:1.0.1")
    assert f.read_bytes() == raw.replace(b"1.0.0", b"1.0.1"); cf.restore(saved); assert f.read_bytes() == raw

def test_scan(tmp_path):
    for p in ("a", "a/b", ".hid", "node_modules", "a/b/c/d"): (tmp_path / p).mkdir(parents=True, exist_ok=True); (tmp_path / p / "compose.yml").touch()
    (tmp_path / "a/compose.override.yml").touch()
    assert [len(x) for x in cf.scan(tmp_path, 2)] == [2, 1]
