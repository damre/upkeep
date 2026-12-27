import json, time
import pytest
from upkeep import engine as em, system
APP = "services:\n  app:\n    image: me/app:1.0.0\n    depends_on: [db]\n  db:\n    image: postgres:16.1\n"

def setup(w, health=("app",)):
    w.release("me/app:1.0.0", "a0"); w.release("postgres:16.1", "p1")
    d = w.project("proj", APP, {"app": ("me/app:1.0.0", w.image("me/app:1.0.0", "a0")), "db": ("postgres:16.1", w.image("postgres:16.1", "p1"))}, health)
    w.add(w.tmp); return d
def job(w, kind, **k):
    j = w.e.enqueue(kind, kind, **k); w.e.run_job(j); print("\n".join(r["line"] for r in w.e.db.all("SELECT line FROM job_log WHERE job_id=?", j)))
    return w.e.db.one("SELECT * FROM jobs WHERE id=?", j)

def test_scheduled_run_updates_within_rules(world):
    w = world; d = setup(w)
    for t, g in (("1.0.1", "a1"), ("1.2.0", "a2"), ("2.0.0", "a3")): w.release("me/app:" + t, g)
    w.release("postgres:17.0", "p17"); w.release("postgres:16.2", "p2")
    assert job(w, "check", packages=False)["status"] == "done"
    assert (d / "compose.yaml").read_text() == APP  # a manual check never installs
    assert job(w, "check", packages=False, auto=True)["status"] == "done"
    assert (d / "compose.yaml").read_text() == APP.replace("1.0.0", "1.2.0").replace("16.1", "16.2")
    ups = [c[-1] for c in w.load()["calls"] if "up" in c]; assert ups == ["db", "app"]
    assert w.e.next_target(w.img("app"), True)["tag"] == "2.0.0" and w.e.next_target(w.img("app")) is None
    assert w.e.next_target(w.img("db"), True) is None  # locked to major 16

def test_failed_update_rolls_back_and_is_not_retried(world):
    w = world; d = setup(w); w.release("me/app:1.0.1", "bad"); w.s["broken"] = ["sha256:img-bad"]; w.save()
    j = job(w, "check", packages=False, auto=True)
    assert j["status"] == "failed" and "Rolled back" in j["summary"] and (d / "compose.yaml").read_text() == APP
    assert all(c["Image"] in ("sha256:img-a0", "sha256:img-p1") and c["State"]["Running"] for c in w.load()["containers"])
    n = len([c for c in w.s["calls"] if "up" in c]); assert job(w, "check", packages=False, auto=True)["status"] == "done"
    assert len([c for c in w.load()["calls"] if "up" in c]) == n

def test_moved_tag_updates_and_rolls_back(world):
    w = world; txt = "services:\n  x:\n    image: me/x:latest\n"
    d = w.project("p", txt, {"x": ("me/x:latest", w.image("me/x:latest", "o", "1.0.0"))}); w.add(d)
    w.release("me/x:latest", "n", "1.1.0"); w.s["broken"] = ["sha256:img-n"]; w.save()
    assert job(w, "check", packages=False, auto=True)["status"] == "failed"
    s = w.load(); assert s["containers"][0]["Image"] == "sha256:img-o" == s["tags"]["me/x:latest"]
    w.s["broken"] = []; w.save(); assert job(w, "upgrade")["status"] == "done"
    assert w.load()["containers"][0]["Image"] == "sha256:img-n" and (d / "compose.yaml").read_text() == txt

def test_multi_file_project_uses_live_files(world):
    w = world; fs = {"compose.yaml": "services:\n  a:\n    image: me/a:1.0.0\n", "compose.turn.yaml": "services:\n  a:\n    environment: {X: '1'}\n"}
    w.release("me/a:1.0.0", "1"); w.release("me/a:1.0.1", "2")
    d = w.project("m", "", {"a": ("me/a:1.0.0", w.image("me/a:1.0.0", "1"))}, files=fs); w.add(w.tmp)
    assert job(w, "check", packages=False, auto=True)["status"] == "done"
    assert all(str(d / "compose.turn.yaml") in c for c in w.load()["calls"] if "up" in c or "pull" in c)

def test_shared_variable_updates_together(world):
    w = world; t = "services:\n  a:\n    image: me/a:${V}\n  b:\n    image: me/b:${V}\n"
    for r in "ab": w.release(f"me/{r}:1.0.0", r + "0"); w.release(f"me/{r}:1.0.1", r + "1")
    d = w.project("s", t, {r: (f"me/{r}:1.0.0", w.image(f"me/{r}:1.0.0", r + "0")) for r in "ab"}, env="V=1.0.0\n"); w.add(d)
    job(w, "check", packages=False)
    j = job(w, "upgrade", ids=[w.img("a")["id"]]); assert j["status"] == "failed" and "also change b" in j["summary"]
    assert (d / ".env").read_text() == "V=1.0.0\n"
    assert job(w, "upgrade")["status"] == "done" and (d / ".env").read_text() == "V=1.0.1\n"

def test_stopped_and_built_are_left_alone(world):
    w = world; d = setup(w); w.release("me/app:1.0.1", "a1")
    for c in w.s["containers"]: c["State"] = {"Running": False}
    w.save(); assert job(w, "check", packages=False, auto=True)["status"] == "done" and (d / "compose.yaml").read_text() == APP

def test_switches_locks_and_age(world):
    w = world; d = setup(w); w.release("me/app:1.0.1", "a1"); w.e.db.set("auto_containers", False)
    job(w, "check", packages=False, auto=True); assert (d / "compose.yaml").read_text() == APP
    w.e.db.set("auto_containers", True); w.e.db.set("min_age", 3)
    job(w, "check", packages=False, auto=True); assert (d / "compose.yaml").read_text() == APP
    w.e.db.update("projects", 1, min_age=0, lock="full"); job(w, "check", packages=False, auto=True); assert (d / "compose.yaml").read_text() == APP
    w.e.db.update("projects", 1, lock=None); job(w, "check", packages=False, auto=True); assert "1.0.1" in (d / "compose.yaml").read_text()

def test_critical_overrides_rules_but_not_locks(world):
    w = world; d = setup(w)
    for t, g in (("1.0.1", "a1"), ("1.0.2", "a2"), ("1.1.0", "a3"), ("2.0.0", "a4")): w.release("me/app:" + t, g)
    w.e.db.set("rule", "notify"); w.e.db.set("auto_containers", False); w.e.db.set("min_age", 30)
    w.e.db.run("UPDATE images SET advisory_repo='me/app'")
    fixed = {"in": "1.0.2"}
    F = [{"id": "CVE-1", "why": "critical", "url": None}]; from upkeep.security import vkey
    w.e.security.repo_findings = lambda repo, old, new, ex: F if repo == "me/app" and vkey(old) < vkey(fixed["in"]) and (new is None or vkey(new) >= vkey(fixed["in"])) else []
    w.e.check_system = lambda log, quick=False: {"packages": []}
    job(w, "check", packages=False); w.e.db.run("UPDATE images SET advisory_repo='me/app' WHERE service='app'")
    fixed["in"] = "2.0.0"; j = job(w, "critical", auto=True)
    assert (d / "compose.yaml").read_text() == APP and "major version or locked" in w.sent[-1]
    n = len(w.sent); job(w, "critical", auto=True); assert len(w.sent) == n  # told once
    fixed["in"] = "1.0.2"; assert job(w, "critical", auto=True)["status"] == "done"
    assert "me/app:1.0.2" in (d / "compose.yaml").read_text()  # smallest version with the fix
    assert job(w, "critical", auto=True) is None  # quiet, leaves no history

def test_quick_sync_and_unvisited_registry(world):
    w = world; setup(w); w.e.check_system = lambda log, quick=False: {"packages": []}
    job(w, "check", packages=False); before = len(w.load()["calls"]); w.reg.calls.clear()
    job(w, "critical", auto=True); new = w.load()["calls"][before:]
    assert w.reg.calls == [] and not any("config" in c for c in new) and len(new) == 3  # info, ps, inspect

PK = [{"name": "nginx", "old": "1", "new": "2", "security": True, "reason": "Restarts nginx", "critical": [{"id": "CVE-2", "why": "critical"}]}]
def test_critical_packages(world, monkeypatch):
    w = world; got = []; w.e.check_system = lambda log, quick=False: {"packages": PK}; w.e.read_system = lambda: None
    monkeypatch.setattr(system, "install_critical", lambda n, log: got.append(n)); monkeypatch.setattr(system, "reboot_required", lambda: "Kernel x")
    monkeypatch.setattr(system, "reboot", lambda: pytest.fail("must never reboot"))
    assert job(w, "critical", auto=True)["status"] == "done" and got == [["nginx"]] and "NOT ACTIVE until" in w.sent[-1]
    monkeypatch.setattr(system, "has_needrestart", lambda: False); job(w, "critical", auto=True); assert "needrestart is not installed" in w.sent[-1]; got.pop()
    def boom(n, log): got.append(n); raise system.CommandError("no")
    monkeypatch.setattr(system, "install_critical", boom); job(w, "critical", auto=True); job(w, "critical", auto=True); assert len(got) == 2
    w.e.db.set("auto_critical", False); w.e.db.set("critical_failed", []); job(w, "critical"); assert len(got) == 2

def test_full_upgrade_leaves_containers_alone(world, monkeypatch):
    w = world; setup(w); w.release("me/app:1.0.1", "a1"); job(w, "check", packages=False); assert w.img("app")["targets"]; steps, before = [], w.load()
    for n in ("refresh", "full_upgrade", "reboot"): monkeypatch.setattr(system, n, lambda *a, n=n: steps.append(n))
    w.e.read_system = lambda: None; assert job(w, "full", reboot=False)["status"] == "done"; j = job(w, "full")
    assert steps == ["refresh", "full_upgrade"] * 2 + ["reboot"] and j["status"] == "rebooting" and (w.tmp / "proj/compose.yaml").read_text() == APP
    now = w.load(); new = now.pop("calls")[len(before.pop("calls")):]; assert now == before and not [c for c in new if {"pull", "up", "rm", "prune"} & set(c)]
    monkeypatch.setattr(system, "boot_id", lambda: "new"); w.e.after_start(1, .1)
    assert "all containers are running" in w.e.db.one("SELECT * FROM jobs WHERE id=?", j["id"])["summary"]

def test_schedule_inheritance(world):
    w = world; setup(w); job(w, "check", packages=False); db = w.e.db; now = time.time(); db.set("auto_critical", False)
    db.set("system_last_sched", now); db.set("system_cron", "0 0 1 1 *"); db.set("check_cron", "0 0 1 1 *")
    db.run("UPDATE images SET last_sched=?", now); w.e.tick(now + 120); assert not db.all("SELECT 1 FROM jobs WHERE trigger='schedule'")
    db.update("images", w.img("db")["id"], cron="* * * * *"); w.e.tick(now + 120)
    j = db.one("SELECT * FROM jobs WHERE trigger='schedule'"); p = json.loads(j["params"]); assert p["ids"] == [w.img("db")["id"]] and not p["packages"]

imgs = lambda w: set(w.load()["images"])
def test_replaced_images_are_deleted_at_once(world):
    w = world; setup(w); w.release("me/app:1.0.1", "a1"); w.release("postgres:16.2", "p2")
    w.s["containers"].append({"Id": "other", "Name": "/x", "Image": "sha256:img-p1", "Created": "1", "State": {"Running": False}, "Config": {"Image": "postgres:16.1", "Labels": {}}})
    w.save(); job(w, "check", packages=False)
    assert job(w, "upgrade")["status"] == "done"  # the stopped container still needs postgres 16.1
    assert "sha256:img-a0" not in imgs(w) and {"sha256:img-a1", "sha256:img-p1", "sha256:img-p2"} <= imgs(w)
    assert [o["ref"] for o in w.e.db.get("old_images")] == ["postgres:16.1"]
    w.s["containers"] = [c for c in w.s["containers"] if c["Id"] != "other"]; w.save(); job(w, "check", packages=False)
    assert "sha256:img-p1" not in imgs(w) and w.e.db.get("old_images") == []

def test_cleanup_switch_and_foreign_tags(world):
    w = world; setup(w); w.release("me/app:1.0.1", "a1"); w.e.db.set("prune_images", False); job(w, "check", packages=False); job(w, "upgrade")
    assert "sha256:img-a0" in imgs(w); assert job(w, "cleanup")["status"] == "done" and "sha256:img-a0" not in imgs(w)
    from upkeep import docker
    w.image("me/z:latest", "z"); w.s["tags"]["mine/keep:1"] = "sha256:img-z"; w.save()
    assert docker.drop_image("sha256:img-z", "me/z:latest", set(), print) and "sha256:img-z" in imgs(w)

def test_failed_image_is_deleted_after_rollback(world):
    w = world; setup(w); w.release("me/app:1.0.1", "bad"); w.s["broken"] = ["sha256:img-bad"]; w.save()
    job(w, "check", packages=False, auto=True); assert "sha256:img-bad" not in imgs(w) and "sha256:img-a0" in imgs(w)

def test_low_disk_skips_and_retries(world):
    w = world; d = setup(w); w.release("me/app:1.0.1", "a1"); w.e.db.set("min_free_gb", 1e6)
    for _ in 1, 2: assert job(w, "check", packages=False, auto=True)["status"] == "failed"
    assert (d / "compose.yaml").read_text() == APP and sum("Updates are paused" in s for s in w.sent) == 1
    assert job(w, "full")["status"] == "failed"
    w.e.db.set("min_free_gb", 0); assert job(w, "check", packages=False, auto=True)["status"] == "done" and "1.0.1" in (d / "compose.yaml").read_text()

def test_failed_download_is_retried(world):
    w = world; d = setup(w); w.release("me/app:1.0.1", "a1"); r = w.s["remote"].pop("me/app:1.0.1"); w.save()
    assert job(w, "check", packages=False, auto=True)["status"] == "failed" and (d / "compose.yaml").read_text() == APP
    w.s["remote"]["me/app:1.0.1"] = r; w.s["images"][r] = w.s["images"].get(r) or {"RepoDigests": ["me/app@sha256:a1"], "Config": {}}; w.save()
    assert job(w, "check", packages=False, auto=True)["status"] == "done"

def test_restart_is_held_then_forced(world, monkeypatch):
    w = world; setup(w); job(w, "check", packages=False); did = []; monkeypatch.setattr(system, "reboot", lambda: did.append(1))
    w.blockers = ["restic-backup.service is running"]
    j = job(w, "restart"); assert j["status"] == "held" and not did and "Restart held" in w.sent[-1] and w.e.db.get("held_restart")
    w.e.enqueue("check", "c")  # a held restart blocks nothing
    w.e.db.run("DELETE FROM jobs"); j = job(w, "restart", force=True)
    assert j["status"] == "rebooting" and did and w.e.db.get("held_restart") is None

def test_nothing_starts_during_exclusive_jobs(world):
    w = world; j = w.e.enqueue("full", "f")
    for st in ("queued", "running", "rebooting"):
        w.e.db.update("jobs", j, status=st)
        with pytest.raises(em.Busy): w.e.enqueue("upgrade", "u")
        w.e.tick(time.time() + 1e6); assert len(w.e.db.all("SELECT 1 FROM jobs")) == 1
    w.e.await_reboot(j, 0); assert w.e.db.one("SELECT * FROM jobs")["status"] == "failed"; w.e.enqueue("upgrade", "u")

def test_latest_without_labels_uses_numbered_tags(world):
    w = world; txt = "services:\n  x:\n    image: me/x:latest\n"
    w.release("me/x:1.4.0", "o"); w.release("me/x:latest", "o"); d = w.project("p", txt, {"x": ("me/x:latest", w.image("me/x:latest", "o"))}); w.add(d)
    job(w, "check", packages=False); assert w.img("x")["targets"] == []
    w.release("me/x:1.5.0", "n"); w.release("me/x:latest", "n"); job(w, "check", packages=False)
    t = w.img("x")["targets"][0]; assert (t["level"], t["version"]) == ("minor", "1.5.0")
    w.release("me/x:2.0.0", "m"); w.release("me/x:latest", "m"); w.e.db.set("rule", "nonmajor")
    job(w, "check", packages=False, auto=True); assert w.img("x")["targets"][0]["level"] == "major" and w.load()["containers"][0]["Image"].endswith("img-o")

@pytest.mark.parametrize("rule,moves", [("minor", False), ("nonmajor", True)])
def test_unknown_version_needs_the_right_rule(world, rule, moves):
    w = world; d = w.project("p", "services:\n  x:\n    image: me/x:latest\n", {"x": ("me/x:latest", w.image("me/x:latest", "o"))}); w.add(d)
    w.release("me/x:latest", "n"); w.e.db.set("rule", rule); assert job(w, "check", packages=False, auto=True)["status"] == "done"
    assert w.load()["containers"][0]["Image"].endswith("img-n") is moves

ch = lambda w: [(c["kind"], c["item"], c["before"], c["after"], c["result"]) for c in w.e.db.all("SELECT * FROM changes ORDER BY id")]
def test_container_changes_are_recorded(world):
    w = world; d = setup(w); w.release("me/app:1.0.1", "a1"); job(w, "check", packages=False); assert ch(w) == []
    job(w, "check", packages=False, auto=True)
    assert ch(w) == [("container", "proj/app", "1.0.0", "1.0.1", "updated"), ("image", "me/app:1.0.0", "img-a0"[0:12], None, "deleted")] and str(d) in w.e.db.one("SELECT detail FROM changes")["detail"]
    w.load(); w.release("me/app:1.0.2", "bad"); w.s["broken"] = ["sha256:img-bad"]; w.save(); job(w, "check", packages=False, auto=True)
    assert ("container", "proj/app", "1.0.1", "1.0.2", "rolled back") in ch(w)

def test_package_changes_are_recorded_even_on_failure(world, monkeypatch):
    w = world; st = [{"a": "1", "b": "1", "c": "1"}, {"a": "2", "b": "1", "d": "1"}]; monkeypatch.setattr(system, "installed", lambda: st.pop(0))
    w.e.check_system = lambda log, quick=False: {"packages": []}
    def boom(*a): raise system.CommandError("half way")
    monkeypatch.setattr(system, "install_easy", boom); assert job(w, "easy")["status"] == "failed"
    assert [c[1:] for c in ch(w)] == [("a", "1", "2", "updated"), ("c", "1", None, "removed"), ("d", None, "1", "installed")]

def test_changes_are_kept_longer(world):
    db = world.e.db; ids = [db.run("INSERT INTO jobs(kind,title,trigger,params,status,created,finished) VALUES('x','x','x','{}','done',?,1)", time.time() - days * 86400) for days in (100, 100, 800)]
    for i in ids[1:]: world.e.changed("server", "Restart", job=i)
    world.e.forget_old(); assert [j["id"] for j in db.all("SELECT id FROM jobs")] == [ids[1]]

def test_cleanups_are_listed_with_size(world):
    w = world; setup(w); w.release("me/app:1.0.1", "a1"); w.e.db.set("prune_images", False); job(w, "check", packages=False); job(w, "check", packages=False, auto=True)
    q = lambda: w.e.db.all("SELECT j.kind, c.item, c.detail FROM changes c JOIN jobs j ON j.id=c.job_id WHERE c.kind='image'")
    assert q() == []; job(w, "cleanup"); assert q() == [{"kind": "cleanup", "item": "me/app:1.0.0", "detail": "Freed up to 0 MB"}]
    from upkeep.engine import freed
    assert freed(1_540_000_000) == "Freed up to 1.5 GB" and freed(42_000_000) == "Freed up to 42 MB"
    w.e.remember_old("sha256:img-gone", "me/app:0.9"); job(w, "cleanup"); assert len(q()) == 1

def test_arch_critical_packages_only_send_a_message(world, monkeypatch):
    w = world; monkeypatch.setattr(system, "ARCH", True); monkeypatch.setattr(system, "install_critical", lambda *a: 1 / 0)
    st = {"packages": [{"name": "php", "new": "8", "critical": [{"id": "CVE-1"}]}]}; w.e.job = None
    news, bad = w.e.apply_critical(print, st); assert "Needs the full upgrade" in news[0] and not bad and w.e.apply_critical(print, st) == ([], [])

def test_pause_checks_but_changes_nothing(world, monkeypatch):
    from upkeep.engine import Paused
    w = world; setup(w); w.release("me/app:1.0.1", "a1"); job(w, "check", packages=False); w.e.db.set("paused", True); start = w.load()
    installs = []; monkeypatch.setattr(system, "install_easy", lambda *a: installs.append(1) or []); monkeypatch.setattr(system, "install_critical", lambda *a: installs.append(1))
    w.e.check_system = lambda log, quick=False: {"packages": [{"name": "openssl", "new": "2", "critical": [{"id": "CVE-9"}]}]}
    assert job(w, "check", auto=True)["status"] == "done" and w.img("app")["targets"][0]["tag"] == "1.0.1"
    monkeypatch.setattr(system, "reboot", lambda: installs.append(1)); w.sent.clear(); w.e.db.set("auto_critical", True); w.e.sync = lambda *a, **k: None
    w.e.assess_image = lambda i: {"findings": []}; job(w, "critical", auto=True); assert "Not installed because Upkeep is paused" in w.sent[-1]
    n = len(w.sent); job(w, "critical", auto=True); assert len(w.sent) == n  # said once
    for k in ("upgrade", "easy", "full", "restart", "cleanup"):
        with pytest.raises(Paused): w.e.enqueue(k, k)
    w.e.db.set("paused", False); ids = [w.e.enqueue(k, k) for k in ("upgrade", "easy", "cleanup", "restart")]; w.e.db.set("paused", True)  # queued before the pause
    for j in ids: w.e.run_job(j)
    st = [w.e.db.one("SELECT status,summary FROM jobs WHERE id=?", j) for j in ids]; assert all(x["status"] == "failed" and "paused" in x["summary"] for x in st), st
    now = w.load(); new = now.pop("calls")[len(start.pop("calls")):]; assert not installs and now == start
    assert new and not [c for c in new if {"pull", "up", "rm", "prune", "restart", "stop"} & set(c)], new

def test_resume_updates_on_next_run(world):
    w = world; setup(w); w.release("me/app:1.0.1", "a1"); w.e.db.set("paused", True); job(w, "check", packages=False, auto=True); assert w.img("app")["targets"]
    w.e.db.set("paused", False); job(w, "check", packages=False, auto=True); assert not w.img("app")["targets"]

def test_scheduled_full_upgrade(world, monkeypatch):
    w = world; e, db = w.e, w.e.db; steps = []; db.set("critical_cron", "0 0 1 1 *"); db.set("check_cron", "0 0 1 1 *"); why = [None]; vers = [{"a": "1"}]
    for n in ("refresh", "reboot"): monkeypatch.setattr(system, n, lambda *a, n=n: steps.append(n))
    monkeypatch.setattr(system, "full_upgrade", lambda removals, snaps, log, unused=None: steps.append(("up", removals)))
    monkeypatch.setattr(system, "installed", lambda: vers.pop(0) if len(vers) > 1 else vers[0]); monkeypatch.setattr(system, "stale_services", lambda: []); monkeypatch.setattr(system, "has_needrestart", lambda: True)
    monkeypatch.setattr(system, "reboot_required", lambda: why[0]); e.read_system = lambda: None; monkeypatch.setattr(system, "ARCH", False)
    sun = time.mktime((2026, 12, 27, 3, 0, 0, 0, 0, -1)); q = lambda: db.all("SELECT * FROM jobs WHERE kind='full' AND trigger='schedule'")
    def pass_time(late=10): e.full_seen = None; e.tick(sun - 60); e.tick(sun + late)
    pass_time(); assert not q()  # off by default
    db.set("auto_full", True); e.tick(sun + 7200); assert not q()  # switching it on does not catch up
    pass_time(late=2 * 86400); assert not q() and "skipped" in w.sent[-1]
    e.full_seen = None; e.tick(sun + 600); assert not q()  # Upkeep was not running at 03:00
    db.set("paused", True); pass_time(); assert not q() and "paused" in w.sent[-1]; db.set("paused", False)
    pass_time(); j = q()[0]; w.sent.clear(); e.run_job(j["id"]); assert steps == ["refresh", ("up", [])] and not w.sent and "No restart needed" in q()[0]["summary"]
    e.tick(sun + 40); assert len(q()) == 1
    vers[:] = [{"a": "1"}, {"a": "2"}]; e.run_job(e.enqueue("full", "f", auto=True)); assert "1 package changed. No restart needed" in w.sent[-1] and "reboot" not in steps
    n, real = [0], system.restart_blockers; e.clear_poll = .01  # a backup that ends after a while, once before the upgrade and once before the restart
    def backup(s): n[0] += 1; return ["restic is running"] if n[0] in (1, 2, 4, 5) else []
    monkeypatch.setattr(system, "restart_blockers", backup); why[0] = "Kernel 8"; steps.clear(); i = e.enqueue("full", "f", auto=True); e.run_job(i); monkeypatch.setattr(system, "restart_blockers", real); why[0] = None
    assert steps == ["refresh", ("up", []), "reboot"] and n[0] == 7 and len(db.all("SELECT 1 FROM job_log WHERE job_id=? AND line LIKE 'Waiting because%'", i)) == 2; db.update("jobs", i, status="done")
    e.clear_wait = 0; w.blockers = ["restic is running"]; steps.clear(); e.run_job(e.enqueue("full", "f", auto=True)); assert steps == [] and "restic" in w.sent[-1]; w.blockers = []
    monkeypatch.setattr(system, "ARCH", True); pass_time(); assert len(q()) == 1 and "Arch news" in w.sent[-1]; monkeypatch.setattr(system, "ARCH", False)
    why[0] = "Kernel 9"; i = e.enqueue("full", "f", auto=True); e.run_job(i); x = db.one("SELECT * FROM jobs WHERE id=?", i); assert steps[-1] == "reboot" and x["status"] == "rebooting" and "Kernel 9" in w.sent[-1]

def test_restart_reasons(world, monkeypatch):
    w = world; r = w.e.restart_reason; m = monkeypatch.setattr; m(system, "ARCH", False); m(system, "reboot_required", lambda: None); m(system, "stale_services", lambda: []); m(system, "has_needrestart", lambda: True)
    assert r(3) is None; m(system, "has_needrestart", lambda: False); assert r(3) and not r(0)
    m(system, "stale_services", lambda: ["ssh"]); assert "old libraries" in r(0); m(system, "stale_services", lambda: []); w.e.db.set("full_always_restart", True); assert r(0)

def test_unapplied_file_edit_is_not_installed(world):
    w = world; w.release("me/x:1.0", "one"); w.release("me/x:2.0", "two"); w.e.db.set("rule", "always")
    d = w.project("p", "services:\n  x:\n    image: me/x:2.0\n", {"x": ("me/x:1.0", w.image("me/x:1.0", "one"))}); w.add(d)
    job(w, "check", packages=False, auto=True); i = w.img("x")
    assert not i["targets"] and "container runs me/x:1.0" in i["error"] and w.load()["containers"][0]["Image"] == "sha256:img-one"
    w.e.db.update("images", i["id"], targets=json.dumps([{"tag": "2.0", "digest": "sha256:two", "level": "patch", "version": None, "first_seen": 0}]))
    assert "Upkeep does not apply your edits" in job(w, "upgrade")["summary"] and w.load()["containers"][0]["Image"] == "sha256:img-one"

def test_failed_version_does_not_block_a_smaller_one(world):
    w = world; w.release("me/x:1.0.0", "a"); w.release("me/x:1.0.1", "b"); w.release("me/x:1.1.0", "bad"); w.s["broken"] = ["sha256:img-bad"]
    d = w.project("p", "services:\n  x:\n    image: me/x:1.0.0\n", {"x": ("me/x:1.0.0", w.image("me/x:1.0.0", "a"))}); w.add(d)
    assert job(w, "check", packages=False, auto=True)["status"] == "failed"
    assert job(w, "check", packages=False, auto=True)["status"] == "done" and "1.0.1" in (d / "compose.yaml").read_text()
    n = len([c for c in w.load()["calls"] if "up" in c]); job(w, "check", packages=False, auto=True)
    assert len([c for c in w.load()["calls"] if "up" in c]) == n and w.img("x")["failed_digest"] == "sha256:bad"  # 1.1.0 is still not retried

def test_critical_check_reports_when_installing_is_off(world, monkeypatch):
    w = world; e = w.e; e.db.set("auto_critical", False); got = []
    monkeypatch.setattr(system, "install_critical", lambda n, log: got.append(n)); monkeypatch.setattr(system, "ARCH", False)
    e.check_system = lambda log, quick=False: {"packages": [{"name": "openssl", "new": "2", "critical": [{"id": "CVE-9"}]}]}; e.read_system = lambda: None
    job(w, "critical", auto=True); assert not got and "automatic installation is off" in w.sent[-1]
    e.db.set("critical_last_sched", time.time() - 86400); e.tick(); assert e.db.one("SELECT 1 FROM jobs WHERE kind='critical' AND trigger='schedule'")
