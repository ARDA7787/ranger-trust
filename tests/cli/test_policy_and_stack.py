"""Policy-as-code and local-stack commands, with fake ranger/stack modules.

The compiler, Ranger client and stack belong to other areas, and the CLI imports
them lazily, so tests install small fakes in ``sys.modules``.
"""

import sys
import types
from types import SimpleNamespace

import pytest

from warpy.cli import stack_commands
from warpy.core.bundle import PolicyBundle

ACTIVE = PolicyBundle(tenant="acme", version="v1")


@pytest.fixture
def fake_ranger(monkeypatch):
    """Fake warpy.ranger.compiler and warpy.ranger.admin; records what was called."""
    calls = SimpleNamespace(drift_result=[], diffed=[])

    compiler = types.ModuleType("warpy.ranger.compiler")
    compiler.load_governance = lambda path: {"tenant": "acme", "path": str(path)}
    compiler.compile_bundle = lambda gov, version=None: PolicyBundle(tenant=gov["tenant"], version=version or "v2")

    def diff_bundles(old, new):
        calls.diffed.append((old.version if old else None, new.version))
        return [] if old and old.version == new.version else ["+ purpose claim-review@3", "~ tool claims/get_claim: risk low -> high"]

    compiler.diff_bundles = diff_bundles

    admin = types.ModuleType("warpy.ranger.admin")

    class RangerAdminError(RuntimeError):
        pass

    class RangerAdmin:
        def __init__(self, url, username, password, *, trino_service):
            assert trino_service == "trino"
            calls.login = (url, username, password)

        def drift(self, bundle):
            if calls.drift_result == "error":
                raise RangerAdminError("401 Unauthorized")
            return calls.drift_result

        def close(self):
            pass

    admin.RangerAdmin, admin.RangerAdminError = RangerAdmin, RangerAdminError
    monkeypatch.setitem(sys.modules, "warpy.ranger.compiler", compiler)
    monkeypatch.setitem(sys.modules, "warpy.ranger.admin", admin)
    return calls


def test_plan_diffs_against_active_bundle(fake, fake_ranger, run_cli, tmp_path):
    gov = tmp_path / "governance.yaml"
    gov.write_text("tenant: acme\n")
    fake.respond("GET", "/v1/policy-bundles/acme/active", ACTIVE.model_dump(mode="json"))
    result = run_cli("plan", str(gov))
    assert result.exit_code == 0, result.output
    assert "plan for tenant acme: v1 -> v2" in result.stdout
    assert "+ purpose claim-review@3" in result.stdout and "2 change(s)" in result.stdout
    assert not any(r.method == "POST" for r in fake.requests)  # plan never writes


def test_plan_with_no_active_bundle(fake, fake_ranger, run_cli, tmp_path):
    gov = tmp_path / "governance.yaml"
    gov.write_text("tenant: acme\n")
    result = run_cli("plan", str(gov))  # fake returns 404 for the active bundle
    assert result.exit_code == 0, result.output
    assert "(no active bundle) -> v2" in result.stdout
    assert fake_ranger.diffed == [(None, "v2")]


def test_plan_missing_file_is_an_error(fake, fake_ranger, run_cli, tmp_path):
    result = run_cli("plan", str(tmp_path / "nope.yaml"))
    assert result.exit_code == 1 and "does not exist" in result.stderr


def test_apply_proposes_with_author_token(fake, fake_ranger, run_cli, tmp_path):
    gov = tmp_path / "governance.yaml"
    gov.write_text("tenant: acme\n")
    fake.respond("POST", "/v1/policy-bundles", {"version": "v7", "status": "proposed", "author": "alice"})
    result = run_cli("apply", str(gov), "--version", "v7")
    assert result.exit_code == 0, result.output
    request = fake.last("POST", "/v1/policy-bundles")
    assert request.headers["authorization"] == "Bearer dev-author"
    assert request.body["bundle"]["version"] == "v7"
    assert "approve v7" in result.stdout


@pytest.fixture
def publication(monkeypatch):
    calls = []
    stack_module = types.ModuleType("warpy.stack")

    def publish_bundle(control_url, token, bundle, *, mode):
        calls.append((control_url, token, bundle.tenant, bundle.version, mode))
        return {"status": "active", "version": bundle.version}

    stack_module.publish_bundle = publish_bundle
    monkeypatch.setitem(sys.modules, "warpy.stack", stack_module)
    return calls


def test_approve_bundles_and_rollback(fake, publication, run_cli):
    fake.respond("GET", "/v1/policy-bundles/acme/v7/bundle", ACTIVE.model_copy(update={"version": "v7"}).model_dump(mode="json"))
    fake.respond("GET", "/v1/policy-bundles/acme/v1/bundle", ACTIVE.model_dump(mode="json"))
    fake.respond("GET", "/v1/policy-bundles/acme", [
        {"version": "v1", "status": "superseded", "author": "alice", "approver": "bob", "proposed_at": 1.0, "approved_at": 2.0, "activated_at": 2.0},
        {"version": "v7", "status": "active", "author": "alice", "approver": "bob", "proposed_at": 3.0, "approved_at": 4.0, "activated_at": 4.0},
    ])
    assert run_cli("approve", "v7").exit_code == 0
    assert fake.last("GET", "/v1/policy-bundles/acme/v7/bundle").headers["authorization"] == "Bearer dev-approver"
    result = run_cli("bundles")
    assert result.exit_code == 0 and "superseded" in result.stdout and "bob" in result.stdout
    assert run_cli("rollback", "v1").exit_code == 0
    assert [call[1:] for call in publication] == [
        ("dev-approver", "acme", "v7", "approve"),
        ("dev-approver", "acme", "v1", "rollback"),
    ]


def test_approve_propagates_control_refusal(fake, publication, run_cli):
    fake.respond("GET", "/v1/policy-bundles/acme/v7/bundle", {"detail": "permission denied"}, status=403)
    result = run_cli("--token", "dev-author", "approve", "v7")
    assert result.exit_code == 1 and "permission denied" in result.stderr
    assert publication == []


def test_ranger_sync_publishes_active_bundle(fake, publication, run_cli):
    fake.respond("GET", "/v1/policy-bundles/acme/active", ACTIVE.model_dump(mode="json"))
    fake.respond("GET", "/v1/policy-bundles/acme/v1/bundle", ACTIVE.model_dump(mode="json"))
    result = run_cli("ranger", "sync")
    assert result.exit_code == 0, result.output
    assert publication[0][1:] == ("dev-approver", "acme", "v1", "sync")
    assert "republished and verified bundle v1" in result.stdout


def test_ranger_sync_can_resume_paused_revision(fake, publication, run_cli):
    fake.respond("GET", "/v1/policy-bundles/acme", [{"version": "v1", "status": "paused", "activated_at": 1}])
    fake.respond("GET", "/v1/policy-bundles/acme/v1/bundle", ACTIVE.model_dump(mode="json"))
    result = run_cli("ranger", "sync")
    assert result.exit_code == 0, result.output
    assert publication[0][1:] == ("dev-approver", "acme", "v1", "sync")


def test_ranger_drift_exit_codes(fake, fake_ranger, run_cli):
    fake.respond("GET", "/v1/policy-bundles/acme/active", ACTIVE.model_dump(mode="json"))
    assert run_cli("ranger", "drift").exit_code == 0
    fake_ranger.drift_result = ["policy warpy-acme-1 missing in agent-tools"]
    result = run_cli("ranger", "drift")
    assert result.exit_code == 1 and "missing in agent-tools" in result.stdout
    fake_ranger.drift_result = "error"
    result = run_cli("ranger", "drift")
    assert result.exit_code == 1 and "401 Unauthorized" in result.stderr


def test_ranger_sync_needs_a_publishable_bundle(fake, run_cli):
    fake.respond("GET", "/v1/policy-bundles/acme", [])
    result = run_cli("ranger", "sync")
    assert result.exit_code == 1 and "no active or paused bundle" in result.stderr


# ----- stack -----


class FakeStack:
    def __init__(self, base_dir, ports):
        self.base_dir, self.ports, self.stopped = base_dir, ports, False
        self.urls = {"control": "http://127.0.0.1:8700", "gateway": "http://127.0.0.1:8701"}
        self.tokens = {"viewer": "dev-viewer", "author": "dev-author"}

    def stop(self):
        self.stopped = True


@pytest.fixture
def fake_stack(monkeypatch):
    started = []
    stack_module = types.ModuleType("warpy.stack")

    def start_stack(base_dir, ports=None):
        started.append(FakeStack(base_dir, ports))
        return started[-1]

    stack_module.start_stack = start_stack
    stack_module.DEFAULT_PORTS = {"control": 8700, "gateway": 8701, "mcp": 8702, "data": 8703, "business": 8704}
    monkeypatch.setitem(sys.modules, "warpy.stack", stack_module)
    return started


def test_parse_ports(fake_stack):
    from warpy.stack import DEFAULT_PORTS

    assert stack_commands.parse_ports("free") is None
    assert stack_commands.parse_ports("default") == DEFAULT_PORTS
    overridden = stack_commands.parse_ports("control=9700, gateway=9701")
    assert overridden == {**DEFAULT_PORTS, "control": 9700, "gateway": 9701}


def test_up_prints_urls_and_tokens_and_stops_on_ctrl_c(fake_stack, run_cli, tmp_path, monkeypatch):
    def interrupt(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(stack_commands, "time", SimpleNamespace(sleep=interrupt))
    result = run_cli("up", "--dir", str(tmp_path / "state"), "--ports", "control=9700")
    assert result.exit_code == 0, result.output
    assert "http://127.0.0.1:8700" in result.stdout and "dev-author" in result.stdout
    from warpy.stack import DEFAULT_PORTS

    assert fake_stack[0].ports == {**DEFAULT_PORTS, "control": 9700} and fake_stack[0].stopped


def test_up_rejects_bad_ports(fake_stack, run_cli):
    result = run_cli("up", "--ports", "control:9700")
    assert result.exit_code == 1 and "bad --ports entry" in result.stderr
    assert fake_stack == []


def test_demo_runs_and_always_stops_the_stack(fake_stack, run_cli, monkeypatch):
    demo_module = types.ModuleType("warpy.reference.claims.demo")
    seen = []
    steps = []
    demo_module.run_demo = lambda stack: seen.append(stack) or steps
    demo_module.demo_failures = lambda steps: steps
    monkeypatch.setitem(sys.modules, "warpy.reference.claims.demo", demo_module)
    result = run_cli("demo")
    assert result.exit_code == 0, result.output
    assert seen == [fake_stack[0]] and fake_stack[0].stopped

    steps.append("withdraw.queued succeeded after revocation")
    result = run_cli("demo")
    assert result.exit_code == 1 and steps[0] in result.stderr
    assert fake_stack[-1].stopped


def test_acceptance_wraps_reference_suite(run_cli, tmp_path, monkeypatch):
    commands = []
    monkeypatch.setattr(
        stack_commands.subprocess, "run",
        lambda command, **kwargs: commands.append(command) or SimpleNamespace(returncode=3),
    )
    monkeypatch.chdir(tmp_path)
    assert run_cli("test", "acceptance").exit_code == 1
    (tmp_path / "tests/reference").mkdir(parents=True)
    result = run_cli("test", "acceptance", "-k", "revoke")
    assert result.exit_code == 3
    assert commands[0][1:] == ["-m", "pytest", "tests/reference", "-m", "acceptance", "-k", "revoke"]
