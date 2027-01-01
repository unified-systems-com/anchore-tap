"""Withdrawal by not_running and target_not_returned, end to end against a canned instance (req-anchore-withdrawal).

The instance and its helpers are the collector run tests'. A run is given its reconcile authority and
budget the way core gives them: through the context, from the run's own stamp.
"""

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration
from tap_cares.run_context import CollectionContext

import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
from tap_plugin.anchore.client import ReadOnlyClient
from tap_plugin.anchore.collectors.anchore_collector import (
    collector as collector_module,
)
from tap_plugin.anchore.collectors.anchore_collector import store
from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector
from tap_plugin.anchore.models.finding import AnchoreFinding
from tap_plugin.anchore.models.scan_run import AnchoreScanRun
from tap_plugin.anchore.tests import runconfig
from tap_plugin.anchore.tests.fakes import response
from tap_plugin.anchore.tests.test_anchore_credential import data, write
from tap_plugin.anchore.tests.test_collector_limits import ticking
from tap_plugin.anchore.tests.test_collector_run import (  # noqa: F401 — no_sockets is autouse
    DIGEST,
    OTHER,
    Instance,
    no_sockets,
    vuln,
)
from tap_plugin.anchore.tests.test_collector_scope import item
from tap_plugin.anchore.tests.test_collector_writes import watch_writes

APP = [{"registry": "registry.example", "repo": "app", "tag": "1"}]
TOOLS = [{"registry": "registry.example", "repo": "tools", "tag": "1"}]


def image(digest: str, detail: list | None = None) -> dict:
    return {"image_digest": digest, "analysis_status": "analyzed", "image_detail": detail if detail is not None else APP}


def two_images() -> Instance:
    instance = Instance(images=[image(DIGEST), image(OTHER, TOOLS)])
    instance.vulns[OTHER] = [vuln("CVE-2024-0009")]
    return instance


def configure(tmp_path, monkeypatch, scope: dict, **over) -> None:
    write(tmp_path, "demo", data("basic", scope=scope, **over))
    runconfig.serve(monkeypatch, tmp_path)


def run(monkeypatch, instance: Instance, *, authority: bool = True, budget: int = 5) -> CollectionContext:
    monkeypatch.setattr(collector_module, "ReadOnlyClient", lambda credential: ReadOnlyClient(credential, transport=instance.transport, sleep=lambda s: None))
    config = runconfig.config()
    ctx = runconfig.JoblessContext(config, collector_class=AnchoreCollector, registry_key="anchore:anchore", run=None, reconcile={"authority": authority, "budget": budget})
    AnchoreCollector(config).run(ctx)
    return ctx


def states() -> dict[str, tuple[str, str | None]]:
    """Image digest -> the (state, withdrawal reason) every finding of it has."""
    out: dict[str, set[tuple[str, str | None]]] = {}
    for finding in AnchoreFinding.objects.all():
        out.setdefault(finding.target_key, set()).add((finding.state, finding.withdrawal_reason))
    assert all(len(found) == 1 for found in out.values()), out
    return {digest: next(iter(found)) for digest, found in out.items()}


def told(ctx: CollectionContext, code: str) -> dict:
    (entry,) = [e for e in ctx.report.entries("info") if e["message_code"] == code]
    return entry


def not_read() -> dict[str, str]:
    return {entry["scope"]: entry["reason"] for entry in AnchoreScanRun.objects.order_by("-finished_at").first().scopes_not_read}


def probes(instance: Instance, digest: str) -> int:
    return sum(1 for call in instance.transport.calls if str(call.url).split("?", 1)[0].endswith(f"/images/{digest}"))


CURRENT = ("current", None)


@pytest.fixture
def both_running(tmp_path, monkeypatch) -> Instance:
    """A running-only configuration that has read two running images, each with findings."""
    configure(tmp_path, monkeypatch, {"running_only": True})
    instance = two_images()
    instance.inventory = [item("prod/default", DIGEST), item("prod/default", OTHER)]
    run(monkeypatch, instance)
    assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
    return instance


@pytest.mark.django_db
class TestNotRunning:
    @pytest.mark.spec("req-anchore-withdrawal-2")
    def test_an_image_that_stopped_running_has_its_findings_withdrawn_and_returns_when_it_runs_again(self, both_running, monkeypatch):
        both_running.inventory = [item("prod/default", DIGEST)]
        ctx = run(monkeypatch, both_running)
        assert states() == {DIGEST: CURRENT, OTHER: ("withdrawn", "not_running")}
        assert AnchoreFinding.objects.get(target_key=OTHER).withdrawn_at is not None
        said = told(ctx, "WITHDRAWALS")["message_data"]
        assert (said["not_running"], said["not_running_images"], said["probes_spent"], said["not_running_unknown"]) == (1, 1, 0, None)
        # No probe: the inventory is the evidence, and the budget is not spent on it.
        assert probes(both_running, OTHER) == 0

        both_running.inventory = [item("prod/default", DIGEST), item("prod/default", OTHER)]
        run(monkeypatch, both_running)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}

    @pytest.mark.spec("req-anchore-malware-4")
    def test_an_image_that_stopped_running_takes_its_malware_findings_with_it(self, both_running, monkeypatch):
        from tap_plugin.anchore.models.malware_finding import AnchoreMalwareFinding

        # OTHER holds a malware match and no vulnerability: the match alone makes it an image to withdraw.
        both_running.vulns[OTHER] = []
        both_running.malware[OTHER] = [{"enabled": True, "scanner": "clamav", "metadata": {}, "findings": [{"path": "/bin/x", "signature": "Sig-1"}]}]
        run(monkeypatch, both_running)
        assert AnchoreMalwareFinding.objects.get().state == "current"
        both_running.inventory = [item("prod/default", DIGEST)]
        ctx = run(monkeypatch, both_running)
        match = AnchoreMalwareFinding.objects.get()
        assert (match.state, match.withdrawal_reason) == ("withdrawn", "not_running") and match.withdrawn_at is not None
        assert told(ctx, "MALWARE_FINDINGS")["message_data"]["withdrawn"] == 1

    @pytest.mark.spec("req-anchore-withdrawal-2")
    def test_it_needs_no_budget(self, both_running, monkeypatch):
        both_running.inventory = [item("prod/default", DIGEST)]
        run(monkeypatch, both_running, budget=0)
        assert states()[OTHER] == ("withdrawn", "not_running")

    @pytest.mark.spec("req-anchore-withdrawal-1")
    def test_without_authority_nothing_is_withdrawn_and_the_run_says_so(self, both_running, monkeypatch):
        both_running.inventory = [item("prod/default", DIGEST)]
        ctx = run(monkeypatch, both_running, authority=False)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        held = told(ctx, "WITHDRAWALS_HELD")
        assert held["message_data"] == {"reason": "reconcile authority is off for this run", "not_running": 1, "not_listed": 0}

    @pytest.mark.spec("req-anchore-withdrawal-4")
    def test_an_inventory_that_selects_nothing_is_unknown_not_none(self, both_running, monkeypatch):
        both_running.inventory = []
        ctx = run(monkeypatch, both_running)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert "unknown, not none" in told(ctx, "WITHDRAWALS")["message_data"]["not_running_unknown"]
        assert "2 held image(s)" in not_read()["withdrawal:not_running"]

    @pytest.mark.spec("req-anchore-withdrawal-4")
    def test_a_stale_inventory_is_unknown_not_none(self, both_running, monkeypatch):
        """Every record older than the window is what an inventory agent that stopped looks like."""
        both_running.inventory = [item("prod/default", DIGEST, hours_ago=9000), item("prod/default", OTHER, hours_ago=9000)]
        run(monkeypatch, both_running)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}

    @pytest.mark.spec("req-anchore-withdrawal-4")
    @pytest.mark.parametrize("path", ["/inventories", "/ecs-containers"])
    def test_an_inventory_read_that_failed_withdraws_nothing(self, both_running, monkeypatch, path):
        both_running.inventory = [item("prod/default", DIGEST)]
        both_running.transport.routes[path] = lambda r: response(500, {"detail": "boom"})
        run(monkeypatch, both_running)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}

    @pytest.mark.spec("req-anchore-withdrawal-4")
    def test_a_run_that_reached_its_time_limit_withdraws_nothing(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": True})
        instance = two_images()
        instance.inventory = [item("prod/default", DIGEST), item("prod/default", OTHER)]
        run(monkeypatch, instance)
        configure(tmp_path, monkeypatch, {"running_only": True}, limits={"run_time": {"kind": "minutes", "minutes": 1}})
        instance.inventory = [item("prod/default", DIGEST)]
        ticking(monkeypatch, 61)
        ctx = run(monkeypatch, instance)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert "1-minute limit" in told(ctx, "WITHDRAWALS_HELD")["message_data"]["reason"]

    def test_the_time_limit_reached_between_two_withdrawals_stops_the_second(self, tmp_path, monkeypatch):
        """The limit is asked before each image's withdrawal, not once for them all."""
        third = "sha256:" + "ef" * 32
        configure(tmp_path, monkeypatch, {"running_only": True})
        instance = Instance(images=[image(DIGEST), image(OTHER, TOOLS), image(third, [{"registry": "registry.example", "repo": "jobs", "tag": "1"}])])
        instance.vulns[OTHER] = [vuln("CVE-2024-0009")]
        instance.vulns[third] = [vuln("CVE-2024-0010")]
        # The canned instance answers for two images; the third is given the same reads here.
        for read, answer in (("ancestors", instance._ancestors), ("check", instance._check), ("vuln-annotations", instance._vex), ("vuln/all", instance._vulns)):
            instance.transport.routes[f"/images/{third}/{read}"] = answer(third)
        instance.inventory = [item("prod/default", DIGEST), item("prod/default", OTHER), item("prod/default", third)]
        run(monkeypatch, instance)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT, third: CURRENT}

        configure(tmp_path, monkeypatch, {"running_only": True}, limits={"run_time": {"kind": "minutes", "minutes": 1}})
        instance.inventory = [item("prod/default", DIGEST)]
        now = [0.0]
        monkeypatch.setattr(collector_module, "_monotonic", lambda: now[0])
        withdraw = AnchoreCollector._withdraw_image

        def then_the_limit_passes(self, *args, **kwargs):
            count = withdraw(self, *args, **kwargs)
            now[0] = 61.0
            return count

        monkeypatch.setattr(AnchoreCollector, "_withdraw_image", then_the_limit_passes)
        run(monkeypatch, instance)
        assert states() == {DIGEST: CURRENT, OTHER: ("withdrawn", "not_running"), third: CURRENT}
        assert "1-minute limit" in not_read()[f"withdrawal:{third}"]

    @pytest.mark.spec("req-anchore-withdrawal-4")
    def test_a_run_that_drifted_identity_withdraws_nothing(self, both_running, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": True}, base_url="https://localhost:3080/v2")
        both_running.inventory = [item("prod/default", DIGEST)]
        ctx = run(monkeypatch, both_running)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert "identity drift" in told(ctx, "WITHDRAWALS_HELD")["message_data"]["reason"]

    @pytest.mark.spec("req-anchore-withdrawal-4")
    def test_a_refused_withdrawal_write_leaves_the_findings_and_is_listed(self, both_running, monkeypatch):
        both_running.inventory = [item("prod/default", DIGEST)]
        names = watch_writes(monkeypatch, refuse={2})
        ctx = run(monkeypatch, both_running)
        assert "withdrawal" in names[1]
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert "the write was refused" in not_read()[f"withdrawal:{OTHER}"]
        assert told(ctx, "WITHDRAWALS")["message_data"]["not_running"] == 0

    @pytest.mark.spec("req-anchore-withdrawal-5")
    def test_an_image_outside_this_configurations_repositories_is_left_alone(self, both_running, tmp_path, monkeypatch):
        """Another configuration of the same scanner holds the tools image; this one reads the app repository only."""
        configure(tmp_path, monkeypatch, {"running_only": True, "repository_prefixes": ["registry.example/app"]})
        both_running.inventory = [item("prod/default", DIGEST)]
        run(monkeypatch, both_running)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}

    def test_with_running_only_false_no_image_is_withdrawn_as_not_running(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        instance = two_images()
        run(monkeypatch, instance)
        ctx = run(monkeypatch, instance)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert "not considered" in told(ctx, "WITHDRAWALS")["message"]


@pytest.fixture
def one_left_the_list(tmp_path, monkeypatch) -> Instance:
    """A whole-estate configuration that read two images; the tools image has since left Anchore's list."""
    configure(tmp_path, monkeypatch, {"running_only": False})
    instance = two_images()
    run(monkeypatch, instance)
    assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
    instance.images = [image(DIGEST)]
    return instance


@pytest.mark.django_db
class TestTargetNotReturned:
    @pytest.mark.spec("req-anchore-withdrawal-3")
    def test_an_image_anchore_no_longer_holds_has_its_findings_withdrawn(self, one_left_the_list, monkeypatch):
        # The canned instance answers 404 for a path it has no route for.
        ctx = run(monkeypatch, one_left_the_list)
        assert states() == {DIGEST: CURRENT, OTHER: ("withdrawn", "target_not_returned")}
        said = told(ctx, "WITHDRAWALS")["message_data"]
        assert (said["target_not_returned"], said["target_not_returned_images"], said["probes_spent"], said["budget"], said["inconclusive"]) == (1, 1, 1, 5, 0)
        assert probes(one_left_the_list, OTHER) == 1
        assert {call.method for call in one_left_the_list.transport.calls} == {"GET"}
        assert f"image:{OTHER}" not in not_read()

    @pytest.mark.spec("req-anchore-withdrawal-3")
    @pytest.mark.parametrize(
        ("answer", "verdict"),
        [
            (response(200, {"image_digest": OTHER, "analysis_status": "analyzed"}), "PRESENT_AT_PROBE"),
            (response(200, {"image_digest": DIGEST, "analysis_status": "analyzed"}), "REIDENTIFIED"),
            (response(403, {"detail": "no"}), "UNDETERMINED"),
            (response(500, {"detail": "boom"}), "UNDETERMINED"),
        ],
    )
    def test_any_other_answer_changes_nothing_and_is_counted(self, one_left_the_list, monkeypatch, answer, verdict):
        one_left_the_list.transport.routes[f"/images/{OTHER}"] = lambda r: answer
        ctx = run(monkeypatch, one_left_the_list)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        said = told(ctx, "WITHDRAWALS")["message_data"]
        assert (said["target_not_returned"], said["inconclusive"], said["probes_spent"]) == (0, 1, 1)
        assert verdict in not_read()[f"image:{OTHER}"]

    @pytest.mark.spec("req-anchore-withdrawal-3")
    def test_a_budget_of_zero_probes_nothing(self, one_left_the_list, monkeypatch):
        ctx = run(monkeypatch, one_left_the_list, budget=0)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        said = told(ctx, "WITHDRAWALS")["message_data"]
        assert (said["probes_spent"], said["skipped_for_budget"]) == (0, 1)
        assert probes(one_left_the_list, OTHER) == 0
        assert "reconcile budget of 0" in not_read()[f"image:{OTHER}"]

    @pytest.mark.spec("req-anchore-withdrawal-3")
    def test_probing_stops_when_the_budget_is_spent(self, one_left_the_list, monkeypatch):
        one_left_the_list.images = []
        ctx = run(monkeypatch, one_left_the_list, budget=1)
        said = told(ctx, "WITHDRAWALS")["message_data"]
        assert (said["probes_spent"], said["skipped_for_budget"], said["target_not_returned_images"]) == (1, 1, 1)
        assert sorted(state for state, _ in states().values()) == ["current", "withdrawn"]
        assert probes(one_left_the_list, DIGEST) + probes(one_left_the_list, OTHER) == 1

    @pytest.mark.spec("req-anchore-withdrawal-1")
    def test_without_authority_nothing_is_probed_or_withdrawn(self, one_left_the_list, monkeypatch):
        ctx = run(monkeypatch, one_left_the_list, authority=False)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert probes(one_left_the_list, OTHER) == 0
        assert told(ctx, "WITHDRAWALS_HELD")["message_data"]["not_listed"] == 1
        assert not_read()[f"image:{OTHER}"] == "no longer in the image list; its findings were left as they were"

    @pytest.mark.spec("req-anchore-withdrawal-5")
    def test_an_image_outside_this_configurations_repositories_is_not_probed(self, one_left_the_list, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False, "repository_prefixes": ["registry.example/app"]})
        run(monkeypatch, one_left_the_list)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert probes(one_left_the_list, OTHER) == 0

    @pytest.mark.spec("req-anchore-withdrawal-5")
    def test_an_image_with_no_stored_record_is_counted_and_left_alone(self, one_left_the_list, monkeypatch):
        monkeypatch.setattr(store, "held_image_records", lambda scanner_key, digests: {})
        ctx = run(monkeypatch, one_left_the_list)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert told(ctx, "WITHDRAWALS")["message_data"]["no_record"] == 1
        assert probes(one_left_the_list, OTHER) == 0
        assert "no record of its tags" in not_read()[f"image:{OTHER}"]

    @pytest.mark.spec("req-anchore-withdrawal-4")
    def test_a_run_that_drifted_identity_probes_and_withdraws_nothing(self, one_left_the_list, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False}, base_url="https://localhost:3080/v2")
        run(monkeypatch, one_left_the_list)
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert probes(one_left_the_list, OTHER) == 0

    @pytest.mark.spec("req-anchore-withdrawal-4")
    def test_a_refused_withdrawal_write_leaves_the_findings(self, one_left_the_list, monkeypatch):
        names = watch_writes(monkeypatch, refuse={2})
        run(monkeypatch, one_left_the_list)
        assert "withdrawal" in names[1]
        assert states() == {DIGEST: CURRENT, OTHER: CURRENT}
        assert f"withdrawal:{OTHER}" in not_read()

    @pytest.mark.spec("req-anchore-withdrawal-2")
    def test_a_running_only_configuration_also_probes_an_image_that_left_the_list(self, both_running, monkeypatch):
        both_running.images = [image(DIGEST)]
        both_running.inventory = [item("prod/default", DIGEST)]
        run(monkeypatch, both_running)
        assert states() == {DIGEST: CURRENT, OTHER: ("withdrawn", "target_not_returned")}
