"""Each image is written as soon as it is read (req-anchore-limits-9).

The run is the real collector against a canned instance through core's own run context and the real
GRIFT importer, as in `test_collector_run.py`. A refused write is made by answering one call of
`CollectionContext.submit_grift` with an error, which is what `on_rejection="return"` hands back.
"""

from types import SimpleNamespace

import pytest
import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration
from tap_plugin.anchore.models.scan_run import AnchoreScanRun
from tap_plugin.anchore.tests.test_collector_run import (  # noqa: F401 — no_sockets is autouse, secrets a fixture
    DIGEST,
    OTHER,
    Instance,
    findings,
    no_sockets,
    response,
    run_against,
    secrets,
    vuln,
)
from tap_plugin.anchore.tests.test_collector_scope import configure, item
from tap_plugin.compliance_core.models.compliance_vulnerability import ComplianceVulnerability

from tap_cares.run_context import CollectionContext
from tap_grid.models import Edge

NVD = [{"id": "CVE-2024-0001", "type": "Primary", "source": "nvd@nist.gov", "cvss_v3": {"base_score": 9.8}}]


def two_images(first=None, second=None) -> Instance:
    server = Instance(images=[{"image_digest": DIGEST, "analysis_status": "analyzed"}, {"image_digest": OTHER, "analysis_status": "analyzed"}])
    server.vulns = {DIGEST: first if first is not None else [vuln()], OTHER: second if second is not None else [vuln("CVE-2024-0002")]}
    return server


def watch_writes(monkeypatch, refuse: set[int] = frozenset()) -> list[str]:
    """Record each write's name, in order; answer the writes numbered in ``refuse`` (from 1) as refused."""
    names: list[str] = []
    real = CollectionContext.submit_grift

    def spy(self, document, **kwargs):
        names.append(document["batches"][0]["batch_node"]["name"])
        if len(names) in refuse:
            return SimpleNamespace(errors=[{"code": "test_refusal", "phase": "validation", "path": "batches[0]", "message": "secret-canary"}], imported_batches=[], skipped_batches=[])
        return real(self, document, **kwargs)

    monkeypatch.setattr(CollectionContext, "submit_grift", spy)
    return names


@pytest.mark.django_db
class TestOneWritePerImage:
    def test_each_image_is_its_own_write_and_the_run_record_comes_last(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        names = watch_writes(monkeypatch)
        ctx = run_against(monkeypatch, two_images())
        # No inventory was reported, so there is no inventory write.
        assert names == ["Anchore collection: image 1 of 2", "Anchore collection: image 2 of 2", "Anchore collection: run record"]
        assert set(findings()) == {("CVE-2024-0001", DIGEST), ("CVE-2024-0002", OTHER)}
        (told,) = [m for m in ctx.report.entries("info") if m["message_code"] == "WRITES"]
        assert told["message_data"]["documents"] == 3 and told["message_data"]["refused"] == 0

    def test_a_vulnerability_two_images_name_is_written_once_and_both_point_at_it(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        run_against(monkeypatch, two_images(second=[vuln()]))
        assert ComplianceVulnerability.objects.filter(vuln_id="CVE-2024-0001").count() == 1
        assert Edge.objects.filter(edge_type="CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core").count() == 2

    def test_a_score_a_later_image_carries_reaches_a_record_an_earlier_write_created(self, tmp_path, monkeypatch):
        """The first image's write created the record without a score; the second sends it again, whole, with one."""
        configure(tmp_path, monkeypatch, {"running_only": False})
        run_against(monkeypatch, two_images(second=[vuln(nvd_data=NVD)]))
        record = ComplianceVulnerability.objects.get(vuln_id="CVE-2024-0001")
        assert record.cvss_score == 9.8


@pytest.mark.django_db
class TestARefusedWrite:
    def test_loses_only_its_image_and_the_run_ends_partial(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        names = watch_writes(monkeypatch, refuse={1})
        ctx = run_against(monkeypatch, two_images())
        assert len(names) == 3
        assert set(findings()) == {("CVE-2024-0002", OTHER)}
        assert AnchoreScanRun.objects.count() == 1, "the closing write still lands"
        (refused,) = [m for m in ctx.report.entries("warn") if m["message_code"] == "WRITE_REFUSED"]
        assert refused["message_data"]["unit"] == f"image:{DIGEST}"
        assert "code test_refusal, phase validation, path batches[0]" in refused["message_data"]["reason"]
        assert "secret-canary" not in str(ctx.report.entries("warn")), "the importer's message never reaches the report"

    def test_a_refused_inventory_write_does_not_take_the_run_record_with_it(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        names = watch_writes(monkeypatch, refuse={3})
        server = two_images()
        server.inventory = [item("prod/default", DIGEST)]
        ctx = run_against(monkeypatch, server)
        assert names[2:] == ["Anchore collection: running inventory", "Anchore collection: run record"]
        run = AnchoreScanRun.objects.get()
        assert "source:inventories" not in run.scopes_read
        assert any(entry["scope"] == "inventory" and "refused" in entry["reason"] for entry in run.scopes_not_read)
        (refused,) = [m for m in ctx.report.entries("warn") if m["message_code"] == "WRITE_REFUSED"]
        assert refused["message_data"]["unit"] == "inventory"

    def test_a_refused_run_record_is_reported_and_the_images_stay(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        watch_writes(monkeypatch, refuse={3})
        ctx = run_against(monkeypatch, two_images())
        assert AnchoreScanRun.objects.count() == 0
        assert set(findings()) == {("CVE-2024-0001", DIGEST), ("CVE-2024-0002", OTHER)}
        (refused,) = [m for m in ctx.report.entries("warn") if m["message_code"] == "WRITE_REFUSED"]
        assert refused["message_data"]["unit"] == "run"


    def test_a_shared_record_it_held_is_staged_again_by_the_next_image(self, tmp_path, monkeypatch):
        """The refused write held the vulnerability record; the next image must not point at a record that never landed."""
        configure(tmp_path, monkeypatch, {"running_only": False})
        watch_writes(monkeypatch, refuse={1})
        run_against(monkeypatch, two_images(second=[vuln()]))
        assert set(findings()) == {("CVE-2024-0001", OTHER)}
        assert ComplianceVulnerability.objects.filter(vuln_id="CVE-2024-0001").count() == 1
        assert Edge.objects.filter(edge_type="CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core").count() == 1


@pytest.mark.django_db
class TestARefusalIsUndone:
    """Review round 1 on PR 104: what a refused write staged and counted is forgotten, nested state included."""

    def test_the_run_record_counts_the_refused_image_as_not_read(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        watch_writes(monkeypatch, refuse={1})
        run_against(monkeypatch, two_images())
        run = AnchoreScanRun.objects.get()
        assert f"image:{DIGEST}" not in run.scopes_read and f"image:{OTHER}" in run.scopes_read
        assert any(entry["scope"] == f"image:{DIGEST}" and "refused" in entry["reason"] for entry in run.scopes_not_read)

    def test_a_host_the_refused_image_changed_is_restored_to_what_landed(self):
        from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector, _Scanner

        collector, out = object.__new__(AnchoreCollector), _Scanner()
        node = {"entity": {"ref": "h"}, "node": {"name": None}}
        collector._sent = {"h"}
        out.staged_hosts["d"] = {"node": node, "has": set()}
        held = collector._snapshot(out)
        wrapper = out.staged_hosts["d"]
        wrapper["node"] = collector._restage(out, wrapper["node"], "h:again")
        wrapper["has"].add("name")
        collector._restore(out, held)
        assert out.staged_hosts["d"]["node"] is node and out.staged_hosts["d"]["has"] == set()


SBOM = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1, "metadata": {"timestamp": "2026-11-03T10:00:00Z"}, "components": [{"type": "library", "name": f"lib{i}", "version": "1.0", "purl": f"pkg:deb/debian/lib{i}@1.0"} for i in range(120)]}


def large(vulns) -> Instance:
    """One image whose write is over a 100-row batch limit, so it is split."""
    server = Instance(vulns=vulns)
    server.sboms[(DIGEST, "cyclonedx-json")] = SBOM
    return server


def closing(part) -> bool:
    return any(node["node"].get("state") == "withdrawn" for node in part["nodes"])


def refuse_when(monkeypatch, refuses) -> list[dict]:
    """Record each batch sent, in order; answer the ones ``refuses(sent so far, this batch)`` picks as refused."""
    sent: list[dict] = []
    real = CollectionContext.submit_grift

    def spy(self, document, **kwargs):
        (part,) = document["batches"] if len(document["batches"]) == 1 else (None,)
        assert part is not None, "a split write is sent one batch at a time"
        sent.append(part)
        if refuses(sent, part):
            return SimpleNamespace(errors=[{"code": "test_refusal", "message": "leak-canary"}], imported_batches=[], skipped_batches=[])
        return real(self, document, **kwargs)

    monkeypatch.setattr(CollectionContext, "submit_grift", spy)
    return sent


def image_parts(sent) -> list[dict]:
    return [part for part in sent if "image 1 of 1" in part["batch_node"]["name"]]


@pytest.mark.django_db
class TestASplitWriteThatPartlyLands:
    """anchore-tap#105: the run says what landed, and nothing is withdrawn unless everything read landed."""

    def test_it_stops_at_the_first_refusal_and_says_what_landed(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_batch_rows": 100})
        sent = refuse_when(monkeypatch, lambda sent, part: len(sent) == 2)
        ctx = run_against(monkeypatch, large([vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0")]))
        parts = image_parts(sent)
        assert len(parts) == 2 and parts[0]["batch_node"]["description_json"]["data"]["parts"] >= 3, "no batch after the refused one was sent"
        assert not [m for m in ctx.report.entries("warn") if m["message_code"] == "WRITE_REFUSED"]
        (partly,) = [m for m in ctx.report.entries("warn") if m["message_code"] == "WRITE_PARTLY_LANDED"]
        data = partly["message_data"]
        assert (data["unit"], data["batches_landed"], data["read_landed"], data["closing_landed"]) == (f"image:{DIGEST}", 1, False, 0)
        assert sum(data["nodes_landed"].values()) == len(parts[0]["nodes"]) and data["edges_landed"] == 0
        assert "leak-canary" not in str(ctx.report.entries("warn"))
        (told,) = [m for m in ctx.report.entries("info") if m["message_code"] == "WRITES"]
        assert (told["message_data"]["batches"], told["message_data"]["partly_landed"], told["message_data"]["refused"]) == (2, 1, 1), "the batch that landed and the run record's"
        run = AnchoreScanRun.objects.get()
        assert f"image:{DIGEST}" not in run.scopes_read
        assert any(entry["scope"] == f"image:{DIGEST}" and "refused partway: 1 of" in entry["reason"] for entry in run.scopes_not_read)

    def test_a_refusal_in_what_was_read_withdraws_nothing(self, tmp_path, monkeypatch):
        """Every batch but one would have landed, the closing rows among them: none is sent after the refusal."""
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_batch_rows": 100})
        run_against(monkeypatch, Instance(vulns=[vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0"), vuln("CVE-2024-0002")]))
        sent = refuse_when(monkeypatch, lambda sent, part: len(image_parts(sent)) == 2)
        run_against(monkeypatch, large([vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0")]))
        assert not any(closing(part) for part in sent)
        assert findings()[("CVE-2024-0002", DIGEST)].state == "current"

    def test_a_refusal_of_the_closing_rows_leaves_the_image_read_and_the_finding_open(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_batch_rows": 100})
        run_against(monkeypatch, Instance(vulns=[vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0"), vuln("CVE-2024-0002")]))
        sent = refuse_when(monkeypatch, lambda sent, part: closing(part))
        ctx = run_against(monkeypatch, large([vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0")]))
        parts = image_parts(sent)
        assert closing(parts[-1]) and not any(closing(part) for part in parts[:-1]), "the closing rows follow every row the image read"
        assert findings()[("CVE-2024-0002", DIGEST)].state == "current"
        (partly,) = [m for m in ctx.report.entries("warn") if m["message_code"] == "WRITE_PARTLY_LANDED"]
        assert (partly["message_data"]["read_landed"], partly["message_data"]["closing_landed"], partly["message_data"]["closing"]) == (True, 0, 1)
        run = AnchoreScanRun.objects.order_by("-started_at").first()
        assert f"image:{DIGEST}" in run.scopes_read, "what the image read is on the grid"
        assert any(entry["scope"] == f"resolution:{DIGEST}" and "0 of 1" in entry["reason"] for entry in run.scopes_not_read)
        assert "0 withdrawn, 1 image(s) read, 0 not read" in ctx.report.summary

    def test_a_closing_row_that_landed_before_a_later_refusal_is_reported_as_landed(self, tmp_path, monkeypatch):
        """The issue's case: the withdrawal lands and a later batch of the same write is refused."""
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_batch_rows": 100})
        run_against(monkeypatch, Instance(vulns=[vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0"), vuln("CVE-2024-0002")]))
        sent = refuse_when(monkeypatch, lambda sent, part: len(sent) > 1 and closing(sent[-2]))
        ctx = run_against(monkeypatch, large([vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0")]))
        assert not image_parts(sent)[-1]["nodes"], "the refused batch is the edges on the closing rows"
        assert findings()[("CVE-2024-0002", DIGEST)].state == "withdrawn"
        (partly,) = [m for m in ctx.report.entries("warn") if m["message_code"] == "WRITE_PARTLY_LANDED"]
        assert (partly["message_data"]["closing_landed"], partly["message_data"]["closing"]) == (1, 1)
        run = AnchoreScanRun.objects.order_by("-started_at").first()
        assert f"image:{DIGEST}" in run.scopes_read
        assert "1 withdrawn, 1 image(s) read, 0 not read" in ctx.report.summary

    def test_a_batch_core_says_did_not_land_is_not_counted_as_landed(self, tmp_path, monkeypatch):
        """Core keeps an entry for a batch that failed while it ran, with landed false."""
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_batch_rows": 100})
        real = CollectionContext.submit_grift
        calls: list[int] = []

        def failed_while_running(self, document, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                entry = SimpleNamespace(batch_entity_id=document["batches"][0]["batch_entity"]["entity_id"], landed=False)
                return SimpleNamespace(errors=[{"code": "test_refusal"}], imported_batches=[entry], skipped_batches=[])
            return real(self, document, **kwargs)

        monkeypatch.setattr(CollectionContext, "submit_grift", failed_while_running)
        ctx = run_against(monkeypatch, large([vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0")]))
        assert [m["message_code"] for m in ctx.report.entries("warn") if m["message_code"].startswith("WRITE_")] == ["WRITE_REFUSED"]
        (told,) = [m for m in ctx.report.entries("info") if m["message_code"] == "WRITES"]
        assert told["message_data"]["batches"] == 1, "the run record's only"

    def test_a_stop_after_a_partly_landed_write_is_not_nothing_written(self, tmp_path, monkeypatch):
        from tap_plugin.anchore.collectors.anchore_collector.collector import (
            AnchoreCollectorError,
        )

        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_batch_rows": 100})
        server = two_images(first=[vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0")])
        server.sboms[(DIGEST, "cyclonedx-json")] = SBOM
        server.transport.routes[f"/images/{OTHER}/vuln/all"] = lambda r: response(200, b"not json")
        refuse_when(monkeypatch, lambda sent, part: len(sent) == 2)
        with pytest.raises(AnchoreCollectorError, match="0 write.*1 partly landed write"):
            run_against(monkeypatch, server)

    def test_a_refused_inventory_write_leaves_the_image_scopes_as_read(self, tmp_path, monkeypatch):
        """Only the inventory's own reads leave scopes_read; an image's scopes stay (round 5 of the PR 104 review)."""
        configure(tmp_path, monkeypatch, {"running_only": False})
        watch_writes(monkeypatch, refuse={3})
        server = two_images()
        server.inventory = [item("prod/default", DIGEST)]
        run_against(monkeypatch, server)
        run = AnchoreScanRun.objects.get()
        assert {"source:images", f"image:{DIGEST}", f"image:{OTHER}"} <= set(run.scopes_read)
        assert "source:inventories" not in run.scopes_read


@pytest.mark.django_db
class TestAStopMidRun:
    def test_what_was_written_before_the_stop_stays_and_the_report_says_so(self, tmp_path, monkeypatch):
        from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollectorError

        configure(tmp_path, monkeypatch, {"running_only": False})
        server = two_images()
        # The second image's answer is not the committed shape: the scanner stops there.
        server.transport.routes[f"/images/{OTHER}/vuln/all"] = lambda r: response(200, b"not json")
        with pytest.raises(AnchoreCollectorError, match="1 write"):
            run_against(monkeypatch, server)
        assert set(findings()) == {("CVE-2024-0001", DIGEST)}


@pytest.mark.django_db
class TestTheFieldTestReadsWork:
    """docs/remote-testing.md, A6 step 3: the lines it tells a field agent to print exist on a real job."""

    def test_the_report_fields_the_doc_prints(self, secrets, monkeypatch):  # noqa: F811 — the imported fixture
        from tap_plugin.anchore.tests.test_collector_run import fired_through_core

        from tap_cares.models import RunConfiguration

        job = fired_through_core(monkeypatch, Instance())
        from tap_cares.models import CollectionJob

        configuration = RunConfiguration.objects.get(name="demo")
        assert CollectionJob.objects.filter(run_configuration_id=configuration.entity_id).order_by("-started_at").first() == job
        assert [scope["status"] for scope in job.report["scopes"]] == ["complete"]
        assert "WRITES" in job.report["counts"]["diagnostics"]["info"]["by_code"]
        assert "images_read" in job.report["counts"]["component"]
