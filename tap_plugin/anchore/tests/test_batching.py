"""A large run is written as several batches (req-anchore-limits-7)."""

import pytest
import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration
from tap_plugin.computing_core.models.package import Package

from tap_grid.models import Edge
from tap_plugin.anchore import batching
from tap_plugin.anchore import credential as cred
from tap_plugin.anchore.collectors.anchore_collector import store
from tap_plugin.anchore.tests.test_anchore_credential import data, envelope
from tap_plugin.anchore.tests.test_collector_run import DIGEST, Instance, findings, no_sockets, run_against, vuln  # noqa: F401 — no_sockets is autouse
from tap_plugin.anchore.tests.test_collector_scope import configure
from tap_plugin.anchore.tests import runconfig


def node(ref: str, name: str) -> dict:
    return {"entity": {"ref": ref, "entity_type": "thing", "name": name, "dimensions": {}}, "node": {"name": name}}


def edge(ref: str, **ends) -> dict:
    return {"entity": {"ref": ref, "entity_type": "edge", "name": "JOINS", "dimensions": {}}, "edge": {"edge_type": "JOINS", "properties": {}, **ends}}


def none(row: dict) -> bool:
    """No row closes anything: the plain split."""
    return False


def by_name(row: dict):
    return {"entity_type": "thing", "key": {"name": row["node"]["name"]}}


NODES = [node(f"n{i}", f"name-{i}") for i in range(5)]
EDGES = [edge("e0", from_ref="n0", to_ref="n4"), edge("e1", from_ref="n1", to_key={"entity_type": "other", "key": {"k": "v"}}), edge("e2", from_ref="n2", to_ref="n3")]


class TestSplit:
    def test_a_run_that_fits_is_one_batch_untouched(self):
        assert batching.plan(NODES, EDGES, 8, by_name, none) == ([(NODES, EDGES)], 1, None)

    def test_a_larger_run_is_nodes_first_then_edges_named_by_key(self):
        batches, closing_from, why = batching.plan(NODES, EDGES, 2, by_name, none)
        assert why is None and closing_from == len(batches)
        assert [(len(n), len(e)) for n, e in batches] == [(2, 0), (2, 0), (1, 0), (0, 2), (0, 1)]
        assert [row for nodes, _ in batches for row in nodes] == NODES
        staged = [row for _, edges in batches for row in edges]
        assert staged[0]["edge"] == {"edge_type": "JOINS", "properties": {}, "from_key": {"entity_type": "thing", "key": {"name": "name-0"}}, "to_key": {"entity_type": "thing", "key": {"name": "name-4"}}}
        # An end that already named its node by key is left as it was.
        assert staged[1]["edge"]["to_key"] == {"entity_type": "other", "key": {"k": "v"}}
        assert not any("from_ref" in row["edge"] or "to_ref" in row["edge"] for row in staged)

    def test_the_rows_passed_in_are_not_changed(self):
        before = [dict(row["edge"]) for row in EDGES]
        batching.plan(NODES, EDGES, 2, by_name, none)
        assert [row["edge"] for row in EDGES] == before

    def test_a_node_whose_key_cannot_be_stated_keeps_the_run_whole_and_says_why(self):
        batches, _closing_from, why = batching.plan(NODES, EDGES, 2, lambda row: None if row["node"]["name"] == "name-3" else by_name(row), none)
        assert batches == [(NODES, EDGES)] and "n3" in why

    def test_no_limit_is_one_batch(self):
        assert batching.plan(NODES, EDGES, 0, by_name, none) == ([(NODES, EDGES)], 1, None)


class TestPlan:
    """The rows that close something by absence are the last batches of a split write (anchore-tap#105)."""

    @staticmethod
    def closes(row: dict) -> bool:
        return row["node"]["name"] in ("name-1", "name-3")

    def test_closing_nodes_follow_every_other_row_and_their_edges_follow_them(self):
        batches, closing_from, why = batching.plan(NODES, EDGES, 2, by_name, self.closes)
        assert why is None
        # n0, n2, n4; then e0 (n0 to n4); then the closing n1, n3; then e1 and e2, each with an end on one of them.
        assert [(len(n), len(e)) for n, e in batches] == [(2, 0), (1, 0), (0, 1), (2, 0), (0, 2)]
        assert closing_from == 3
        assert [row["node"]["name"] for nodes, _ in batches[closing_from:] for row in nodes] == ["name-1", "name-3"]
        assert [row["entity"]["ref"] for _, edges in batches[:closing_from] for row in edges] == ["e0"]
        assert [row["entity"]["ref"] for _, edges in batches[closing_from:] for row in edges] == ["e1", "e2"]

    def test_a_write_that_fits_is_one_batch_with_its_closing_rows(self):
        assert batching.plan(NODES, EDGES, 8, by_name, self.closes) == ([(NODES, EDGES)], 1, None)


@pytest.mark.django_db  # the header names the grid's spine and type versions (build_header reads the catalog)
class TestTheDocument:
    def test_a_write_that_fits_one_batch_names_itself(self):
        from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector

        (batch,) = AnchoreCollector._document([(NODES, EDGES)], "image 1 of 2")["batches"]
        assert batch["batch_entity"]["name"] == batch["batch_node"]["name"] == "Anchore collection: image 1 of 2"
        assert batch["batch_node"]["description"] == "The image 1 of 2 of one run of the Anchore collector."
        assert batch["batch_node"]["description_json"] == {"format": "tap.anchore.collection-v1", "data": {"write": "image 1 of 2"}}
        assert (batch["nodes"], batch["edges"]) == (NODES, EDGES)

    def test_a_split_write_numbers_its_parts(self):
        from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector

        batches = AnchoreCollector._document([(NODES, []), ([], EDGES)], "run")["batches"]
        assert [b["batch_node"]["description_json"]["data"] for b in batches] == [{"write": "run", "part": 1, "parts": 2}, {"write": "run", "part": 2, "parts": 2}]
        assert len({b["batch_entity"]["entity_id"] for b in batches}) == 2


class TestCarry:
    """An edge to a node an earlier write landed names it by key (req-anchore-limits-9)."""

    def test_a_ref_an_earlier_write_landed_becomes_its_key(self):
        landed = {"n0": by_name(NODES[0])}
        edges, missing = batching.carry([NODES[1]], [edge("e", from_ref="n0", to_ref="n1")], landed)
        assert missing == []
        assert edges[0]["edge"] == {"edge_type": "JOINS", "properties": {}, "from_key": by_name(NODES[0]), "to_ref": "n1"}

    def test_a_local_ref_is_left_alone_and_the_input_is_not_changed(self):
        original = edge("e", from_ref="n0", to_ref="n1")
        edges, missing = batching.carry(NODES, [original], {"n0": {"entity_type": "x", "key": {}}})
        assert (edges, missing) == ([original], [])
        assert original["edge"]["from_ref"] == "n0"

    def test_a_ref_no_write_holds_is_reported(self):
        edges, missing = batching.carry([NODES[1]], [edge("e", from_ref="ghost", to_ref="n1")], {})
        assert missing == ["ghost"]


class TestSettings:
    def test_the_default_and_the_envelopes_value(self):
        assert runconfig.from_envelope(envelope(payload=data())).settings.max_batch_rows == 5000
        assert runconfig.from_envelope(envelope(payload=data(limits={"max_batch_rows": 100}))).settings.max_batch_rows == 100

    @pytest.mark.parametrize("rows", [0, 99, 200001, "5000", None])
    def test_a_value_out_of_range_is_refused(self, rows):
        with pytest.raises(cred.SettingsError):
            runconfig.from_envelope(envelope(payload=data(limits={"max_batch_rows": rows})))


@pytest.mark.django_db
class TestARun:
    def test_every_staged_type_has_a_key_the_splitter_can_state(self, tmp_path, monkeypatch):
        """If a type the collector stages had no statable key, a large run could never be split."""
        seen = {}
        real = batching.plan

        def spy(nodes, edges, max_rows, key_of, closes):
            seen["unkeyed"] = sorted({n["entity"]["entity_type"] for n in nodes if key_of(n) is None})
            return real(nodes, edges, max_rows, key_of, closes)

        monkeypatch.setattr(batching, "plan", spy)
        configure(tmp_path, monkeypatch, {"running_only": False})
        run_against(monkeypatch, Instance())
        assert seen["unkeyed"] == []

    def test_a_run_over_the_limit_lands_whole_in_several_batches(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_batch_rows": 100})
        server = Instance(vulns=[vuln("CVE-2024-0001", purl="pkg:deb/debian/lib0@1.0")])
        components = [{"type": "library", "name": f"lib{i}", "version": "1.0", "purl": f"pkg:deb/debian/lib{i}@1.0"} for i in range(120)]
        server.sboms[(DIGEST, "cyclonedx-json")] = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1, "metadata": {"timestamp": "2026-11-03T10:00:00Z"}, "components": components}
        ctx = run_against(monkeypatch, server)
        (told,) = [m for m in ctx.report.entries("info") if m["message_code"] == "WRITES"]
        # One image and the run record (no inventory reported); the image's write alone is over the limit, so it is split.
        assert told["message_data"]["documents"] == 2 and told["message_data"]["batches"] >= 3 and told["message_data"]["max_rows"] == 100
        # Everything is there, and the edges that crossed batches found their ends.
        assert Package.objects.count() == 120
        assert Edge.objects.filter(edge_type="INSTALLS_PACKAGE__computing_core").count() == 120
        assert Edge.objects.filter(edge_type="FOUND_IN_PACKAGE__anchore").count() == 1
        assert Edge.objects.filter(edge_type="FOUND_ON_IMAGE__anchore").count() == len(findings()) == 1
        assert Edge.objects.filter(edge_type="RUN_OF_SCANNER__anchore").count() == 1
