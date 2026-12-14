"""An image's CycloneDX SBOM becomes its package inventory, through computing_core's parser (req-anchore-sbom-2, -4, -6, -7, -8).

The document is unsigned and is parsed as source-authenticated: this client fetched it, with the
operator's credential, over verified TLS. Spec-derived payloads, not recorded from an instance.
"""

import hashlib
import json

import pytest
import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration
from tap_plugin.computing_core.models.host import Host
from tap_plugin.computing_core.models.package import Package
from tap_plugin.computing_core.models.sbom_document import SbomDocument

from tap_grid.models import Edge
from tap_grid.services import create_node
from tap_plugin.anchore.models.scan_run import AnchoreScanRun
from tap_plugin.anchore.tests.test_anchore_credential import data, write
from tap_plugin.anchore.tests.test_collector_run import DIGEST, KEY, OTHER, Instance, findings, no_sockets, secrets, vuln  # noqa: F401 — fixtures
from tap_plugin.anchore.tests.test_collector_run import run_against as _run_against
from tap_plugin.anchore.tests import runconfig


def run_against(monkeypatch, server, config=None):
    """These tests are about the inventory an SBOM gives an image, so a finding whose package the SBOM does not
    hold creates none here (create.packages_from_findings off); test_collector_package_joins covers creation."""
    import dataclasses

    config = config if config is not None else runconfig.config()
    settings = {**config.settings, "create": {**config.settings["create"], "packages_from_findings": False}}
    return _run_against(monkeypatch, server, dataclasses.replace(config, settings=settings))

LIBX = "pkg:deb/debian/libx@1.0"
CDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    "version": 1,
    "metadata": {"timestamp": "2026-11-03T10:00:00Z"},
    "components": [{"type": "library", "name": "libx", "version": "1.0", "purl": LIBX}, {"type": "library", "name": "liby", "version": "2.1", "purl": "pkg:deb/debian/liby@2.1"}],
}
CONTENT = hashlib.sha256(json.dumps(CDX).encode()).hexdigest()
ON_GRID = {"content_digest": CONTENT, "format": "cyclonedx", "spec_version": "1.6", "serial_number": CDX["serialNumber"], "revision": 1, "subject_digest": DIGEST}


def instance(**over) -> Instance:
    server = Instance(vulns=[vuln("CVE-2024-0001", purl=LIBX), vuln("CVE-2024-0002", purl="pkg:deb/debian/absent@9")], **over)
    server.sboms[(DIGEST, "cyclonedx-json")] = CDX
    return server


def document() -> SbomDocument:
    return SbomDocument.objects.get(content_digest=CONTENT)


def not_read() -> dict[str, str]:
    return {entry["scope"]: entry["reason"] for entry in AnchoreScanRun.objects.order_by("-finished_at").first().scopes_not_read}


def edge_count(slug: str) -> int:
    return Edge.objects.filter(edge_type=slug).count()


@pytest.mark.django_db
class TestParsed:
    def test_the_packages_are_written_and_the_document_names_its_source(self, secrets, monkeypatch):
        run_against(monkeypatch, instance())
        assert {(p.name, p.version) for p in Package.objects.all()} == {("libx", "1.0"), ("liby", "2.1")}
        doc = document()
        assert (doc.verified, doc.signer, doc.verification_note, doc.authenticated_source, doc.subject_digest) == (None, "", "", KEY, DIGEST)
        host = Host.objects.get(stable_id=DIGEST)
        installs = Edge.objects.filter(edge_type="INSTALLS_PACKAGE__computing_core")
        assert installs.count() == 2 and {e.from_entity_id for e in installs} == {host.entity_id}
        describes = Edge.objects.filter(edge_type="DESCRIBES_HOST__computing_core", from_entity_id=doc.entity_id)
        assert [e.to_entity_id for e in describes] == [host.entity_id]

    def test_a_finding_is_joined_to_the_package_its_purl_names_and_to_no_other(self, secrets, monkeypatch):
        run_against(monkeypatch, instance())
        joined = {(e.from_entity.name.split(" ")[0], e.to_entity.name) for e in Edge.objects.filter(edge_type="FOUND_IN_PACKAGE__anchore").select_related("from_entity", "to_entity")}
        assert len(joined) == 1 and next(iter(joined))[0] == "CVE-2024-0001"
        libx = Package.objects.get(name="libx")
        assert Edge.objects.get(edge_type="FOUND_IN_PACKAGE__anchore").to_entity_id == libx.entity_id

    def test_a_second_run_stages_no_inventory_again_and_still_joins_a_new_finding(self, secrets, monkeypatch):
        server = instance()
        run_against(monkeypatch, server)
        before = (Package.objects.count(), edge_count("INSTALLS_PACKAGE__computing_core"), SbomDocument.objects.count())
        server.vulns[DIGEST] = [*server.vulns[DIGEST], vuln("CVE-2024-0003", package="liby-2.1", path="/usr/lib/liby.so", purl="pkg:deb/debian/liby@2.1")]
        ctx = run_against(monkeypatch, server)
        assert (Package.objects.count(), edge_count("INSTALLS_PACKAGE__computing_core"), SbomDocument.objects.count()) == before
        (parsed,) = [m for m in ctx.report.entries("info") if m["message_code"] == "SBOMS_PARSED"]
        assert (parsed["message_data"]["parsed"], parsed["message_data"]["staged"]) == (1, 0)
        assert edge_count("FOUND_IN_PACKAGE__anchore") == 2


@pytest.mark.django_db
class TestNotParsed:
    def test_over_plain_http_the_document_is_recorded_and_not_parsed(self, tmp_path, monkeypatch):
        write(tmp_path, "demo", data("basic", base_url="http://anchore.example:8228/v2"))
        runconfig.serve(monkeypatch, tmp_path)
        run_against(monkeypatch, instance())
        assert Package.objects.count() == 0 and edge_count("FOUND_IN_PACKAGE__anchore") == 0
        doc = document()
        assert doc.authenticated_source == "" and doc.verification_note.startswith("unsigned;")
        assert "plain http" in not_read()[f"sbom-inventory:{DIGEST}"]

    def test_a_document_the_parser_refuses_is_recorded_and_says_why(self, secrets, monkeypatch):
        server = instance()
        server.sboms[(DIGEST, "cyclonedx-json")] = {**CDX, "components": [{"name": "no-version"}]}
        run_against(monkeypatch, server)
        assert Package.objects.count() == 0
        (doc,) = SbomDocument.objects.filter(format="cyclonedx")
        assert doc.authenticated_source == "" and doc.verification_note.startswith("unsigned;")
        assert "recorded and not parsed" in not_read()[f"sbom-inventory:{DIGEST}"]
        assert len(findings()) == 2


@pytest.mark.django_db
class TestAnotherCollectorsDocument:
    def test_a_document_a_signer_verified_is_not_rewritten_and_nothing_is_staged(self, secrets, monkeypatch):
        assert create_node("computing_core__sbom_document", {**ON_GRID, "verified": True, "signer": "ci@example.org"}).success
        run_against(monkeypatch, instance())
        doc = document()
        assert (doc.verified, doc.signer, doc.authenticated_source) == (True, "ci@example.org", "")
        # The signed parse is whose inventory it is; this plugin staged none, and joins only to what exists.
        assert Package.objects.count() == 0 and edge_count("FOUND_IN_PACKAGE__anchore") == 0

    def test_a_finding_joins_a_signed_documents_package_only_under_the_same_key(self, secrets, monkeypatch):
        """The key is ecosystem, distro, name and version (computing_core 0.16.0): Ubuntu's liby is not the Debian
        finding's package, however alike the names."""
        assert create_node("computing_core__sbom_document", {**ON_GRID, "verified": True, "signer": "ci@example.org"}).success
        assert create_node("computing_core__package", {"ecosystem": "deb", "distro": "debian", "name": "libx", "version": "1.0", "purl": LIBX}).success
        assert create_node("computing_core__package", {"ecosystem": "deb", "distro": "ubuntu", "name": "liby", "version": "2.1", "purl": "pkg:deb/ubuntu/liby@2.1"}).success
        server = instance()
        server.vulns[DIGEST] = [vuln("CVE-2024-0001", purl=LIBX), vuln("CVE-2024-0003", package="liby-2.1", path="/usr/lib/liby.so", purl="pkg:deb/debian/liby@2.1")]
        run_against(monkeypatch, server)
        joined = [e.to_entity_id for e in Edge.objects.filter(edge_type="FOUND_IN_PACKAGE__anchore")]
        assert joined == [Package.objects.get(name="libx").entity_id]

    def test_a_document_the_grid_holds_as_refused_is_not_parsed(self, secrets, monkeypatch):
        assert create_node("computing_core__sbom_document", {**ON_GRID, "verified": False, "verification_note": "signer-identity"}).success
        ctx = run_against(monkeypatch, instance())
        assert document().verified is False and Package.objects.count() == 0
        assert "refused" in not_read()[f"sbom-inventory:{DIGEST}"]
        assert not [m for m in ctx.report.entries("info") if m["message_code"] == "SBOMS_PARSED"]

    @pytest.mark.parametrize(
        "note",
        [
            "unsigned; read from anchore-test as acct",
            # Recorded before anchore-tap#106, when the note named the address: the upgrade path.
            "unsigned; read from https://anchore.example:8228/v2 as acct",
        ],
    )
    def test_a_document_this_plugin_recorded_before_it_could_parse_is_parsed_now(self, secrets, monkeypatch, note):
        """A row this plugin recorded unparsed in an earlier run, with the unsigned note it wrote then."""
        assert create_node("computing_core__sbom_document", {**ON_GRID, "verified": None, "verification_note": note}).success
        run_against(monkeypatch, instance())
        doc = document()
        assert (doc.verification_note, doc.authenticated_source) == ("", KEY)
        assert Package.objects.count() == 2 and SbomDocument.objects.filter(content_digest=CONTENT).count() == 1

    @pytest.mark.parametrize(
        "fields",
        [
            {"authenticated_source": '["https://other.example/v2","acct"]', "authenticated_transport": "tls-verified"},
            {"verification_note": "unsigned; kept by another collector"},
            {"verification_note": "unsigned; read from https://other.example/v2 as other-account"},
            {"verification_note": "no attestation was published"},
        ],
    )
    def test_an_unverified_document_from_another_scanner_or_collector_keeps_its_fields(self, secrets, monkeypatch, fields):
        """Its source or its note is not this scanner's, so the row is not this scanner's to restage."""
        assert create_node("computing_core__sbom_document", {**ON_GRID, "verified": None, **fields}).success
        run_against(monkeypatch, instance())
        doc = document()
        assert {name: getattr(doc, name) for name in fields} == fields
        assert doc.authenticated_source == fields.get("authenticated_source", "")
        assert Package.objects.count() == 0
        assert "no inventory was written" in not_read()[f"sbom-inventory:{DIGEST}"]


@pytest.mark.django_db
class TestSharedBytes:
    def test_one_document_for_two_images_gives_each_host_its_own_edges(self, secrets, monkeypatch):
        server = instance(images=[{"image_digest": DIGEST, "analysis_status": "analyzed"}, {"image_digest": OTHER, "analysis_status": "analyzed"}])
        server.sboms[(OTHER, "cyclonedx-json")] = CDX
        run_against(monkeypatch, server)
        doc = document()
        hosts = {h.stable_id: h.entity_id for h in Host.objects.filter(stable_id__in=[DIGEST, OTHER])}
        assert {e.to_entity_id for e in Edge.objects.filter(edge_type="DESCRIBES_HOST__computing_core", from_entity_id=doc.entity_id)} == set(hosts.values())
        installs = Edge.objects.filter(edge_type="INSTALLS_PACKAGE__computing_core")
        assert installs.count() == 4 and {e.from_entity_id for e in installs} == set(hosts.values())
        assert Package.objects.count() == 2 and SbomDocument.objects.filter(content_digest=CONTENT).count() == 1

    def test_bytes_one_scanner_only_recorded_are_not_parsed_over_by_another(self, tmp_path, monkeypatch):
        """An http scanner's run records the document; an https scanner's run then sees the same bytes. One row,
        no inventory written over it, and no finding joined to a package that is not there."""
        write(tmp_path, "plain", data("basic", base_url="http://one.example:8228/v2", instance_name="one"))
        write(tmp_path, "tls", data("basic", base_url="https://two.example:8228/v2", instance_name="two"))
        runconfig.serve(monkeypatch, tmp_path)
        run_against(monkeypatch, instance(), runconfig.config("plain"))
        run_against(monkeypatch, instance(), runconfig.config("tls"))
        assert SbomDocument.objects.filter(content_digest=CONTENT).count() == 1
        assert Package.objects.count() == 0 and edge_count("FOUND_IN_PACKAGE__anchore") == 0
        assert len({key[1] for key in findings()}) == 1 and len(findings()) >= 2


class TestOnlyThePlaceholderIsRewritten:
    def test_the_parser_names_no_entity_id_but_the_host_it_was_given(self):
        """What the collector's rewrite rests on, checked against the real parser and its corpus document."""
        import uuid
        from pathlib import Path

        import tap_plugin.computing_core.sbom as sbom

        corpus = Path(sbom.__file__).resolve().parents[1] / "tests" / "corpus" / "tap-web-latest-arm64.cdx.json"
        if not corpus.exists():
            pytest.skip("computing_core is installed without its test corpus")
        placeholder = str(uuid.uuid4())
        batch = sbom.parse_cyclonedx(corpus.read_bytes(), host_id=placeholder, verification=sbom.Verification("source-authenticated", source=KEY, transport="tls-verified"))
        ids = {value for edge in batch.edges for value in (edge.from_entity_id, edge.to_entity_id) if value is not None}
        assert ids == {placeholder}
