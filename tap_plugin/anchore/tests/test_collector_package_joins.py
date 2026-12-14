"""A finding meets its package by the full key, a package is created from a finding where none exists, an SBOM fetched
over plain http is parsed only where the run and the installation both allow it, and an image finding is joined to the
SBOM parsed for its image (req-anchore-sbom-6, -9, -10, -11; George Q92, Q93 D4, Q97d, 2026-12-13).

Spec-derived payloads, not recorded from an instance. The SBOM is the one test_collector_sbom_inventory uses: it lists
libx 1.0 and liby 2.1 from Debian; the findings name libx (in the SBOM) and absent 9 (in no SBOM).
"""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import copy
import dataclasses

import pytest
import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration
from tap_plugin.anchore.models.finding import AnchoreFinding
from tap_plugin.anchore.tests import runconfig
from tap_plugin.anchore.tests.test_anchore_credential import data, write
from tap_plugin.anchore.tests.test_collector_run import DIGEST, no_sockets, run_against, secrets, vuln  # noqa: F401 — fixtures
from tap_plugin.anchore.tests.test_collector_sbom_inventory import CDX, CONTENT, instance
from tap_plugin.computing_core.models.package import Package
from tap_plugin.computing_core.models.sbom_document import SbomDocument
from tap_plugin.computing_core.sbom.verification import PLAINTEXT_SOURCES_ENV

from tap_grid.models import Edge
from tap_grid.services import create_node


def edges(slug: str) -> list[Edge]:
    return list(Edge.objects.filter(edge_type=slug))


def finding_id(vuln_id: str):
    return AnchoreFinding.objects.get(vulnerability_id=vuln_id).entity_id


def package_key(row: Package) -> tuple[str, str, str, str]:
    return (row.ecosystem, row.distro, row.name, row.version)


def with_settings(config, **changes):
    settings = copy.deepcopy(config.settings)
    for path, value in changes.items():
        head, _, tail = path.partition("__")
        settings.setdefault(head, {})[tail] = value
    return dataclasses.replace(config, settings=settings)


def joins(ctx) -> dict[str, int]:
    (entry,) = [m for m in ctx.report.entries("info") if m["message_code"] == "PACKAGE_JOINS"]
    return entry["message_data"]["joins"]


@pytest.mark.django_db
class TestTheFullKeyJoin:
    @pytest.mark.spec("req-anchore-sbom-6")
    def test_a_finding_in_its_images_sbom_joins_that_package_and_it_carries_the_neutral_finding(
        self, secrets, monkeypatch
    ):
        ctx = run_against(monkeypatch, instance())
        libx = Package.objects.get(name="libx")
        assert package_key(libx) == ("deb", "debian", "libx", "1.0")
        assert {
            e.to_entity_id
            for e in edges("FOUND_IN_PACKAGE__anchore")
            if e.from_entity_id == finding_id("CVE-2024-0001")
        } == {libx.entity_id}
        assert joins(ctx)["in its image's parsed SBOM"] == 1

    @pytest.mark.spec("req-anchore-sbom-6")
    def test_a_package_another_writer_holds_under_the_same_key_is_joined_not_duplicated(self, secrets, monkeypatch):
        """George Q92 D1b: with the distro in the key, the join reaches any package on the grid under that key."""
        assert create_node(
            "computing_core__package", {"ecosystem": "deb", "distro": "debian", "name": "absent", "version": "9"}
        ).success
        ctx = run_against(monkeypatch, instance())
        held = Package.objects.get(name="absent")
        assert Package.objects.filter(name="absent").count() == 1
        assert {
            e.to_entity_id
            for e in edges("FOUND_IN_PACKAGE__anchore")
            if e.from_entity_id == finding_id("CVE-2024-0002")
        } == {held.entity_id}
        assert joins(ctx)["elsewhere on the grid"] == 1

    @pytest.mark.spec("req-anchore-sbom-6")
    def test_another_distributions_package_of_one_name_and_version_is_not_joined(self, secrets, monkeypatch):
        assert create_node(
            "computing_core__package", {"ecosystem": "deb", "distro": "ubuntu", "name": "absent", "version": "9"}
        ).success
        run_against(monkeypatch, instance())
        ubuntu = Package.objects.get(name="absent", distro="ubuntu")
        assert ubuntu.entity_id not in {e.to_entity_id for e in edges("FOUND_IN_PACKAGE__anchore")}


@pytest.mark.django_db
class TestCreatedFromAFinding:
    @pytest.mark.spec("req-anchore-sbom-9")
    def test_where_no_package_exists_one_is_created_with_its_key_fields_and_joined(self, secrets, monkeypatch):
        """George Q92 D1c: on by default."""
        ctx = run_against(monkeypatch, instance())
        created = Package.objects.get(name="absent")
        assert package_key(created) == ("deb", "debian", "absent", "9")
        assert (created.purl, created.architecture, created.source_document) == ("", "", "")
        assert {
            e.to_entity_id
            for e in edges("FOUND_IN_PACKAGE__anchore")
            if e.from_entity_id == finding_id("CVE-2024-0002")
        } == {created.entity_id}
        assert joins(ctx)["created from a finding"] == 1

    @pytest.mark.spec("req-anchore-sbom-9")
    def test_a_second_run_creates_it_once(self, secrets, monkeypatch):
        server = instance()
        run_against(monkeypatch, server)
        ctx = run_against(monkeypatch, server)
        assert Package.objects.filter(name="absent").count() == 1
        assert joins(ctx)["elsewhere on the grid"] == 1

    @pytest.mark.spec("req-anchore-sbom-9")
    def test_turned_off_nothing_is_created_and_the_run_says_so(self, secrets, monkeypatch):
        ctx = run_against(
            monkeypatch, instance(), with_settings(runconfig.config(), create__packages_from_findings=False)
        )
        assert not Package.objects.filter(name="absent").exists()
        assert joins(ctx)["not created (create.packages_from_findings is false)"] == 1

    @pytest.mark.spec("req-anchore-sbom-6")
    def test_a_purl_with_no_namespace_takes_the_images_one_operating_system(self, secrets, monkeypatch):
        server = instance()
        server.sboms[(DIGEST, "cyclonedx-json")] = {
            **CDX,
            "components": [*CDX["components"], {"type": "operating-system", "name": "debian", "version": "12"}],
        }
        server.vulns[DIGEST] = [
            vuln("CVE-2024-0009", package="zlib-1.3", path="/usr/lib/libz.so", purl="pkg:deb/zlib@1.3")
        ]
        run_against(monkeypatch, server)
        assert package_key(Package.objects.get(name="zlib")) == ("deb", "debian", "zlib", "1.3")


@pytest.mark.django_db
class TestFoundInSbom:
    @pytest.mark.spec("req-anchore-sbom-11")
    def test_a_parsed_sbom_gets_an_edge_from_each_finding_of_its_image(self, secrets, monkeypatch):
        run_against(monkeypatch, instance())
        document = SbomDocument.objects.get(content_digest=CONTENT)
        found = edges("FOUND_IN_SBOM__anchore")
        assert {e.from_entity_id for e in found} == set(AnchoreFinding.objects.values_list("entity_id", flat=True))
        assert {e.to_entity_id for e in found} == {document.entity_id}

    @pytest.mark.spec("req-anchore-sbom-11")
    def test_an_sbom_recorded_without_parsing_gets_none(self, tmp_path, monkeypatch):
        write(tmp_path, "plain", data("basic", base_url="http://one.example:8228/v2", instance_name="one"))
        runconfig.serve(monkeypatch, tmp_path)
        run_against(monkeypatch, instance(), runconfig.config("plain"))
        assert SbomDocument.objects.filter(content_digest=CONTENT).exists()
        assert edges("FOUND_IN_SBOM__anchore") == []


@pytest.mark.django_db
class TestPlaintextSources:
    def _plain(self, tmp_path, monkeypatch, asked: bool):
        write(
            tmp_path,
            "plain",
            data(
                "basic", base_url="http://one.example:8228/v2", instance_name="one", sbom={"plaintext_sources": asked}
            ),
        )
        runconfig.serve(monkeypatch, tmp_path)
        return runconfig.config("plain")

    @pytest.mark.spec("req-anchore-sbom-10")
    def test_asked_and_allowed_it_is_parsed_recorded_as_plaintext_and_warned(self, tmp_path, monkeypatch):
        monkeypatch.setenv(PLAINTEXT_SOURCES_ENV, "allow")
        ctx = run_against(monkeypatch, instance(), self._plain(tmp_path, monkeypatch, True))
        document = SbomDocument.objects.get(content_digest=CONTENT)
        assert (document.authenticated_transport, document.verified) == ("plaintext", None)
        assert Package.objects.filter(name="libx").exists() and edges("FOUND_IN_PACKAGE__anchore")
        assert [m["message_code"] for m in ctx.report.entries("warn") if m["message_code"].startswith("SBOMS_") and m["message_code"] != "SBOMS_NOT_PARSED"] == [
            "SBOMS_PARSED_OVER_PLAINTEXT"
        ]

    @pytest.mark.spec("req-anchore-sbom-10")
    @pytest.mark.parametrize("installation", [None, "refuse"])
    def test_asked_but_refused_by_the_installation_it_is_recorded_not_parsed_and_warned(
        self, tmp_path, monkeypatch, installation
    ):
        if installation is None:
            monkeypatch.delenv(PLAINTEXT_SOURCES_ENV, raising=False)
        else:
            monkeypatch.setenv(PLAINTEXT_SOURCES_ENV, installation)
        ctx = run_against(monkeypatch, instance(), self._plain(tmp_path, monkeypatch, True))
        # Not parsed: the image installs nothing from it and the document names no source; a finding's own
        # package may still be created from the finding (create.packages_from_findings), which is not inventory.
        assert edges("INSTALLS_PACKAGE__computing_core") == []
        assert SbomDocument.objects.get(content_digest=CONTENT).authenticated_source == ""
        assert [m["message_code"] for m in ctx.report.entries("warn") if m["message_code"].startswith("SBOMS_") and m["message_code"] != "SBOMS_NOT_PARSED"] == [
            "SBOMS_PLAINTEXT_REFUSED"
        ]

    @pytest.mark.spec("req-anchore-sbom-10")
    def test_not_asked_it_is_recorded_not_parsed_whatever_the_installation_allows(self, tmp_path, monkeypatch):
        monkeypatch.setenv(PLAINTEXT_SOURCES_ENV, "allow")
        ctx = run_against(monkeypatch, instance(), self._plain(tmp_path, monkeypatch, False))
        # Not parsed: the image installs nothing from it and the document names no source; a finding's own
        # package may still be created from the finding (create.packages_from_findings), which is not inventory.
        assert edges("INSTALLS_PACKAGE__computing_core") == []
        assert SbomDocument.objects.get(content_digest=CONTENT).authenticated_source == ""
        assert not [m for m in ctx.report.entries("warn") if m["message_code"].startswith("SBOMS_") and m["message_code"] != "SBOMS_NOT_PARSED"]

    @pytest.mark.spec("req-anchore-sbom-10")
    def test_over_tls_the_setting_changes_nothing(self, secrets, monkeypatch):
        monkeypatch.delenv(PLAINTEXT_SOURCES_ENV, raising=False)
        run_against(monkeypatch, instance(), with_settings(runconfig.config(), sbom__plaintext_sources=True))
        assert SbomDocument.objects.get(content_digest=CONTENT).authenticated_transport == "tls-verified"


RECORDED_ONLY = {"anchore-native: this plugin parses only CycloneDX": 1, "spdx: this plugin parses only CycloneDX": 1}


def not_parsed(ctx) -> dict[str, int]:
    """The warning's reasons, less the SPDX and native documents the fake instance always serves."""
    found = [m for m in ctx.report.entries("warn") if m["message_code"] == "SBOMS_NOT_PARSED"]
    reasons = found[0]["message_data"]["reasons"] if found else {}
    return {why: n for why, n in reasons.items() if why not in RECORDED_ONLY}


@pytest.mark.django_db
class TestEverySbomNotParsedIsWarned:
    """ANCHORE-4 (George's 0.5.0 field run, 2026-12-14): a document recorded and not parsed is never only in the
    scan run's not-read list; the run's diagnostics warn with a count per fixed reason (req-anchore-sbom-12)."""

    @pytest.mark.spec("req-anchore-sbom-12")
    def test_a_document_over_the_parsers_size_cap_is_warned_with_that_reason(self, secrets, monkeypatch):
        import tap_plugin.computing_core.sbom.parser as parser

        monkeypatch.setattr(parser, "MAX_BYTES", 64)
        ctx = run_against(monkeypatch, instance())
        assert not_parsed(ctx) == {"CycloneDX over the parser's size cap (computing_core)": 1}
        assert edges("FOUND_IN_SBOM__anchore") == []

    @pytest.mark.spec("req-anchore-sbom-12")
    def test_a_document_refused_for_size_is_parsed_by_a_later_run_under_a_larger_cap(self, secrets, monkeypatch):
        """Q120a raised the cap to 32 MiB: a document an earlier run recorded unparsed is parsed by the next run,
        with no reload (README, upgrading to the 32 MiB SBOM size cap)."""
        import tap_plugin.computing_core.sbom.parser as parser

        real_cap = parser.MAX_BYTES
        monkeypatch.setattr(parser, "MAX_BYTES", 64)
        run_against(monkeypatch, instance())
        assert edges("FOUND_IN_SBOM__anchore") == []
        # The first run left its unparsed row on the grid, so the second run meets it rather than a clean grid.
        assert SbomDocument.objects.filter(content_digest=CONTENT).exists()
        monkeypatch.setattr(parser, "MAX_BYTES", real_cap)
        ctx = run_against(monkeypatch, instance())
        assert not_parsed(ctx) == {}
        assert edges("FOUND_IN_SBOM__anchore") != []

    @pytest.mark.spec("req-anchore-sbom-12")
    def test_spdx_and_native_documents_are_warned_as_recorded_only(self, secrets, monkeypatch):
        ctx = run_against(monkeypatch, instance())
        (warning,) = [m for m in ctx.report.entries("warn") if m["message_code"] == "SBOMS_NOT_PARSED"]
        assert warning["message_data"] == {"not_parsed": 2, "reasons": RECORDED_ONLY}

    @pytest.mark.spec("req-anchore-sbom-12")
    def test_plain_http_refused_by_the_installation_is_warned_with_that_reason(self, tmp_path, monkeypatch):
        monkeypatch.setenv(PLAINTEXT_SOURCES_ENV, "refuse")
        ctx = run_against(monkeypatch, instance(), TestPlaintextSources()._plain(tmp_path, monkeypatch, True))
        assert not_parsed(ctx) == {
            f"plain http, and the installation refuses plaintext SBOM sources ({PLAINTEXT_SOURCES_ENV})": 1
        }

    @pytest.mark.spec("req-anchore-sbom-12")
    def test_plain_http_not_asked_is_warned_with_that_reason(self, tmp_path, monkeypatch):
        ctx = run_against(monkeypatch, instance(), TestPlaintextSources()._plain(tmp_path, monkeypatch, False))
        assert not_parsed(ctx) == {"plain http, and sbom.plaintext_sources is false": 1}

    @pytest.mark.spec("req-anchore-sbom-12")
    def test_a_parsed_document_is_not_warned(self, secrets, monkeypatch):
        assert not_parsed(run_against(monkeypatch, instance())) == {}


@pytest.mark.django_db
class TestTheSettingIsCheckedBeforeTheRunReads:
    @pytest.mark.spec("req-anchore-sbom-13")
    def test_asked_but_refused_by_the_installation_is_warned_before_any_image_is_read(self, tmp_path, monkeypatch):
        monkeypatch.setenv(PLAINTEXT_SOURCES_ENV, "refuse")
        server = instance()
        server.images = []
        ctx = run_against(monkeypatch, server, TestPlaintextSources()._plain(tmp_path, monkeypatch, True))
        codes = [m["message_code"] for m in ctx.report.entries("warn")]
        assert "SBOM_PLAINTEXT_SETTING_INEFFECTIVE" in codes
        assert codes.index("SBOM_PLAINTEXT_SETTING_INEFFECTIVE") == codes.index("PLAINTEXT_TRANSPORT") + 1

    @pytest.mark.spec("req-anchore-sbom-13")
    @pytest.mark.parametrize(("asked", "installation"), [(True, "allow"), (False, "refuse")])
    def test_otherwise_it_is_not_warned(self, tmp_path, monkeypatch, asked, installation):
        monkeypatch.setenv(PLAINTEXT_SOURCES_ENV, installation)
        ctx = run_against(monkeypatch, instance(), TestPlaintextSources()._plain(tmp_path, monkeypatch, asked))
        assert "SBOM_PLAINTEXT_SETTING_INEFFECTIVE" not in [m["message_code"] for m in ctx.report.entries("warn")]
