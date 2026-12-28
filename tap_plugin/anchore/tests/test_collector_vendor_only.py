"""The vulnerability filter is the operator's stated choice, sent on every read (req-anchore-vulnerability-filter, anchore-tap#128).

The fake instance behaves as Anchore's OpenAPI file (2.20.0) says the read does: a vulnerability the
vendor will not fix is left out unless the request sends vendor_only=false. The payloads are
spec-derived, not recorded from an instance.
"""

import socket

import pytest
import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration
from tap_plugin.anchore import credential as cred
from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector, require_vendor_only_setting
from tap_plugin.anchore.models.scan_run import AnchoreScanRun
from tap_plugin.anchore.tests import runconfig
from tap_plugin.anchore.tests.test_anchore_credential import data, write
from tap_plugin.anchore.tests.test_collector_package_joins import with_settings
from tap_plugin.anchore.tests.test_collector_run import DIGEST, Instance, findings, run_against, vuln

WONT_FIX = "CVE-2019-0001"


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("these tests must not open a socket")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def served(tmp_path, monkeypatch):
    """One envelope, served to the collector (the harness's secrets fixture, under its own name)."""
    write(tmp_path, "demo", data("basic"))
    runconfig.serve(monkeypatch, tmp_path)
    return tmp_path


def instance() -> Instance:
    """One fixable finding and one the vendor will not fix, which Anchore serves only with vendor_only=false."""
    return Instance(
        vulns=[vuln("CVE-2024-0001"), vuln(WONT_FIX, package="liby-2.1", path="/usr/lib/liby.so", will_not_fix=True)]
    )


def configured(vendor_only: bool):
    return with_settings(runconfig.config(), vulnerabilities__vendor_only=vendor_only)


def vuln_urls(server: Instance) -> list[str]:
    return [str(call.url) for call in server.transport.calls if "/vuln/all" in str(call.url)]


def filter_line(ctx) -> dict:
    (entry,) = [m for m in ctx.report.entries("info") if m["message_code"] == "VULNERABILITY_FILTER"]
    return entry


@pytest.mark.django_db
class TestTheFilterIsSent:
    def test_false_reads_the_will_not_fix_finding_and_marks_it(self, served, monkeypatch):
        server = instance()
        ctx = run_against(monkeypatch, server, configured(False))
        got = {vuln_id: f.will_not_fix for (vuln_id, _), f in findings().items()}
        assert got == {"CVE-2024-0001": None, WONT_FIX: True}
        assert vuln_urls(server) and all("vendor_only=false" in url for url in vuln_urls(server))
        assert filter_line(ctx)["message_data"] == {
            "vendor_only": False,
            "will_not_fix_read": 1,
            "will_not_fix_unobserved": 0,
        }

    def test_true_is_sent_as_stated_and_the_finding_is_left_out(self, served, monkeypatch):
        server = instance()
        ctx = run_against(monkeypatch, server, configured(True))
        assert {vuln_id for vuln_id, _ in findings()} == {"CVE-2024-0001"}
        assert vuln_urls(server) and all("vendor_only=true" in url for url in vuln_urls(server))
        assert filter_line(ctx)["message_data"]["vendor_only"] is True

    def test_the_read_retried_without_the_base_parameter_still_sends_the_filter(self, served, monkeypatch):
        server = instance()
        server.refuse_base = 400
        run_against(monkeypatch, server, configured(False))
        retried = [url for url in vuln_urls(server) if "base_digest" not in url]
        assert retried and all("vendor_only=false" in url for url in retried)
        assert {vuln_id: f.will_not_fix for (vuln_id, _), f in findings().items()}[WONT_FIX] is True

    def test_the_setting_is_recorded_on_the_scan_run(self, served, monkeypatch):
        run_against(monkeypatch, instance(), configured(False))
        assert AnchoreScanRun.objects.get().settings["vulnerabilities"] == {"vendor_only": False}


@pytest.mark.django_db
class TestResolution:
    def test_turning_the_filter_on_does_not_resolve_a_held_will_not_fix_finding(self, served, monkeypatch):
        """vendor_only=true hides such a finding, so its absence from the read is not an observation."""
        server = instance()
        run_against(monkeypatch, server, configured(False))
        ctx = run_against(monkeypatch, server, configured(True))
        states = {vuln_id: f.state for (vuln_id, _), f in findings().items()}
        assert states[WONT_FIX] == states["CVE-2024-0001"] == "current"
        assert filter_line(ctx)["message_data"]["will_not_fix_unobserved"] == 1

    def test_with_the_filter_off_a_will_not_fix_finding_that_is_gone_is_withdrawn(self, served, monkeypatch):
        server = instance()
        run_against(monkeypatch, server, configured(False))
        server.vulns[DIGEST] = [vuln("CVE-2024-0001")]
        run_against(monkeypatch, server, configured(False))
        assert {vuln_id: f.state for (vuln_id, _), f in findings().items()}[WONT_FIX] == "withdrawn"


class TestTheSettingIsRequired:
    def test_the_schema_refuses_settings_without_it(self):
        _, settings = runconfig.split({"account": "acct", "scope": {"running_only": True}})
        del settings["vulnerabilities"]
        with pytest.raises(cred.SettingsError):
            cred.credential_from(None, settings)  # type: ignore[arg-type]

    def test_the_schema_refuses_an_empty_vulnerabilities_object(self):
        _, settings = runconfig.split({"account": "acct", "scope": {"running_only": True}, "vulnerabilities": {}})
        settings["vulnerabilities"] = {}
        with pytest.raises(cred.SettingsError):
            cred.credential_from(None, settings)  # type: ignore[arg-type]

    def test_a_version_four_configuration_is_refused_naming_the_setting(self):
        assert AnchoreCollector.CONFIG_MIGRATIONS[5] is require_vendor_only_setting
        with pytest.raises(ValueError, match="vulnerabilities.vendor_only is now required"):
            require_vendor_only_setting({"account": "acct", "sbom": {"plaintext_sources": False}})

    @pytest.mark.parametrize("stated", [True, False])
    def test_a_configuration_that_states_it_passes_unchanged(self, stated):
        settings = {"account": "acct", "vulnerabilities": {"vendor_only": stated}}
        assert require_vendor_only_setting(dict(settings)) == settings
