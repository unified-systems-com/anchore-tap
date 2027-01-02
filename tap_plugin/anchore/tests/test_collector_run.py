"""The collector end to end against a canned instance: probe, self-test, image walk, one GRIFT batch.

No socket is opened. The instance is a path table served through the read-only client's transport,
the import is the real GRIFT importer, and the nodes are read back through the models. The payloads
are spec-derived from Anchore's OpenAPI file (2.20.0), not recorded from an instance.
"""

import socket

import pytest
import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration
from django.db.models import Count

from tap_cares.registry import get_collector
from tap_cares.run_context import CollectionContext
from tap_cares.run_report import seal
from tap_grid.models import Edge
from tap_plugin.anchore.client import ReadOnlyClient
from tap_plugin.anchore.collectors.anchore_collector import collector as collector_module
from tap_plugin.anchore.collectors.anchore_collector import decompose
from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector, AnchoreCollectorError
from tap_plugin.anchore.credential import scanner_key
from tap_plugin.anchore.models.finding import AnchoreFinding, package_key_for
from tap_plugin.anchore.models.scan_run import AnchoreScanRun
from tap_plugin.anchore.models.scanner import AnchoreScanner
from tap_plugin.anchore.tests.fakes import VENDOR, FakeTransport, response
from tap_plugin.anchore.tests.test_anchore_credential import data, write
from tap_plugin.anchore.tests import runconfig

DIGEST = "sha256:" + "ab" * 32
OTHER = "sha256:" + "cd" * 32
KEY = scanner_key(runconfig.INSTANCE, "acct")
SPEC = (VENDOR / "openapi-2.20.0.json").read_bytes()


def vuln(vuln_id="CVE-2024-0001", package="libx-1.0", path="/usr/lib/libx.so", omit=(), **over):
    entry = {"vuln": vuln_id, "severity": "High", "fix": "1.2.3", "package": package, "package_path": path, "package_name": "libx", **over}
    return {k: v for k, v in entry.items() if k not in omit}


class Instance:
    """A canned instance whose answers a test can change between runs."""

    def __init__(self, vulns=None, images=None, account="acct"):
        self.vulns = {DIGEST: vulns if vulns is not None else [vuln(), vuln("CVE-2024-0002", severity="Low", omit=("fix",))]}
        self.images = images if images is not None else [{"image_digest": DIGEST, "analysis_status": "analyzed"}]
        self.account = account
        self.failing: set[str] = set()
        #: The runtime inventory, empty unless a test fills it; and the ECS containers, served on page 1.
        self.inventory: list = []
        self.ecs: list = []
        self.transport = FakeTransport(default=None)
        self.transport.routes = {
            "/account": lambda r: response(200, {"name": self.account, "type": "user"}),
            "/status": lambda r: response(200, {"version": "5.1.0", "up": True}),
            "/system": lambda r: response(200, {"service_states": []}),
            "/system/feeds": lambda r: response(200, [{"dataset_name": "vulnerabilities", "enabled": True, "groups": [{"name": "debian:11", "last_sync": "2026-11-03T00:00:00Z"}]}]),
            "/openapi.json": lambda r: response(200, SPEC),
            "/images": lambda r: response(200, {"items": self.images}),
            "/inventories": lambda r: response(200, {"items": self.inventory}),
            "/ecs-containers": lambda r: response(200, {"containers": self.ecs if "page=1" in str(r.url) else []}),
        }
        #: The four Kubernetes lists, empty unless a test fills them, each served on page 1 under its wrapper key.
        self.kubernetes: dict[str, tuple[str, list]] = {"namespaces": ("namespaces", []), "nodes": ("namespaces", []), "pods": ("namespaces", []), "containers": ("containers", [])}
        for name in self.kubernetes:
            self.transport.routes[f"/kubernetes-{name}"] = self._kubernetes(name)
        self.sboms: dict[tuple[str, str], object] = {}
        #: Per image: the base digest the vulnerabilities response names, and the ancestors list.
        self.base: dict[str, str] = {}
        self.ancestors: dict[str, object] = {}
        #: Set to an HTTP status to make the instance turn down the base_digest parameter.
        self.refuse_base: int | None = None
        #: Policy evaluations by (digest, full tag); a tag with none answers 404.
        self.policy: dict[tuple[str, str], object] = {}
        #: VEX annotation entries by digest; an int answers with that status.
        self.vex: dict[str, object] = {}
        #: The malware content entries by digest; an int answers with that status. An image a test says nothing
        #: about answers as an instance with malware scanning off: one scanner, not enabled, no findings.
        self.malware: dict[str, object] = {}
        for digest in (DIGEST, OTHER):
            self.transport.routes[f"/images/{digest}/content/malware"] = self._malware(digest)
            self.transport.routes[f"/images/{digest}/ancestors"] = self._ancestors(digest)
            self.transport.routes[f"/images/{digest}/check"] = self._check(digest)
            self.transport.routes[f"/images/{digest}/vuln-annotations"] = self._vex(digest)
            self.transport.routes[f"/images/{digest}/vuln/all"] = self._vulns(digest)
            for fmt in ("native-json", "spdx-json", "cyclonedx-json"):
                self.transport.routes[f"/images/{digest}/sboms/{fmt}"] = self._sbom(digest, fmt)

    def _kubernetes(self, name):
        def answer(request):
            wrapper, rows = self.kubernetes[name]
            return response(200, {wrapper: rows if "page=1" in str(request.url) else []})

        return answer

    def _sbom(self, digest, fmt):
        def answer(request):
            body = self.sboms.get((digest, fmt))
            if body is None:
                body = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1, "metadata": {"timestamp": "2026-11-03T10:00:00Z"}, "components": [{"type": "library", "name": "libx", "version": "1.0", "purl": "pkg:deb/debian/libx@1.0"}, {"type": "library", "name": "liby", "version": "2.1", "purl": "pkg:deb/debian/liby@2.1"}]} if fmt == "cyclonedx-json" else {"format": fmt, "digest": digest}
            return response(200, body)

        return answer

    def _vulns(self, digest):
        def answer(request):
            if digest in self.failing:
                return response(500, {"detail": "boom"})
            if self.refuse_base is not None and "base_digest" in str(request.url):
                return response(self.refuse_base, {"detail": "unknown parameter"})
            vulns = self.vulns.get(digest, [])
            if "vendor_only=false" not in str(request.url):
                # Anchore's own default is vendor_only=true: what the vendor will not fix is left out
                # unless the request says otherwise (OpenAPI 2.20.0, the vulnerabilities read).
                vulns = [v for v in vulns if not (isinstance(v, dict) and v.get("will_not_fix") is True)]
            body = {"image_digest": digest, "vulnerabilities": vulns}
            if digest in self.base and "base_digest=auto" in str(request.url):
                body["base_digest"] = self.base[digest]
            return response(200, body)

        return answer

    def _malware(self, digest):
        def answer(request):
            body = self.malware.get(digest, [{"enabled": False, "findings": [], "metadata": {}, "scanner": "clamav"}])
            return response(body, {"detail": "boom"}) if isinstance(body, int) else response(200, {"content": body, "content_type": "malware", "image_digest": digest})

        return answer

    def _vex(self, digest):
        def answer(request):
            body = self.vex.get(digest, [])
            return response(body, {"detail": "boom"}) if isinstance(body, int) else response(200, {"items": body})

        return answer

    def _check(self, digest):
        def answer(request):
            from urllib.parse import parse_qs, urlsplit

            asked = parse_qs(urlsplit(str(request.url)).query)
            body = self.policy.get((digest, asked.get("tag", [""])[0]))
            if body is None:
                return response(404, {"detail": "no evaluation"})
            return response(body, {"detail": "boom"}) if isinstance(body, int) else response(200, body)

        return answer

    def _ancestors(self, digest):
        def answer(request):
            body = self.ancestors.get(digest, [])
            return response(body, {"detail": "boom"}) if isinstance(body, int) else response(200, body)

        return answer


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("these tests must not open a socket")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def secrets(tmp_path, monkeypatch):
    write(tmp_path, "demo", data("basic"))
    runconfig.serve(monkeypatch, tmp_path)
    return tmp_path


def run_against(monkeypatch, instance: Instance, config=None) -> CollectionContext:
    monkeypatch.setattr(collector_module, "ReadOnlyClient", lambda credential: ReadOnlyClient(credential, transport=instance.transport, sleep=lambda s: None))
    config = config if config is not None else runconfig.config()
    ctx = runconfig.JoblessContext(config, collector_class=AnchoreCollector, registry_key="anchore:anchore", run=None)
    AnchoreCollector(config).run(ctx)
    return ctx


def findings():
    return {(f.vulnerability_id, f.target_key): f for f in AnchoreFinding.objects.all()}


@pytest.mark.django_db
class TestFirstRun:
    def test_writes_the_scanner_the_run_and_the_findings_as_returned(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance())
        scanner = AnchoreScanner.objects.get()
        assert scanner.scanner_key == KEY and scanner.reported_version == "5.1.0"
        run = AnchoreScanRun.objects.get()
        assert run.scanner_key == KEY and run.selftest_verdict == "pass"
        assert run.scopes_read[:2] == ["source:images", f"image:{DIGEST}"] and len(run.scopes_read) == 11 and f"vex:{DIGEST}" in run.scopes_read and f"malware:{DIGEST}" in run.scopes_read and run.scopes_not_read == []
        assert run.scopes_read[-3:] == ["source:inventories", "source:ecs-containers", "create:kubernetes"]
        assert run.status == {"version": "5.1.0", "up": True} and isinstance(run.feeds, list)
        found = findings()
        assert set(found) == {("CVE-2024-0001", DIGEST), ("CVE-2024-0002", DIGEST)}
        high, low = found[("CVE-2024-0001", DIGEST)], found[("CVE-2024-0002", DIGEST)]
        assert (high.severity, high.fix, high.state, high.last_seen_run_id) == ("High", "1.2.3", "current", str(run.tap_run_id))
        assert high.package_key == package_key_for("libx-1.0", "/usr/lib/libx.so")
        # A key the response did not carry is unobserved: null, never "None" or "".
        assert low.fix is None and high.is_kev is None and high.will_not_fix is None and high.epss is None

    def test_the_run_is_linked_to_its_scanner(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance())
        edge = Edge.objects.get(edge_type="RUN_OF_SCANNER__anchore")
        assert edge.from_entity.entity_type == "anchore__anchore_scan_run" and edge.to_entity.entity_type == "anchore__anchore_scanner"

    def test_only_get_requests_are_made(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance)
        assert instance.transport.calls and {c.method for c in instance.transport.calls} == {"GET"}

    def test_an_image_still_being_analyzed_is_not_read_and_is_listed(self, secrets, monkeypatch):
        instance = Instance(images=[{"image_digest": DIGEST, "analysis_status": "analyzed"}, {"image_digest": OTHER, "analysis_status": "analyzing"}])
        run_against(monkeypatch, instance)
        run = AnchoreScanRun.objects.get()
        assert [n["scope"] for n in run.scopes_not_read] == [f"image:{OTHER}"]
        assert not any(f"{OTHER}/vuln/all" in c.url for c in instance.transport.calls)


@pytest.mark.django_db
class TestLaterRuns:
    def test_the_same_data_twice_is_one_set_of_nodes(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance)
        run_against(monkeypatch, instance)
        assert AnchoreFinding.objects.count() == 2 and AnchoreScanner.objects.count() == 1 and AnchoreScanRun.objects.count() == 2
        keys = ("scanner_key", "vulnerability_id", "target_kind", "target_key", "package_key")
        assert AnchoreFinding.objects.values(*keys).annotate(n=Count("id")).filter(n__gt=1).count() == 0
        latest = AnchoreScanRun.objects.order_by("-finished_at").first()
        assert {f.last_seen_run_id for f in AnchoreFinding.objects.all()} == {str(latest.tap_run_id)}

    def test_a_finding_a_successful_read_no_longer_reports_is_withdrawn_not_deleted(self, secrets, monkeypatch):
        """req-anchore-states-6: absent from a successful read is withdrawn, not_returned, never resolved."""
        instance = Instance()
        run_against(monkeypatch, instance)
        first_run = str(AnchoreScanRun.objects.get().tap_run_id)
        instance.vulns[DIGEST] = [vuln()]
        run_against(monkeypatch, instance)
        second = AnchoreScanRun.objects.order_by("-finished_at").first()
        found = findings()
        gone = found[("CVE-2024-0002", DIGEST)]
        assert (gone.state, gone.withdrawal_reason) == ("withdrawn", "not_returned")
        assert gone.withdrawn_at == second.started_at.isoformat()
        assert gone.severity == "Low" and gone.last_seen_run_id == first_run
        kept = found[("CVE-2024-0001", DIGEST)]
        assert (kept.state, kept.withdrawal_reason, kept.withdrawn_at) == ("current", None, None)

    def test_a_withdrawn_finding_reported_again_is_current_again(self, secrets, monkeypatch):
        """req-anchore-states-6: a finding Anchore reports again reopens, and its reason and time are cleared."""
        instance = Instance()
        run_against(monkeypatch, instance)
        both = list(instance.vulns[DIGEST])
        instance.vulns[DIGEST] = [vuln()]
        run_against(monkeypatch, instance)
        assert findings()[("CVE-2024-0002", DIGEST)].state == "withdrawn"
        instance.vulns[DIGEST] = both
        run_against(monkeypatch, instance)
        back = findings()[("CVE-2024-0002", DIGEST)]
        assert (back.state, back.withdrawal_reason, back.withdrawn_at) == ("current", None, None)
        assert AnchoreFinding.objects.count() == 2

    def test_a_read_that_failed_leaves_the_findings_untouched_and_says_so(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance)
        instance.failing.add(DIGEST)
        instance.vulns[DIGEST] = []
        ctx = run_against(monkeypatch, instance)
        assert {f.state for f in AnchoreFinding.objects.all()} == {"current"}
        latest = AnchoreScanRun.objects.order_by("-finished_at").first()
        assert [n["scope"] for n in latest.scopes_not_read] == [f"image:{DIGEST}"] and "source:images" in latest.scopes_read and f"image:{DIGEST}" not in latest.scopes_read
        assert any(w["message_code"] == "IMAGE_NOT_READ" for w in ctx.report.entries("warn"))

    def test_an_image_that_leaves_the_list_is_not_treated_as_cleared(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance)
        instance.images = []
        run_against(monkeypatch, instance)
        assert {f.state for f in AnchoreFinding.objects.all()} == {"current"}
        latest = AnchoreScanRun.objects.order_by("-finished_at").first()
        assert [n["scope"] for n in latest.scopes_not_read] == [f"image:{DIGEST}"] and "no longer in the image list" in latest.scopes_not_read[0]["reason"]

    def test_an_image_with_no_vulnerabilities_is_observed_empty_and_withdraws_its_findings(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance)
        instance.vulns[DIGEST] = []
        ctx = run_against(monkeypatch, instance)
        assert {f.state for f in AnchoreFinding.objects.all()} == {"withdrawn"}
        assert "2 withdrawn" in ctx.report.summary


@pytest.mark.django_db
class TestWhatIsRefused:
    def test_a_different_account_stops_the_scanner_and_writes_nothing(self, secrets, monkeypatch):
        with pytest.raises(AnchoreCollectorError):
            run_against(monkeypatch, Instance(account="someone-else"))
        assert AnchoreScanner.objects.count() == AnchoreScanRun.objects.count() == AnchoreFinding.objects.count() == 0

    def test_an_instance_that_stops_describing_its_api_is_an_error_and_writes_nothing(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance)
        before = (AnchoreScanRun.objects.count(), AnchoreFinding.objects.count())
        instance.transport.routes["/openapi.json"] = lambda r: response(404, {"detail": "gone"})
        with pytest.raises(AnchoreCollectorError):
            run_against(monkeypatch, instance)
        assert (AnchoreScanRun.objects.count(), AnchoreFinding.objects.count()) == before

    def test_no_credential_is_an_error_not_an_empty_success(self, tmp_path, monkeypatch):
        runconfig.serve(monkeypatch, tmp_path)
        instance = Instance()
        with pytest.raises(AnchoreCollectorError, match="not loaded"):
            run_against(monkeypatch, instance, runconfig.config("missing", settings=runconfig.split(data())[1]))
        assert instance.transport.calls == [] and AnchoreScanner.objects.count() == 0

    def test_a_secret_ref_outside_scope_anchore_is_refused_before_it_is_resolved(self, secrets, monkeypatch):
        """Core checks the envelope's kind only; a valid-looking envelope in another scope is still not read."""
        resolved = []
        monkeypatch.setattr(collector_module, "resolve_secret", lambda ref: resolved.append(ref))
        instance = Instance()
        with pytest.raises(AnchoreCollectorError, match="scope"):
            run_against(monkeypatch, instance, runconfig.config("demo", secret_ref="other:demo"))
        assert resolved == [] and instance.transport.calls == []

    def test_settings_the_schema_refuses_are_an_error_before_any_request(self, secrets, monkeypatch):
        instance = Instance()
        settings = runconfig.split(data())[1]
        del settings["limits"]
        with pytest.raises(AnchoreCollectorError, match="settings"):
            run_against(monkeypatch, instance, runconfig.config("demo", settings=settings))
        assert instance.transport.calls == [] and AnchoreScanner.objects.count() == 0

    def test_the_configured_account_is_confirmed_with_core_before_any_batch(self, secrets, monkeypatch):
        """req-tap-cares-runconfig-credential-6: GET /account named the account, so the run confirms it."""
        confirmed = []
        monkeypatch.setattr(CollectionContext, "confirm_account", lambda self, identity: confirmed.append(identity))
        ctx = run_against(monkeypatch, Instance())
        assert confirmed == ["acct"]
        assert "ACCOUNT_CONFIRMED" in [i["message_code"] for i in ctx.report.entries("info")]

    def test_the_scan_run_records_the_configuration_its_settings_came_from(self, secrets, monkeypatch):
        """req-anchore-run-configuration-5."""
        config = runconfig.config()
        run_against(monkeypatch, Instance(), config)
        recorded = AnchoreScanRun.objects.get().settings
        assert recorded["run_configuration"] == {"entity_id": str(config.run_configuration_entity_id), "version": 1}
        assert recorded["limits"] == {"max_response_mib": 64, "max_batch_rows": 5000, "run_time": {"kind": "unlimited"}, "max_concurrent_requests": 4}

    def test_an_account_core_refuses_ends_the_run_before_any_batch(self, secrets, monkeypatch):
        from tap_cares.run_record import AccountMismatchError

        def refuse(self, identity):
            raise AccountMismatchError("misconfigured: another account")

        monkeypatch.setattr(CollectionContext, "confirm_account", refuse)
        with pytest.raises(AccountMismatchError):
            run_against(monkeypatch, Instance())
        assert AnchoreScanner.objects.count() == AnchoreFinding.objects.count() == 0

    def test_an_image_list_that_cannot_be_read_or_has_the_wrong_shape_writes_nothing(self, secrets, monkeypatch):
        for answer in (response(500, {"detail": "boom"}), response(200, {"items": "not-a-list"}), response(200, b"not json")):
            instance = Instance()
            instance.transport.routes["/images"] = lambda r, a=answer: a
            with pytest.raises(AnchoreCollectorError):
                run_against(monkeypatch, instance)
        assert AnchoreScanner.objects.count() == AnchoreScanRun.objects.count() == AnchoreFinding.objects.count() == 0

    def test_a_vulnerability_response_in_the_wrong_shape_stops_the_scanner_and_writes_nothing(self, secrets, monkeypatch):
        instance = Instance()
        instance.transport.routes[f"/images/{DIGEST}/vuln/all"] = lambda r: response(200, {"vulnerabilities": "nope"})
        with pytest.raises(AnchoreCollectorError):
            run_against(monkeypatch, instance)
        assert AnchoreScanner.objects.count() == AnchoreScanRun.objects.count() == AnchoreFinding.objects.count() == 0

    def test_each_configuration_is_its_own_run_and_a_failing_one_writes_nothing(self, tmp_path, monkeypatch):
        write(tmp_path, "good", data("basic"))
        write(tmp_path, "bad", data("basic", base_url="https://other.example:8228/v2"))
        runconfig.serve(monkeypatch, tmp_path)
        with pytest.raises(AnchoreCollectorError):
            run_against(monkeypatch, Instance(account="not-the-account"), runconfig.config("bad"))
        assert AnchoreScanner.objects.count() == 0
        ctx = run_against(monkeypatch, Instance(), runconfig.config("good"))
        assert AnchoreScanner.objects.get().scanner_key == KEY
        assert ctx.report.entries("error") == []

    def test_a_value_the_model_cannot_hold_is_stored_unobserved_and_listed(self, secrets, monkeypatch):
        ctx = run_against(monkeypatch, Instance(vulns=[vuln(fix="x" * 600)]))
        assert AnchoreFinding.objects.get().fix is None
        dropped = next(w for w in ctx.report.entries("warn") if w["message_code"] == "FIELDS_DROPPED")
        assert dropped["message_data"]["values"] == [{"vulnerability": "CVE-2024-0001", "field": "fix", "reason": "longer than 512 characters", "effect": "stored as unobserved"}]

    def test_an_assertion_repeated_in_one_response_is_one_finding(self, secrets, monkeypatch):
        ctx = run_against(monkeypatch, Instance(vulns=[vuln(), vuln()]))
        assert AnchoreFinding.objects.count() == 1
        assert any(w["message_data"].get("duplicates") == 1 for w in ctx.report.entries("warn") if w["message_code"] == "ENTRIES_NOT_STORED")

    def test_an_entry_without_an_identifier_is_counted_not_stored(self, secrets, monkeypatch):
        ctx = run_against(monkeypatch, Instance(vulns=[{"severity": "High"}, vuln()]))
        assert AnchoreFinding.objects.count() == 1
        assert any(w["message_data"].get("skipped") == 1 for w in ctx.report.entries("warn") if w["message_code"] == "ENTRIES_NOT_STORED")


@pytest.mark.django_db
class TestIdentityIsNeverGuessed:
    def test_an_entry_whose_package_cannot_be_held_is_not_stored_rather_than_stored_under_a_null_identity(self):
        # The response check already refuses a wrong-typed package, so this is the second line: a value the model
        # cannot hold must never become a null that makes two different packages one assertion.
        dropped: list = []
        assert decompose.finding_fields(vuln(package_path=7), KEY, DIGEST, "run", dropped) is None
        assert dropped == [{"vulnerability": "CVE-2024-0001", "field": "package_path", "reason": "not the form the model holds", "effect": "entry not stored"}]

    def test_a_read_with_an_entry_that_could_not_be_stored_resolves_nothing(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance)
        instance.vulns[DIGEST] = [{"severity": "High"}]
        run_against(monkeypatch, instance)
        # The earlier findings are still current: an entry that could not be stored proves nothing about absence.
        assert {f.state for f in AnchoreFinding.objects.all()} == {"current"} and AnchoreFinding.objects.count() == 2
        latest = AnchoreScanRun.objects.order_by("-finished_at").first()
        assert [n["scope"] for n in latest.scopes_not_read] == [f"resolution:{DIGEST}"]

    def test_a_digest_listed_twice_is_read_once(self, secrets, monkeypatch):
        instance = Instance(images=[{"image_digest": DIGEST, "analysis_status": "analyzed"}, {"image_digest": DIGEST, "analysis_status": "analyzed"}])
        ctx = run_against(monkeypatch, instance)
        assert AnchoreFinding.objects.count() == 2
        assert sum(c.url.endswith(f"{DIGEST}/vuln/all?vendor_only=false&base_digest=auto") for c in instance.transport.calls) == 1
        assert any(w["message_code"] == "IMAGES_REPEATED" for w in ctx.report.entries("warn"))

    def test_a_later_analyzed_entry_for_a_digest_listed_as_analyzing_is_still_read(self, secrets, monkeypatch):
        instance = Instance(images=[{"image_digest": DIGEST, "analysis_status": "analyzing"}, {"image_digest": DIGEST, "analysis_status": "analyzed"}])
        run_against(monkeypatch, instance)
        assert AnchoreFinding.objects.count() == 2 and AnchoreScanRun.objects.get().scopes_not_read == []

    @pytest.mark.parametrize("hostile", ["../../account", "x/../../account", "a?b=c", "a#b", "a\r\nHost: evil", "https://evil.example/x", "%2e%2e/account"])
    def test_a_hostile_digest_never_redirects_the_per_image_request(self, secrets, monkeypatch, hostile):
        instance = Instance(images=[{"image_digest": hostile, "analysis_status": "analyzed"}])
        try:
            run_against(monkeypatch, instance)
        except AnchoreCollectorError:
            pass
        paths = [c.url.split("/v2", 1)[-1] for c in instance.transport.calls]
        # Everything after the probe and the image list stays under /images/<one quoted segment>/{vuln/all,sboms/<format>};
        # the only query the client adds itself is the vendor filter and the base-image parameter, and a digest that is not
        # one reads no ancestors.
        walked = [p.removesuffix("?vendor_only=false&base_digest=auto") for p in paths if p.startswith("/images/") and p != "/images"]
        assert all("?" not in p and p.count("/") == 4 and (p.endswith("/vuln/all") or "/sboms/" in p) for p in walked)
        assert paths.count("/account") == 1 and not any("evil" in c.url.split("/v2", 1)[0] for c in instance.transport.calls)

    def test_image_list_entries_without_a_usable_digest_are_listed_not_skipped_silently(self, secrets, monkeypatch):
        instance = Instance(images=[{"image_digest": DIGEST, "analysis_status": "analyzed"}, {"analysis_status": "analyzed"}, {"image_digest": "", "analysis_status": "analyzed"}])
        ctx = run_against(monkeypatch, instance)
        latest = AnchoreScanRun.objects.get()
        assert [n["scope"] for n in latest.scopes_not_read] == ["source:images:entries"] and "2 entry(ies)" in latest.scopes_not_read[0]["reason"]
        assert any(w["message_code"] == "IMAGES_NOT_READ" for w in ctx.report.entries("warn"))


@pytest.mark.django_db
def test_the_collector_is_registered_and_its_self_test_reports_the_configuration(secrets):
    assert get_collector("anchore:anchore") is AnchoreCollector
    assert AnchoreCollector.self_test(runconfig.config()).to_dict()["checks"][0]["code"] == "CONFIGURED"
    missing = AnchoreCollector.self_test(runconfig.config("demo", secret_ref="anchore:missing")).to_dict()["checks"][0]
    assert missing["code"] == "NOT_CONFIGURED" and "not loaded" in missing["message"]


@pytest.mark.django_db
class TestOneInstanceTwoAddresses:
    """anchore-tap#106: the same instance reached at another address is one scanner, and the run says the address moved."""

    @pytest.mark.spec("req-anchore-connection-7")
    def test_a_second_address_is_the_same_scanner_and_is_reported(self, tmp_path, monkeypatch):
        write(tmp_path, "one", data("basic", base_url="https://anchore.example:8228/v2"))
        runconfig.serve(monkeypatch, tmp_path)
        first = run_against(monkeypatch, Instance())
        assert "INSTANCE_ADDRESS_CHANGED" not in [w["message_code"] for w in first.report.entries("warn")]
        findings = set(AnchoreFinding.objects.values_list("pk", flat=True))

        write(tmp_path, "one", data("basic", base_url="https://localhost:3080/v2"))
        second = run_against(monkeypatch, Instance())
        moved = [w for w in second.report.entries("warn") if w["message_code"] == "INSTANCE_ADDRESS_CHANGED"]
        assert len(moved) == 1
        assert AnchoreScanner.objects.get().api_root == "https://localhost:3080/v2"
        assert set(AnchoreFinding.objects.values_list("pk", flat=True)) == findings


@pytest.mark.django_db
class TestIdentityDrift:
    """IR4 (owner rulings ID3/ID5, 2026-12-07): a run that reaches the instance at another address writes what it reads,
    resolves nothing by absence, and ends partial with reason identity_drift; the next run at that address resolves."""

    def _current(self):
        return set(AnchoreFinding.objects.filter(state="current").values_list("vulnerability_id", flat=True))

    @pytest.mark.spec("req-anchore-connection-7")
    def test_a_drift_run_holds_and_the_next_run_resolves(self, tmp_path, monkeypatch):
        write(tmp_path, "one", data("basic", base_url="https://anchore.example:8228/v2"))
        runconfig.serve(monkeypatch, tmp_path)
        run_against(monkeypatch, Instance())
        assert self._current() == {"CVE-2024-0001", "CVE-2024-0002"}

        # The address moves and the low finding is gone from the read: held, not resolved.
        write(tmp_path, "one", data("basic", base_url="https://localhost:3080/v2"))
        drift = sealed_after(monkeypatch, Instance(vulns=[vuln()]))
        assert self._current() == {"CVE-2024-0001", "CVE-2024-0002"}
        (scope,) = drift.report["scopes"]
        assert (scope["status"], scope["reason"]) == ("partial", "identity_drift")
        assert drift.conclusion == "partial"
        assert AnchoreScanner.objects.get().api_root == "https://localhost:3080/v2"

        # Same address again: no drift, and the absent finding resolves as usual.
        settled = sealed_after(monkeypatch, Instance(vulns=[vuln()]))
        assert self._current() == {"CVE-2024-0001"}
        (scope,) = settled.report["scopes"]
        assert scope["status"] == "complete"


@pytest.mark.django_db
class TestPlainHttp:
    def test_an_http_instance_is_read_and_every_run_says_it_is_unencrypted(self, tmp_path, monkeypatch):
        write(tmp_path, "plain", data("basic", base_url="http://anchore.example:8228/v2"))
        runconfig.serve(monkeypatch, tmp_path)
        instance = Instance()
        ctx = run_against(monkeypatch, instance)
        assert AnchoreScanner.objects.get().api_root == "http://anchore.example:8228/v2"
        assert AnchoreFinding.objects.count() == 2
        assert [w["message_code"] for w in ctx.report.entries("warn")].count("PLAINTEXT_TRANSPORT") == 1
        assert all(c.url.startswith("http://") for c in instance.transport.calls)

    def test_an_https_instance_raises_no_such_warning(self, secrets, monkeypatch):
        ctx = run_against(monkeypatch, Instance())
        assert "PLAINTEXT_TRANSPORT" not in [w["message_code"] for w in ctx.report.entries("warn")]


def sealed_after(monkeypatch, instance: Instance, config=None):
    """Run once and seal the report as core's close would; a raise is sealed as raised."""
    config = config if config is not None else runconfig.config()
    ctx = runconfig.JoblessContext(config, collector_class=AnchoreCollector, registry_key="anchore:anchore", run=None)
    monkeypatch.setattr(collector_module, "ReadOnlyClient", lambda credential: ReadOnlyClient(credential, transport=instance.transport, sleep=lambda s: None))
    try:
        AnchoreCollector(config).run(ctx)
    except Exception:  # noqa: BLE001 — the test reads how core seals a raised run
        return seal(ctx.report, raised=True)
    return seal(ctx.report)


@pytest.mark.django_db
class TestRunReport:
    """req-anchore-run-report: the run reports one account scope through the context core hands it."""

    def test_a_full_read_is_one_complete_account_scope(self, secrets, monkeypatch):
        done = sealed_after(monkeypatch, Instance())
        assert done.valid and (done.status, done.conclusion, done.conclusion_reason) == ("complete", "complete", "")
        assert done.report["scopes_declared"] == "declared"
        assert [(s["kind"], s["key"], s["status"]) for s in done.report["scopes"]] == [("account", "acct", "complete")]
        assert done.report["counts"]["component"]["findings"] == 2 and done.report["counts"]["component"]["images_read"] == 1
        assert done.report["summary"].startswith("anchore:demo: 2 finding(s)")

    def test_an_image_that_was_not_read_makes_the_scope_partial(self, secrets, monkeypatch):
        instance = Instance()
        instance.failing.add(DIGEST)
        done = sealed_after(monkeypatch, instance)
        assert (done.status, done.conclusion, done.conclusion_reason) == ("complete", "partial", "scope_partial")
        (scope,) = done.report["scopes"]
        assert (scope["status"], scope["reason"]) == ("partial", "image_not_read") and "IMAGE_NOT_READ" in scope["message"]

    @pytest.mark.parametrize(
        ("knob", "code"),
        [("vex", "VEX_NOT_READ"), ("ancestors", "ANCESTORS_NOT_READ")],
    )
    def test_any_per_image_read_that_did_not_return_makes_the_scope_partial(self, secrets, monkeypatch, knob, code):
        """A VEX or ancestor read that failed is a lost read like an image's, not a warning about the data."""
        instance = Instance()
        getattr(instance, knob)[DIGEST] = 500
        done = sealed_after(monkeypatch, instance)
        assert (done.status, done.conclusion) == ("complete", "partial")
        (scope,) = done.report["scopes"]
        assert (scope["status"], scope["reason"]) == ("partial", code.lower()) and code in scope["message"]

    def test_an_account_core_refuses_fails_the_scope_and_raises_cores_error(self, secrets, monkeypatch):
        """The scope is closed failed / account_mismatch, and core's own error is raised again unchanged."""
        from tap_cares.run_record import AccountMismatchError

        def refuse(self, identity):
            raise AccountMismatchError("misconfigured: another account")

        monkeypatch.setattr(CollectionContext, "confirm_account", refuse)
        config = runconfig.config()
        ctx = runconfig.JoblessContext(config, collector_class=AnchoreCollector, registry_key="anchore:anchore", run=None)
        instance = Instance()
        monkeypatch.setattr(collector_module, "ReadOnlyClient", lambda credential: ReadOnlyClient(credential, transport=instance.transport, sleep=lambda s: None))
        with pytest.raises(AccountMismatchError):
            AnchoreCollector(config).run(ctx)
        done = seal(ctx.report, raised=True)
        assert done.valid and (done.status, done.conclusion) == ("failed", "failed")
        (scope,) = done.report["scopes"]
        assert (scope["status"], scope["reason"]) == ("failed", "account_mismatch")

    def test_warnings_that_lose_no_read_leave_the_scope_complete(self, secrets, monkeypatch):
        instance = Instance(images=[{"image_digest": DIGEST, "analysis_status": "analyzed"}, {"image_digest": DIGEST, "analysis_status": "analyzed"}])
        done = sealed_after(monkeypatch, instance)
        assert "IMAGES_REPEATED" in done.report["counts"]["diagnostics"]["warn"]["by_code"]
        assert done.conclusion == "complete"

    def test_a_skipped_scanner_fails_its_scope_and_the_run(self, secrets, monkeypatch):
        done = sealed_after(monkeypatch, Instance(account="someone-else"))
        assert (done.status, done.conclusion, done.conclusion_reason) == ("failed", "failed", "error")
        (scope,) = done.report["scopes"]
        assert (scope["status"], scope["reason"]) == ("failed", "scanner_skipped")
        assert done.report["summary"] == "The scanner could not be read; nothing was written."

    def test_a_configuration_that_cannot_be_used_raises_before_declaring_a_scope(self, tmp_path, monkeypatch):
        runconfig.serve(monkeypatch, tmp_path)
        done = sealed_after(monkeypatch, Instance(), runconfig.config("missing", settings=runconfig.split(data())[1]))
        assert (done.status, done.conclusion_reason) == ("failed", "error") and done.report["scopes_declared"] == "undeclared"
        assert "NOT_CONFIGURED" in done.report["counts"]["diagnostics"]["error"]["by_code"]


def fired_through_core(monkeypatch, instance: Instance):
    """Fire the registered collector the way the scheduler does: core builds the context, runs, seals and closes.

    The configuration is created through core's service, so its settings schema is checked by core as in
    production, and the envelope is registered with core, which resolves and validates it at run start
    (req-tap-cares-runconfig-credential-2).
    """
    from pathlib import Path

    from tap_auth.actors import BOOTLOADER, SCHEDULER, acting_as, get_builtin_actor
    from tap_cares.models import Collector
    from tap_cares.registry import reconcile_collector_nodes
    from tap_cares.secrets.models import Secret, SecretRef
    from tap_cares.secrets.registry import secret_registry
    from tap_cares.services import run_collection
    from tap_cares.services.run_configuration import create_run_configuration
    from tap_grid.caller_context import CallerContext

    monkeypatch.setattr(collector_module, "ReadOnlyClient", lambda credential: ReadOnlyClient(credential, transport=instance.transport, sleep=lambda s: None))
    reconcile_collector_nodes()
    collector = Collector.objects.get(collector_registry="anchore:anchore")
    config = runconfig.config()
    scope, key = config.secret_ref.split(":", 1)
    kind, data, _ = runconfig.envelope(key)
    saved = secret_registry.all()
    secret_registry.register(key, Secret(SecretRef(scope=scope, key=key), kind, "test", data, {}, Path("/dev/null")), scope=scope)
    try:
        with acting_as(get_builtin_actor(BOOTLOADER)):
            configuration = create_run_configuration(component="anchore:anchore", name="demo", settings=config.settings, secret_ref=config.secret_ref, reconcile_authority=False, reconcile_budget=0)
        with acting_as(get_builtin_actor(SCHEDULER)):
            job = run_collection(collector, run_configuration=configuration, caller_context=CallerContext(), manual_run=True, manual_run_source="test")
    finally:
        secret_registry._reset_for_testing(saved)
    job.refresh_from_db()
    return job


@pytest.mark.django_db
class TestThroughCore:
    """req-anchore-run-report: the report core persists on the job when it fires the collector itself."""

    def test_a_full_read_closes_the_job_complete_with_one_complete_account_scope(self, secrets, monkeypatch):
        job = fired_through_core(monkeypatch, Instance())
        assert (job.status, job.conclusion) == ("complete", "complete"), job.report
        assert [(s["kind"], s["key"], s["status"]) for s in job.report["scopes"]] == [("account", "acct", "complete")]
        assert len(findings()) == 2

    @pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
    def test_the_scan_run_is_run_minted_and_the_run_inspection_lists_it(self, secrets, monkeypatch):
        """req-tap-cares-run-id: core stamps the run record with the job's id, and everything the run saw names the same id."""
        from tap_cares.runs import is_run_minted
        from tap_cares.services.run_inspect import inspect_runs

        assert is_run_minted(AnchoreScanRun)
        job = fired_through_core(monkeypatch, Instance())
        assert (job.status, job.conclusion) == ("complete", "complete"), job.report
        # The collector sent no run id; core filled the stamp with the run's id.
        run = AnchoreScanRun.objects.get()
        assert run.tap_run_id == job.entity_id and AnchoreScanRun.NATURAL_KEY == ("scanner_key", "tap_run_id")
        assert {f.last_seen_run_id for f in AnchoreFinding.objects.all()} == {str(job.entity_id)}
        (inspected,) = inspect_runs(job_id=job.entity_id)
        assert inspected.run_id == job.entity_id
        assert inspected.minted_by_type == {"anchore__anchore_scan_run": 1}
        (node,) = inspected.minted
        assert node["entity_id"] == str(run.entity_id)

    def test_the_collector_sends_no_run_id_of_its_own(self):
        node = decompose.scan_run_node("r", KEY, "job-id", scopes_read=[])
        assert "run_id" not in node["node"] and "tap_run_id" not in node["node"]

    def test_an_image_not_read_closes_the_job_partial_and_keeps_what_was_read(self, secrets, monkeypatch):
        instance = Instance(images=[{"image_digest": DIGEST, "analysis_status": "analyzed"}, {"image_digest": OTHER, "analysis_status": "analyzed"}])
        instance.vulns[OTHER] = [vuln("CVE-2024-0009")]
        instance.failing.add(DIGEST)
        job = fired_through_core(monkeypatch, instance)
        assert (job.status, job.conclusion) == ("complete", "partial"), job.report
        (scope,) = job.report["scopes"]
        assert (scope["status"], scope["reason"]) == ("partial", "image_not_read")
        assert {f.vulnerability_id for f in findings().values()} == {"CVE-2024-0009"}
