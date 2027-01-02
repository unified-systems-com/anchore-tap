"""limits.max_concurrent_requests: several requests open at once, and the same run (req-anchore-limits-10 to -14).

The same canned instance as ``test_collector_run``, with more images. Where a test needs two requests
open at the same moment it holds them at a barrier, so nothing here depends on how fast a thread runs.
"""

import threading

import pytest
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration
from django.db import transaction

import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
from tap_plugin.anchore import credential as cred
from tap_plugin.anchore.collectors.anchore_collector import (
    collector as collector_module,
)
from tap_plugin.anchore.models.finding import AnchoreFinding
from tap_plugin.anchore.tests import runconfig
from tap_plugin.anchore.tests.fakes import response
from tap_plugin.anchore.tests.test_anchore_credential import data, envelope
from tap_plugin.anchore.tests.test_collector_run import (  # noqa: F401 — no_sockets is autouse
    DIGEST,
    OTHER,
    Instance,
    no_sockets,
    run_against,
    vuln,
)
from tap_plugin.anchore.tests.test_collector_scope import (
    configure,
    latest_run,
    not_read,
    read_images,
)

#: Six images: the two the canned instance serves, and four more.
DIGESTS = [DIGEST, OTHER, *("sha256:" + f"{n:02x}" * 32 for n in (0x11, 0x22, 0x33, 0x44))]
WAIT = 20


def serve(instance: Instance, digest: str) -> None:
    """Serve every per-image read for one more digest, as the canned instance does for its own two."""
    routes = instance.transport.routes
    routes[f"/images/{digest}/content/malware"] = instance._malware(digest)
    routes[f"/images/{digest}/ancestors"] = instance._ancestors(digest)
    routes[f"/images/{digest}/check"] = instance._check(digest)
    routes[f"/images/{digest}/vuln-annotations"] = instance._vex(digest)
    routes[f"/images/{digest}/vuln/all"] = instance._vulns(digest)
    for fmt in ("native-json", "spdx-json", "cyclonedx-json"):
        routes[f"/images/{digest}/sboms/{fmt}"] = instance._sbom(digest, fmt)


def images(count: int) -> Instance:
    """An instance listing ``count`` analyzed images, each with one vulnerability of its own."""
    instance = Instance(images=[{"image_digest": digest, "analysis_status": "analyzed"} for digest in DIGESTS[:count]])
    for number, digest in enumerate(DIGESTS[:count]):
        serve(instance, digest)
        instance.vulns[digest] = [vuln(f"CVE-2024-{number:04d}")]
    return instance


def before(instance: Instance, path: str, act) -> None:
    """Run ``act`` when a request for ``path`` arrives, then answer it as the instance would."""
    answer = instance.transport.routes[path]

    def route(request):
        act()
        return answer(request)

    instance.transport.routes[path] = route


class Gauge:
    """Counts the requests open at once at the instance."""

    def __init__(self, instance: Instance) -> None:
        self._lock = threading.Lock()
        self.open = self.most = 0
        send = instance.transport.send

        def counted(request, **kwargs):
            with self._lock:
                self.open += 1
                self.most = max(self.most, self.open)
            try:
                return send(request, **kwargs)
            finally:
                with self._lock:
                    self.open -= 1

        instance.transport.send = counted


def requests_of(instance: Instance) -> list[str]:
    return sorted(str(call.url).split("/v2", 1)[-1] for call in instance.transport.calls)


def fetch_threads() -> list[str]:
    return [thread.name for thread in threading.enumerate() if thread.name.startswith("anchore-fetch")]


class TestTheSetting:
    def test_left_out_it_is_four(self):
        """George, 2027-01-01: "default it to 4 at a time"."""
        _, settings = runconfig.split(data())
        assert "max_concurrent_requests" not in settings["limits"]
        assert runconfig.from_envelope(envelope(payload=data())).settings.max_concurrent_requests == 4

    @pytest.mark.parametrize("width", [1, 4, 64, 10**6])
    def test_any_whole_number_of_one_or_more_is_accepted(self, width):
        """The plugin sets no upper bound."""
        settings = runconfig.from_envelope(envelope(payload=data(limits={"max_concurrent_requests": width}))).settings
        assert settings.max_concurrent_requests == width
        assert settings.as_recorded()["limits"]["max_concurrent_requests"] == width

    @pytest.mark.parametrize("width", [0, -1, 1.5, "4", None, True, [4]])
    def test_anything_else_is_refused(self, width):
        with pytest.raises(cred.SettingsError):
            runconfig.from_envelope(envelope(payload=data(limits={"max_concurrent_requests": width})))


@pytest.mark.django_db
class TestRequestsOpenAtOnce:
    def test_that_many_are_open_at_once_and_never_more(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_concurrent_requests": 3})
        instance = images(6)
        gauge = Gauge(instance)
        # The first three images' vulnerability reads each wait until all three are open.
        together = threading.Barrier(3, timeout=WAIT)
        for digest in DIGESTS[:3]:
            before(instance, f"/images/{digest}/vuln/all", together.wait)
        run_against(monkeypatch, instance)
        assert not together.broken
        assert gauge.most == 3
        assert read_images(latest_run()) == set(DIGESTS)
        assert fetch_threads() == []

    def test_at_one_nothing_is_read_ahead(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_concurrent_requests": 1})
        instance = images(4)
        gauge = Gauge(instance)
        started: list[str] = []
        monkeypatch.setattr(collector_module, "_Fetcher", lambda *a, **k: started.append("fetcher"))
        run_against(monkeypatch, instance)
        assert (gauge.most, started) == (1, [])
        assert read_images(latest_run()) == set(DIGESTS[:4])


def watch_reads_not_made_ahead(monkeypatch) -> list[str]:
    """The reads of an image read ahead that the run's thread had to make itself: each is a read the worker's copy of the conditions missed."""
    live: list[str] = []
    ahead = collector_module._Ahead
    get_json, get = ahead.get_json, ahead.get

    def watched_json(self, extract, source, path, params):
        if not self._filling and (source.id, *collector_module._read_key(path, params)) not in self._json:
            live.append(path)
        return get_json(self, extract, source, path, params)

    def watched(self, path, **kwargs):
        if collector_module._read_key(path, kwargs.get("params")) not in self._raw:
            live.append(path)
        return get(self, path, **kwargs)

    monkeypatch.setattr(ahead, "get_json", watched_json)
    monkeypatch.setattr(ahead, "get", watched)
    return live


def mixed() -> Instance:
    """Five images that between them take every branch of an image's reads."""
    instance = images(5)
    tagged, failing, unanalyzed, no_vex, no_malware = DIGESTS[:5]
    tags = [{"registry": "registry.example", "repo": "app", "tag": tag, "full_tag": f"registry.example/app:{tag}"} for tag in ("1.4", "latest")]
    instance.images[0]["image_detail"] = tags
    instance.policy[(tagged, "registry.example/app:1.4")] = 500
    instance.failing.add(failing)
    instance.images[2]["analysis_status"] = "analyzing"
    instance.vex[no_vex] = 500
    instance.malware[no_malware] = 500
    return instance


@pytest.mark.django_db
class TestTheSameRunAtAnyNumber:
    @pytest.mark.parametrize("refuse_base", [None, 400])
    def test_the_requests_the_record_and_the_findings_are_the_same_at_one_and_at_four(self, tmp_path, monkeypatch, refuse_base):
        """What is read ahead is decided by a second copy of an image's conditions: this holds the two together."""
        seen = {}
        live = watch_reads_not_made_ahead(monkeypatch)
        for width in (1, 4):
            # Each run starts from the same empty grid: what the first wrote is rolled back before the second.
            with transaction.atomic():
                configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_concurrent_requests": width})
                instance = mixed()
                instance.refuse_base = refuse_base
                run_against(monkeypatch, instance)
                run = latest_run()
                assert run.settings["limits"]["max_concurrent_requests"] == width
                seen[width] = {
                    "requests": requests_of(instance),
                    "read": run.scopes_read,
                    "not_read": run.scopes_not_read,
                    "images": (run.images_listed, run.images_selected),
                    "findings": sorted((f.vulnerability_id, f.target_key, f.state) for f in AnchoreFinding.objects.all()),
                }
                transaction.set_rollback(True)
        assert seen[4] == seen[1]
        # Same requests, so nothing extra was read ahead; and nothing was left for the run's thread to read itself.
        assert live == []
        # The run read something of every kind, and listed what it could not read.
        assert len(seen[1]["findings"]) == 3 and len(seen[1]["read"]) > 10 and len(seen[1]["not_read"]) >= 4


@pytest.mark.django_db
class TestRefusedAsTooMany:
    @pytest.mark.parametrize("width", [1, 2])
    def test_a_429_is_retried_and_counted_in_the_report(self, tmp_path, monkeypatch, width):
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_concurrent_requests": width})
        instance = images(2)
        answer, refusals = instance.transport.routes[f"/images/{OTHER}/vuln/all"], [response(429, {"detail": "slow down"})]
        instance.transport.routes[f"/images/{OTHER}/vuln/all"] = lambda request: refusals.pop() if refusals else answer(request)
        ctx = run_against(monkeypatch, instance)
        assert read_images(latest_run()) == {DIGEST, OTHER}
        assert [e["message_data"] for e in ctx.report.entries("warn") if e["message_code"] == "REQUESTS_THROTTLED"] == [{"count": 1, "max_concurrent_requests": width}]

    def test_a_run_with_no_429_says_nothing(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        ctx = run_against(monkeypatch, images(2))
        assert not [e for e in ctx.report.entries("warn") if e["message_code"] == "REQUESTS_THROTTLED"]


@pytest.mark.django_db
class TestAStopWhileReadingAhead:
    def test_the_scanner_stops_as_before_and_no_worker_is_left(self, tmp_path, monkeypatch):
        from tap_plugin.anchore.collectors.anchore_collector.collector import (
            AnchoreCollectorError,
        )

        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"max_concurrent_requests": 2})
        instance = images(6)
        # The second image's answer is not the committed shape: the scanner stops there.
        instance.transport.routes[f"/images/{OTHER}/vuln/all"] = lambda r: response(200, b"not json")
        with pytest.raises(AnchoreCollectorError, match="1 write"):
            run_against(monkeypatch, instance)
        assert {target for _, target in AnchoreFinding.objects.values_list("vulnerability_id", "target_key")} == {DIGEST}
        assert fetch_threads() == []
        # Nothing past the images in flight at the stop was asked for.
        assert not any(digest in url for url in requests_of(instance) for digest in DIGESTS[4:])


@pytest.mark.django_db
class TestTheTimeLimitWhileReadingAhead:
    def test_an_image_started_before_the_limit_is_finished_and_one_not_started_is_not_read(self, tmp_path, monkeypatch):
        """req-anchore-limits-12: the limit stops images from starting; it does not drop one already being read."""
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"run_time": {"kind": "minutes", "minutes": 1}, "max_concurrent_requests": 2})
        instance = images(4)
        first, second, third, fourth = DIGESTS[:4]
        now = [0.0]
        monkeypatch.setattr(collector_module, "_monotonic", lambda: now[0])
        # Both of the first two images are started, and each reaches its last read, before the clock passes the limit.
        together = threading.Barrier(2, timeout=WAIT)
        first_at_last_read, clock_moved = threading.Event(), threading.Event()
        for digest in (first, second):
            before(instance, f"/images/{digest}/vuln/all", together.wait)

        def hold_the_first():
            first_at_last_read.set()
            assert clock_moved.wait(WAIT)

        def move_the_clock():
            assert first_at_last_read.wait(WAIT)
            now[0] = 61.0
            clock_moved.set()

        before(instance, f"/images/{first}/content/malware", hold_the_first)
        before(instance, f"/images/{second}/content/malware", move_the_clock)
        run_against(monkeypatch, instance)
        run = latest_run()
        assert not together.broken
        # Both were written after the limit had passed, whole: the malware read included.
        assert read_images(run) == {first, second}
        assert {f"malware:{first}", f"malware:{second}"} <= set(run.scopes_read)
        assert {target for target in AnchoreFinding.objects.values_list("target_key", flat=True)} == {first, second}
        for digest in (third, fourth):
            assert "1-minute limit" in not_read(run)[f"image:{digest}"]
            assert not any(digest in url for url in requests_of(instance))
