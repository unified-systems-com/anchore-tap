"""The operator's limits: the response size cap and the run time limit (req-anchore-limits-*)."""

import itertools

import pytest
import tap_plugin.anchore.models as anchore  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models as compliance  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models as computing  # noqa: F401 — trigger model registration

from tap_plugin.anchore import client as cl
from tap_plugin.anchore import credential as cred
from tap_plugin.anchore.collectors.anchore_collector import collector as collector_module
from tap_plugin.anchore.tests.fakes import FakeTransport, response
from tap_plugin.anchore.tests.test_anchore_credential import data, envelope
from tap_plugin.anchore.tests.test_collector_run import DIGEST, OTHER, findings, no_sockets, run_against, vuln  # noqa: F401 — no_sockets is autouse
from tap_plugin.anchore.tests.test_collector_scope import configure, latest_run, not_read, read_images, two_images
from tap_plugin.anchore.tests import runconfig

MIB = 1024 * 1024


def credential(**limits):
    return runconfig.from_envelope(envelope(payload=data(limits=limits) if limits else data()))


def ticking(monkeypatch, seconds: float) -> None:
    """A clock that moves on by ``seconds`` every time the collector looks at it."""
    ticks = itertools.count(0, seconds)
    monkeypatch.setattr(collector_module, "_monotonic", lambda: float(next(ticks)))


class TestSettings:
    def test_the_defaults_are_the_cap_as_it_was_and_no_time_limit(self):
        settings = credential().settings
        assert (settings.max_response_bytes, settings.max_run_minutes) == (64 * MIB, None)
        assert settings.as_recorded()["limits"] == {"max_response_mib": 64, "run_time": {"kind": "unlimited"}, "max_batch_rows": 5000, "max_concurrent_requests": 4}

    def test_the_envelope_sets_them(self):
        settings = credential(max_response_mib=256, run_time={"kind": "minutes", "minutes": 90}).settings
        assert (settings.max_response_bytes, settings.max_run_minutes) == (256 * MIB, 90)
        assert settings.as_recorded()["limits"] == {"max_response_mib": 256, "run_time": {"kind": "minutes", "minutes": 90}, "max_batch_rows": 5000, "max_concurrent_requests": 4}

    @pytest.mark.parametrize(
        "limits",
        [{"max_response_mib": 0}, {"max_response_mib": 1025}, {"max_response_mib": "64"}, {"max_response_mib": 1.5}, {"run_time": {"kind": "minutes", "minutes": 0}}, {"run_time": {"kind": "minutes", "minutes": 10081}}, {"run_time": {"kind": "minutes", "minutes": 1.5}}, {"run_time": {"kind": "minutes"}}, {"run_time": {"kind": "unlimited", "minutes": 5}}, {"run_time": {"kind": "forever"}}, {"run_time": None}, {"run_time": 30}, {"max_run_minutes": None}, {"max_seconds": 5}],
    )
    def test_a_limit_out_of_range_or_unknown_is_refused(self, limits):
        with pytest.raises(cred.SettingsError):
            runconfig.from_envelope(envelope(payload=data(limits=limits)))


    @pytest.mark.parametrize("limit", ["max_response_mib", "max_batch_rows", "run_time"])
    def test_every_limit_must_be_stated(self, limit):
        """No limit is taken from an absence: "unlimited" is a stated choice, never a missing key or a null."""
        _, settings = runconfig.split(data())
        del settings["limits"][limit]
        with pytest.raises(cred.SettingsError):
            cred.credential_from(cred.connection_from_secret("anchore:a", cred.KIND, runconfig.split(data())[0]), settings)

    def test_unlimited_states_no_time_limit(self):
        assert runconfig.from_envelope(envelope(payload=data(limits={"run_time": {"kind": "unlimited"}}))).settings.max_run_minutes is None


class TestDrawnByCore:
    """req-anchore-limits-8: core's typed run-configuration form draws every setting, the time limit as a choice."""

    @staticmethod
    def choices(nodes):
        from tap_cares.config_form import Choice, Group

        for node in nodes:
            if isinstance(node, Choice):
                yield node
            elif isinstance(node, Group):
                yield from TestDrawnByCore.choices(node.nodes)

    @pytest.mark.parametrize("run_time", [{"kind": "unlimited"}, {"kind": "minutes", "minutes": 90}])
    def test_the_form_draws_the_settings_and_a_save_returns_them_unchanged(self, run_time):
        """Core's own form round trip: the typed form is drawn (no raw-JSON fallback), filled from a
        configuration's settings as an edit opens it, submitted, and its cleaned settings compared."""
        import copy
        import json
        from types import SimpleNamespace

        from tap_cares.config_form import form_class_for, initial_for
        from tap_cares.run_configuration import check_declaration
        from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector

        form_class = form_class_for("anchore:anchore", check_declaration(AnchoreCollector))
        assert form_class.settings_plan is not None and form_class.fallback_reason == ""
        (choice,) = self.choices(form_class.settings_plan)
        assert (choice.path, choice.discriminator, [o.const for o in choice.options]) == (("limits", "run_time"), "kind", ["unlimited", "minutes"])
        settings = json.loads((cred.SETTINGS_SCHEMA_PATH.parent / "examples" / "anchore.settings.example.json").read_text(encoding="utf-8"))
        settings["limits"]["run_time"] = copy.deepcopy(run_time)
        config = SimpleNamespace(name="demo", description="", secret_ref="anchore:demo", max_concurrent_runs=None, reconcile_authority=False, reconcile_budget=0)
        initial = initial_for(form_class, config, settings)
        form = form_class(data={k: v for k, v in initial.items() if v is not None})
        assert form.is_valid(), form.errors
        assert form.cleaned_data["settings"] == settings


class TestResponseCap:
    def test_the_client_reads_up_to_the_envelopes_cap_and_no_further(self):
        body = b"x" * (MIB + 1)
        small = cl.ReadOnlyClient(credential(max_response_mib=1), transport=FakeTransport(default=response(200, body)), sleep=lambda s: None)
        with pytest.raises(cl.ResponseTooLarge):
            small.get("/images")
        roomy = cl.ReadOnlyClient(credential(max_response_mib=2), transport=FakeTransport(default=response(200, body)), sleep=lambda s: None)
        assert len(roomy.get("/images").body) == MIB + 1

    def test_a_caller_that_names_a_cap_keeps_it(self):
        client = cl.ReadOnlyClient(credential(max_response_mib=2), transport=FakeTransport(default=response(200, b"x" * 2000)), sleep=lambda s: None, max_bytes=1000)
        with pytest.raises(cl.ResponseTooLarge):
            client.get("/images")


@pytest.mark.django_db
class TestRunTimeLimit:
    def test_past_the_limit_no_new_image_is_started_and_what_was_read_is_written(self, tmp_path, monkeypatch):
        # One request at a time, so the clock is read in a fixed order; TestConcurrentRequests holds the limit above 1.
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"run_time": {"kind": "minutes", "minutes": 1}, "max_concurrent_requests": 1})
        # The clock is read once for the deadline, then once per image: 31 s in, then 62 s in.
        ticking(monkeypatch, 31)
        instance = two_images()
        run_against(monkeypatch, instance)
        run = latest_run()
        assert read_images(run) == {DIGEST}
        assert "1-minute limit" in not_read(run)[f"image:{OTHER}"]
        assert {target for _, target in findings()} == {DIGEST}
        assert not any(OTHER in str(call.url) for call in instance.transport.calls)
        # The inventory steps that make further reads are not started, and say so.
        assert "1-minute limit" in not_read(run)["create:kubernetes"]
        assert not any("/kubernetes-" in str(call.url) for call in instance.transport.calls)
        assert run.settings["limits"] == {"max_response_mib": 64, "run_time": {"kind": "minutes", "minutes": 1}, "max_batch_rows": 5000, "max_concurrent_requests": 1}
        # Anchore's record of an image comes from the list already read, so the image left unread still has one.
        from tap_plugin.anchore.models.image import AnchoreImage

        assert {image.image_digest for image in AnchoreImage.objects.all()} == {DIGEST, OTHER}

    def test_an_image_left_unread_keeps_its_findings_as_they_were(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False}, limits={"run_time": {"kind": "minutes", "minutes": 1}, "max_concurrent_requests": 1})
        instance = two_images()
        ticking(monkeypatch, 1)
        run_against(monkeypatch, instance)
        assert ("CVE-2024-0009", OTHER) in findings()
        # Anchore no longer reports it, but this run never got to the image, so it proves nothing.
        instance.vulns[OTHER] = []
        ticking(monkeypatch, 31)
        run_against(monkeypatch, instance)
        assert findings()[("CVE-2024-0009", OTHER)].state == "current"

    def test_with_no_limit_the_clock_is_never_a_reason(self, tmp_path, monkeypatch):
        configure(tmp_path, monkeypatch, {"running_only": False})
        ticking(monkeypatch, 10**9)
        run_against(monkeypatch, two_images())
        run = latest_run()
        assert read_images(run) == {DIGEST, OTHER}
        assert not any("limit" in reason for reason in not_read(run).values())


class TestConfigurationMigrations:
    """Version 2 added instance_name to the settings; version 3 moved it to the envelope (anchore-tap#106, ruled 2026-12-06)."""

    def test_a_version_one_configuration_passes_both_steps(self):
        from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector

        settings = {"account": "acct"}
        steps = AnchoreCollector.CONFIG_MIGRATIONS
        assert steps[3](steps[2](dict(settings))) == settings

    def test_a_configuration_still_holding_the_name_is_refused_never_emptied(self):
        from tap_plugin.anchore.collectors.anchore_collector.collector import move_instance_name_to_envelope

        with pytest.raises(ValueError, match="envelope"):
            move_instance_name_to_envelope({"account": "acct", "instance_name": "prod"})

    def test_the_current_version_is_six(self):
        from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector

        assert AnchoreCollector.CONFIG_SCHEMA_VERSION == 6 and set(AnchoreCollector.CONFIG_MIGRATIONS) == {2, 3, 4, 5, 6}

    def test_a_version_five_configuration_runs_as_it_is(self):
        """Version 6 only adds the optional limits.max_concurrent_requests: core carries a version 5 configuration to 6 unchanged, with no re-save."""
        from tap_cares.run_configuration import assert_migrates

        from tap_plugin.anchore.collectors.anchore_collector.collector import (
            AnchoreCollector,
        )

        _, settings = runconfig.split(data())
        assert "max_concurrent_requests" not in settings["limits"]
        assert_migrates(AnchoreCollector, settings, settings, from_version=5)

    def test_a_version_three_configuration_is_refused_until_it_states_sbom_plaintext_sources(self):
        """Q97d: the choice is the operator's, with no default, so the 3 -> 4 step refuses rather than guesses."""
        from tap_plugin.anchore.collectors.anchore_collector.collector import AnchoreCollector

        step = AnchoreCollector.CONFIG_MIGRATIONS[4]
        with pytest.raises(ValueError, match="sbom.plaintext_sources is now required"):
            step({"account": "acct", "create": {"kubernetes": True, "ecs": False}})
        stated = {"account": "acct", "sbom": {"plaintext_sources": False}}
        assert step(dict(stated)) == stated
