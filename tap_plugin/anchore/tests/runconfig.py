"""Run-configuration test seam: one envelope plus one configuration's settings (req-anchore-run-configuration).

Tests describe an instance the way an envelope used to, one dict holding the credential and the run settings,
and this module splits it: the credential fields stay in the envelope, the rest becomes the configuration's
settings. Every setting the dict leaves out is written explicitly with the value a test means by leaving it out
(the values the plugin used before run configurations), because the settings schema requires each one.

``serve`` makes the collector's ``resolve_secret`` read the envelope files a test wrote under a directory, and
``config`` builds the CollectorConfig a run of one of them receives.
"""

import copy
import json
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tap_plugin.anchore import credential as cred

from tap.runtime_secrets import SecretEnvelope
from tap_cares.collectors.config import CollectorConfig
from tap_cares.run_context import CollectionContext
from tap_cares.run_lifecycle import stamp_run_minted

ENVELOPE_FIELDS = ("instance_name", "base_url", "scheme", "ca_bundle", "username", "password", "key", "token")
#: What a test means by leaving a setting out: the values the plugin used before run configurations. An
#: envelope a test leaves the instance name out of is named INSTANCE.
OMITTED = {
    "inventory_max_age_hours": 24,
    "limits": {"max_response_mib": 64, "max_batch_rows": 5000, "run_time": {"kind": "unlimited"}},
    "create": {"kubernetes": True, "ecs": False},
    "sbom": {"plaintext_sources": False},
    "vulnerabilities": {"vendor_only": False},
    "annotation_excluded_keys": [],
}
INSTANCE = "anchore-test"
_served: dict[str, Any] = {"root": None}


def split(legacy: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """(envelope data, settings) from one dict in the old envelope shape."""
    data = {"instance_name": INSTANCE, **{k: v for k, v in legacy.items() if k in ENVELOPE_FIELDS}}
    settings = copy.deepcopy(OMITTED)
    for k, v in legacy.items():
        if k in ENVELOPE_FIELDS:
            continue
        if k in ("limits", "create", "sbom", "vulnerabilities") and isinstance(v, dict):
            settings[k] = {**settings[k], **v}
        else:
            settings[k] = v
    return data, settings


def from_envelope(envelope: SecretEnvelope) -> cred.Credential:
    """The Credential a run builds from an envelope in the old combined shape."""
    data, settings = split(dict(envelope.data))
    split_envelope = SecretEnvelope(envelope.scope, envelope.key, envelope.kind, envelope.description, data, envelope.metadata, envelope.source_path)
    return cred.credential_from(cred.connection_from_envelope(split_envelope), settings)


def _load(root: Path, key: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    doc = json.loads((root / f"{key}.secret.json").read_text(encoding="utf-8"))
    data, settings = split(doc["data"])
    return doc["kind"], data, settings


def serve(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    """Make the collector resolve ``anchore:<key>`` from ``<root>/<key>.secret.json``, split as above."""
    from tap_plugin.anchore.collectors.anchore_collector import collector as collector_module

    def resolve(ref: Any) -> Any:
        path = root / f"{ref.key}.secret.json"
        if ref.scope != cred.SCOPE or not path.is_file():
            raise LookupError("not loaded")
        kind, data, _ = _load(root, ref.key)
        return SimpleNamespace(kind=kind, data=data)

    monkeypatch.setattr(collector_module, "resolve_secret", resolve)
    monkeypatch.setitem(_served, "root", root)


def envelope(key: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """(kind, envelope data, settings) of the served envelope ``key``."""
    return _load(_served["root"], key)


def config(key: str | None = None, *, settings: dict[str, Any] | None = None, secret_ref: str | None = None) -> CollectorConfig:
    """The CollectorConfig a run of the served envelope ``key`` receives (the only one, when not named)."""
    root = _served["root"]
    if settings is None:
        if key is None:
            names = sorted(p.name[: -len(".secret.json")] for p in root.glob("*.secret.json"))
            assert len(names) == 1, f"name the envelope: {names}"
            key = names[0]
        settings = _load(root, key)[2]
    return CollectorConfig(
        collector_entity_id=uuid.uuid4(),
        collection_job_entity_id=uuid.uuid4(),
        run_configuration_entity_id=uuid.uuid4(),
        run_configuration_history_id=1,
        run_configuration_version=1,
        settings=settings,
        secret_ref=secret_ref if secret_ref is not None else f"{cred.SCOPE}:{key}",
    )


class JoblessContext(CollectionContext):
    """A bare context (``run=None``) that stamps the run id as a real run does.

    The scan run is a run-minted type: inside a run core fills its ``tap_run_id`` with the job's id at
    submit (req-tap-cares-run-id). A bare context has no job and stamps nothing, so the run record would
    be refused for the missing field. This one applies core's own stamp, with the job id its configuration
    carries, before handing the document on; nothing else differs. ``test_collector_run_minted`` drives a
    real run through core and shows core's stamp itself.
    """

    def submit_grift(self, document: Any, *args: Any, **kwargs: Any) -> Any:
        issues = stamp_run_minted(document, self.config.collection_job_entity_id)
        assert not issues, issues
        return super().submit_grift(document, *args, **kwargs)
