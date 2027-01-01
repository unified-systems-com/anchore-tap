"""Anchore finding — one assertion that a package in an image or source is affected, as Anchore returned it."""

import hashlib
import json
from typing import Any, ClassVar

from django.core.exceptions import ValidationError
from django.db import models

from tap_grid.event_time import Moment
from tap_grid.models import BaseModel

_STR_OR_NULL = {"type": ["string", "null"]}
_BOOL_OR_NULL = {"type": ["boolean", "null"]}
_LIST_OR_NULL = {"type": ["array", "null"]}
_STATES = ["current", "resolved", "withdrawn"]


def package_key_for(package: str | None, package_path: str | None) -> str:
    """The identity of a package within a target: sha256 of the compact JSON array [package, package_path].

    Both parts are Anchore's values as returned, a null part stays null (unobserved) in the array,
    and the digest is a fixed 64 characters whatever the parts hold, so a long path or one full of
    quotes and backslashes never makes a finding unrepresentable or an index row oversized.
    """
    document = json.dumps([package, package_path], separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(document.encode("utf-8")).hexdigest()
_TARGET_KINDS = ["image", "source"]


class AnchoreFinding(BaseModel):
    """What Anchore asserted about one vulnerability in one package of one target.

    Every Anchore field is stored as Anchore returned it: no severity scale, fix model or
    identifier choice is applied (req-anchore-findings-3). A field the response did not carry is
    null; an observed-empty list is [] (req-anchore-states-6). The key names the assertion and
    never the run, so two runs reporting the same assertion are one finding (-2), and it begins
    with the scanner so another instance or account never shares or resolves it (-6).

    Spec: specs/spec-anchore-v0.md (req-anchore-findings).
    """

    ENTITY_TYPE: ClassVar[str] = "anchore__anchore_finding"
    ENTITY_NAME: ClassVar[str] = "Anchore Finding"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "Anchore's assertion that a package in an image or repository source is affected by a "
        "vulnerability, holding Anchore's fields as returned and the run that last saw it."
    )
    ENTITY_ICON: ClassVar[str] = "anchore-finding"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"anchore.area": "finding"}
    NATURAL_KEY: ClassVar[tuple[str, ...]] = (
        "scanner_key",
        "vulnerability_id",
        "target_kind",
        "target_key",
        "package_key",
    )
    # When Anchore says it first detected the match, as Anchore returned it (req-anchore-event-time-2).
    # fix_observed_at is a time about the fix, not the finding, and stays a typed field.
    EVENT_TIME: ClassVar[Moment] = Moment(field="detected_at", kind="first_seen")

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {"nodes": [{"type": "computing_core__host"}], "edges": [{"type": "FOUND_ON_IMAGE__anchore"}]},
        {"nodes": [{"type": "computing_core__package"}], "edges": [{"type": "FOUND_IN_PACKAGE__anchore"}]},
        {"nodes": [{"type": "computing_core__sbom_document"}], "edges": [{"type": "FOUND_IN_SBOM__anchore"}]},
        {
            "nodes": [{"type": "compliance_core__compliance_vulnerability"}],
            "edges": [{"type": "ABOUT_VULNERABILITY__anchore"}],
        },
        {"nodes": [{"type": "compliance_core__compliance_finding"}], "edges": [{"type": "DETAILS_COMPLIANCE_FINDING__anchore"}]},
    ]

    # A finding is reached by traversal and nothing in v0 points at it (req-anchore-findings-4).
    # The one thing that points at a finding: the VEX statement Anchore attached to it.
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {"nodes": [{"type": "anchore__anchore_vex_annotation"}], "edges": [{"type": "ANNOTATES_FINDING__anchore"}]},
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "scanner_key": {"type": "string", "minLength": 1},
        "vulnerability_id": {"type": "string", "minLength": 1},
        "target_kind": {"type": "string", "enum": _TARGET_KINDS},
        "target_key": {"type": "string", "minLength": 1},
        "package_key": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "state": {"type": ["string", "null"], "enum": [*_STATES, None]},
        "last_seen_run_id": _STR_OR_NULL,
        "withdrawal_reason": {"type": ["string", "null"], "minLength": 1},
        "withdrawn_at": {"type": ["string", "null"], "format": "date-time"},
        "severity": _STR_OR_NULL,
        "fix": _STR_OR_NULL,
        "suggested_fix_version": _STR_OR_NULL,
        "fix_observed_at": _STR_OR_NULL,
        "will_not_fix": _BOOL_OR_NULL,
        "is_kev": _BOOL_OR_NULL,
        "epss": _LIST_OR_NULL,
        "nvd_data": _LIST_OR_NULL,
        "vendor_data": _LIST_OR_NULL,
        "annotation_status": _STR_OR_NULL,
        "annotation_uuid": _STR_OR_NULL,
        "description": _STR_OR_NULL,
        "url": _STR_OR_NULL,
        "feed": _STR_OR_NULL,
        "feed_group": _STR_OR_NULL,
        "detected_at": _STR_OR_NULL,
        "inherited_from_base": _BOOL_OR_NULL,
        "base_digest": _STR_OR_NULL,
        "record": {"type": ["object", "null"]},
        "package": _STR_OR_NULL,
        "package_name": _STR_OR_NULL,
        "package_version": _STR_OR_NULL,
        "package_type": _STR_OR_NULL,
        "package_path": _STR_OR_NULL,
        "purl": _STR_OR_NULL,
        "package_cpe": _STR_OR_NULL,
        "package_cpe23": _STR_OR_NULL,
        "matched_on_cpes": _LIST_OR_NULL,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = {
        name: {"validation": "jsonschema", "schema": schema} for name, schema in FIELD_CRUD_SCHEMA.items()
    }
    CREATE_REQUIRED: ClassVar[list[str]] = [
        "scanner_key",
        "vulnerability_id",
        "target_kind",
        "target_key",
        "package_key",
    ]

    # Identity (the columns the natural key rests on; none is computed in a collector's id recipe).
    # package_key is derived from the package and package_path columns below (see validate()).
    scanner_key = models.CharField(max_length=1024, db_index=True, help_text="The scanner (instance and account) that asserted it.")
    vulnerability_id = models.CharField(max_length=255, db_index=True, help_text="The identifier Anchore reports in its vuln field, exactly as returned; no alias is resolved.")
    target_kind = models.CharField(max_length=16, help_text="What was scanned: image or source.")
    target_key = models.CharField(max_length=512, help_text="The target within the scanner: the image digest, or the source's Anchore id.")
    package_key = models.CharField(
        max_length=64,
        help_text="The package within the target: sha256 of the JSON array [package, package_path] as returned (package_key_for); validated against those two columns.",
    )

    # State, kept apart from what Anchore said.
    state = models.CharField(max_length=16, null=True, blank=True, default=None, db_index=True, help_text="current while a read reports it; withdrawn once a successful read of its target no longer does, which is not a fix (req-anchore-states-6); resolved only on rows earlier versions wrote; null when never observed.")
    last_seen_run_id = models.CharField(max_length=64, null=True, blank=True, default=None, help_text="The run that last saw this assertion: the id of its collection job, which is the scan run's tap_run_id, as text.")
    withdrawal_reason = models.TextField(null=True, blank=True, default=None, help_text="Why the finding was withdrawn, in compliance_core's conventions (not_returned: a successful read of its image no longer returned it); null while current.")
    withdrawn_at = models.CharField(max_length=64, null=True, blank=True, default=None, help_text="When it was withdrawn: the start of the run that saw it gone, ISO 8601 with a time; null while current.")

    # Anchore's fields, as returned.
    severity = models.CharField(max_length=64, null=True, blank=True, default=None, help_text="Anchore's severity string exactly as returned: no enum, case change or mapping.")
    fix = models.CharField(max_length=512, null=True, blank=True, default=None, help_text="Anchore's fix field as returned; null when the response did not carry it, which is not 'no fix'.")
    suggested_fix_version = models.CharField(max_length=512, null=True, blank=True, default=None, help_text="Anchore's suggested_fix_version as returned; null when not carried.")
    fix_observed_at = models.CharField(max_length=64, null=True, blank=True, default=None, help_text="Anchore's fix_observed_at timestamp as the string returned; null when not carried.")
    will_not_fix = models.BooleanField(null=True, blank=True, default=None, help_text="Anchore's will_not_fix; null when not carried, never false by default.")
    is_kev = models.BooleanField(null=True, blank=True, default=None, help_text="Anchore's is_kev flag, from the entry's top level where it carries one and otherwise from its nvd_data entries (true if any says true, false if one says false and none true); null when neither carries it.")
    epss = models.JSONField(null=True, blank=True, default=None, help_text="Anchore's epss list (epss and percentile entries) as returned, from the entry's top level where it carries one and otherwise gathered from its nvd_data entries; [] when observed empty, null when neither carries it. Source: the image vulnerabilities response.")
    nvd_data = models.JSONField(null=True, blank=True, default=None, help_text="Anchore's nvd_data list as returned, every entry kept; null when not carried. Source: the image vulnerabilities response.")
    vendor_data = models.JSONField(null=True, blank=True, default=None, help_text="Anchore's vendor_data list as returned, every entry kept; null when not carried. Source: the image vulnerabilities response.")
    annotation_status = models.CharField(max_length=32, null=True, blank=True, default=None, help_text="Anchore's annotation_status as returned.")
    annotation_uuid = models.CharField(max_length=64, null=True, blank=True, default=None, help_text="Anchore's annotation_uuid as returned.")
    description = models.TextField(null=True, blank=True, default=None, help_text="Anchore's description of the vulnerability as returned.")
    url = models.CharField(max_length=1024, null=True, blank=True, default=None, help_text="Anchore's url for the vulnerability as returned.")
    feed = models.CharField(max_length=128, null=True, blank=True, default=None, help_text="The Anchore feed the match came from, as returned.")
    feed_group = models.CharField(max_length=128, null=True, blank=True, default=None, help_text="The Anchore feed group, as returned.")
    detected_at = models.CharField(max_length=64, null=True, blank=True, default=None, help_text="When Anchore says it detected the match, as the string returned.")
    inherited_from_base = models.BooleanField(null=True, blank=True, default=None, help_text="Anchore's inherited_from_base flag: true when the vulnerable package is in the base image. Null when not carried, and null in place of false when the response named no base image, because not-inherited means nothing without a base to compare against.")
    base_digest = models.CharField(max_length=128, null=True, blank=True, default=None, help_text="The digest of the base image Anchore compared this image against, from the vulnerabilities response; null when it named none. Source: the image vulnerabilities response read with base_digest=auto.")
    record = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="The vulnerability entry exactly as Anchore returned it, every key kept. Source: the image vulnerabilities response. Null on a row written before this was recorded.",
    )
    package = models.TextField(null=True, blank=True, default=None, help_text="Anchore's package field as returned; part of the package identity.")
    package_name = models.CharField(max_length=255, null=True, blank=True, default=None, help_text="Anchore's package_name as returned.")
    package_version = models.CharField(max_length=255, null=True, blank=True, default=None, help_text="Anchore's package_version as returned.")
    package_type = models.CharField(max_length=64, null=True, blank=True, default=None, help_text="Anchore's package_type as returned.")
    package_path = models.TextField(null=True, blank=True, default=None, help_text="Anchore's package_path as returned; part of the package identity.")
    purl = models.CharField(max_length=1024, null=True, blank=True, default=None, help_text="Anchore's purl for the package as returned.")
    package_cpe = models.CharField(max_length=512, null=True, blank=True, default=None, help_text="Anchore's package_cpe as returned.")
    package_cpe23 = models.CharField(max_length=512, null=True, blank=True, default=None, help_text="Anchore's package_cpe23 as returned.")
    matched_on_cpes = models.JSONField(null=True, blank=True, default=None, help_text="Anchore's matched_on_cpes list as returned; null when not carried. Source: the image vulnerabilities response.")

    class Meta(BaseModel.Meta):
        db_table = "anchore_finding"

    def validate(self) -> None:
        """The package identity must be the one its two columns derive (two stored copies cannot drift)."""
        if self.package_key != package_key_for(self.package, self.package_path):
            raise ValidationError({"package_key": ["package_key must be package_key_for(package, package_path)"]})

    def get_name(self) -> str:
        if not self.vulnerability_id:
            return ""
        # Entity.name is 255 characters; the display name is a projection, so it is cut to fit and
        # the full values stay in their own columns.
        return f"{self.vulnerability_id} · {self.package_name or self.package or self.target_key}"[:255]

    def __str__(self) -> str:
        return self.get_name()
