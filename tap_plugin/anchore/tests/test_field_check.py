"""The field check: what an Anchore pull left on the grid, as counts and shapes with no value (req-anchore-field-check).

A canned instance is pulled with the real collector, then the command reads the grid. The finding purls carry
qualifiers the SBOM writes differently, as a real instance's can, so the join diagnosis has something to find.
Spec-derived payloads, not recorded from an instance.
"""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import io

import pytest
import tap_plugin.anchore.models  # noqa: F401 — trigger model registration
import tap_plugin.compliance_core.models  # noqa: F401
import tap_plugin.computing_core.models  # noqa: F401
from django.core.management import call_command
from django.core.management.base import CommandError
from tap_plugin.anchore import field_check as check
from tap_plugin.anchore.tests.test_collector_run import DIGEST, KEY, Instance, no_sockets, run_against, secrets, vuln  # noqa: F401 — fixtures

#: Finding purls as a vulnerability report writes them, and the SBOM's spellings of the same packages.
FINDING_X = "pkg:deb/debian/libpayroll@7.4.1-2?arch=amd64&distro=debian-12"
SBOM_X = "pkg:deb/debian/libpayroll@7.4.1-2?arch=amd64&upstream=payrollsrc&distro=debian-12"
SAME_Y = "pkg:deb/debian/libledger@3.9.0?arch=amd64"
FINDING_Z = "pkg:pypi/acme-internal-billing@2.0.11"
CDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    "version": 1,
    "metadata": {"timestamp": "2026-11-03T10:00:00Z"},
    "components": [
        {"type": "library", "name": "libpayroll", "version": "7.4.1-2", "purl": SBOM_X},
        {"type": "library", "name": "libledger", "version": "3.9.0", "purl": SAME_Y},
    ],
}
#: Every value the report must never print.
VALUES = (
    DIGEST,
    DIGEST.split(":")[1],
    KEY,
    "anchore.example",
    "anchore-test",
    "libpayroll",
    "libledger",
    "acme-internal-billing",
    "7.4.1-2",
    "3.9.0",
    "2.0.11",
    "payrollsrc",
    "debian-12",
    "amd64",
    FINDING_X,
    SBOM_X,
    SAME_Y,
    FINDING_Z,
)


def instance() -> Instance:
    server = Instance(
        vulns=[
            vuln("CVE-2024-0001", package="libpayroll-7.4.1-2", purl=FINDING_X, fix="None", will_not_fix=False),
            vuln("CVE-2024-0002", package="libledger-3.9.0", path="/usr/lib/libledger.so", purl=SAME_Y),
            vuln(
                "CVE-2024-0003",
                package="acme-internal-billing-2.0.11",
                path="/app/site-packages",
                purl=FINDING_Z,
                omit=("fix",),
            ),
        ]
    )
    server.sboms[(DIGEST, "cyclonedx-json")] = CDX
    return server


def _operator(*capability_names):
    """A human holding exactly the named capabilities."""
    from django.contrib.auth import get_user_model
    from django.contrib.auth.models import Group, Permission
    from django.contrib.contenttypes.models import ContentType

    from tap_auth import capabilities as caps
    from tap_auth.models import Capability

    user = get_user_model().objects.create_user(
        username="check-" + ("-".join(c.split(".")[-1] for c in capability_names) or "none")
    )
    group = Group.objects.create(name=f"grp-{user.username}")
    content_type = ContentType.objects.get_for_model(Capability)
    for name in capability_names:
        group.permissions.add(Permission.objects.get(content_type=content_type, codename=caps.codename_for(name)))
    user.groups.add(group)
    return user


def _check(user) -> str:
    out = io.StringIO()
    call_command("anchore_field_check", operator=user.username, stdout=out)
    return out.getvalue()


def _row_counts() -> dict[str, int]:
    from tap_grid.models import Edge, Entity

    return {
        "entities": Entity.all_objects.count() if hasattr(Entity, "all_objects") else Entity.objects.count(),
        "edges": Edge.objects.count(),
    }


@pytest.mark.django_db
class TestAuthority:
    def test_an_unknown_user_is_refused(self):
        with pytest.raises(CommandError, match="no user"):
            call_command("anchore_field_check", operator="nobody-here", stdout=io.StringIO())

    def test_a_user_without_grid_read_is_refused_before_anything_is_read(self, monkeypatch):
        monkeypatch.setattr(check, "gather", lambda: pytest.fail("read before the capability check"))
        with pytest.raises(CommandError, match="refused"):
            _check(_operator())


@pytest.mark.django_db
class TestReport:
    def test_the_join_is_diagnosed_finding_by_finding(self, secrets, monkeypatch):
        run_against(monkeypatch, instance())
        text = _check(_operator("grid.read"))
        # Since 0.4.0 a finding joins its package by the full key, or creates it (create.packages_from_findings), so
        # every finding is linked whatever its purl's match against the image's inventory.
        assert "| same without qualifiers | 1 | 1 |" in text
        assert "| exact | 1 | 1 |" in text
        assert "| no match | 1 | 1 |" in text
        assert "pkg:deb/debian/<name>@<version>?arch&distro | 1 |" in text
        assert "pkg:deb/debian/<name>@<version>?arch&upstream&distro | 1 |" in text
        assert "pkg:pypi/<name>@<version> | 1 |" in text

    def test_the_settings_scheme_and_fix_fields_are_counted(self, secrets, monkeypatch):
        run_against(monkeypatch, instance())
        text = _check(_operator("grid.read"))
        assert "- instance read over: https" in text
        assert "- create.kubernetes: " in text and "- scope.repository_prefixes: 0 listed" in text
        assert '| "None" (no fix in Anchore\'s feed) | 1 |' in text
        assert "| a fix version | 1 |" in text and "| not returned (null) | 1 |" in text
        assert "parsed by an Anchore scanner" in text
        assert "| FOUND_IN_PACKAGE__anchore | 3 |" in text

    def test_it_writes_nothing(self, secrets, monkeypatch):
        run_against(monkeypatch, instance())
        before = _row_counts()
        _check(_operator("grid.read"))
        assert _row_counts() == before


@pytest.mark.django_db
class TestNoValue:
    def test_no_value_the_instance_chose_is_printed(self, secrets, monkeypatch):
        run_against(monkeypatch, instance())
        text = _check(_operator("grid.read"))
        printed = [value for value in VALUES if value in text]
        assert printed == []

    def test_a_report_that_would_print_a_value_is_refused_and_prints_nothing(self, secrets, monkeypatch):
        run_against(monkeypatch, instance())
        # A shape that slipped a read value through: the image digest the findings were read from.
        monkeypatch.setattr(check, "skeleton", lambda purl: DIGEST)
        out = io.StringIO()
        with pytest.raises(
            CommandError,
            match=r"refused: the report would print 1 value\(s\) it read: an image digest \(1\); nothing was printed",
        ):
            call_command("anchore_field_check", operator=_operator("grid.read").username, stdout=out)
        assert out.getvalue() == ""

    def test_a_reason_keeps_its_words_and_loses_its_values(self):
        reason = f"the CycloneDX document was recorded and not parsed (bad component at /components/3 named 'libpayroll') for {DIGEST} at https://anchore.example:8228/v2 after 12 tries"
        shaped = check.reason_shape(reason)
        assert check.reason_shape("unbalanced ( bracket ((nested)) ok") == "<word> <word> <detail> <word>"
        assert (
            shaped
            == "the cyclonedx document was recorded and not parsed <detail> for <digest> at <url> <word> <n> <word>"
        )
        assert check.scope_shape(f"sbom-inventory:{DIGEST}") == "sbom-inventory"
        assert check.scope_shape("payroll-cluster:prod") == "<scope>"

    def test_angle_bracketed_text_in_a_stored_reason_is_not_passed_through(self):
        """anchore-tap#117 review (Codex): only the placeholders reason_shape inserts survive as they are."""
        assert (
            check.reason_shape("<customer-secret> was not read; <payroll-db>, <digest>.")
            == "<word> was not read <word> <digest>"
        )
        assert check.reason_shape("<script>x</script>") == "<word> <path>"

    def test_a_stored_reason_with_angle_brackets_never_reaches_the_report(self, secrets, monkeypatch):
        from tap_plugin.anchore.models.scan_run import AnchoreScanRun

        run_against(monkeypatch, instance())
        AnchoreScanRun.objects.update(
            scopes_not_read=[{"scope": "image:x", "reason": "refused by <customer-secret-77> at <tenant-acme>"}]
        )
        text = _check(_operator("grid.read"))
        assert "customer-secret-77" not in text and "tenant-acme" not in text
        assert "| image | refused by <word> <n> <word> at <word> | 1 |" in text

    def test_a_run_whose_not_read_scopes_are_bare_labels_still_reports(self, secrets, monkeypatch):
        """ANCHORE-6 (George's field run, 2026-12-13): a scope such as "inventory" or "create:kubernetes" is a fixed
        label the report prints by design, and must not trip the leak check; an id inside a scope still does."""
        from tap_plugin.anchore.models.scan_run import AnchoreScanRun

        run_against(monkeypatch, instance())
        AnchoreScanRun.objects.update(
            scopes_not_read=[
                {"scope": "inventory", "reason": "read, but its write was refused"},
                {"scope": "create:kubernetes", "reason": "no Kubernetes object was written"},
                {"scope": f"sbom-inventory:{DIGEST}", "reason": "the instance is read over plain http"},
            ]
        )
        text = _check(_operator("grid.read"))
        assert "| inventory | read but its write was refused | 1 |" in text
        assert "| create:kubernetes | no kubernetes object was written | 1 |" in text
        assert "| sbom-inventory | the instance is read over plain http | 1 |" in text
        assert DIGEST not in text

    def test_every_fixed_label_the_collector_writes_is_a_scope_word(self):
        """ANCHORE-6 (George's 0.5.0 field run, 2026-12-14): a fixed label missing from SCOPE_WORDS is guarded as a read
        value, and trips the leak check wherever the same word is printed elsewhere. Every fixed part of a not-read
        scope the collector can write (its literal labels, the source ids of probe:/source: and the SBOM formats of
        sbom:) is a scope word; only digests, tags and other ids are not."""
        import pathlib
        import re

        from tap_plugin.anchore.collectors.anchore_collector import decompose
        from tap_plugin.anchore.collectors.anchore_collector.manifest import shipped_manifest

        fixed = {source.id for source in shipped_manifest()} | set(decompose.SBOM_FORMATS.values())
        collector = pathlib.Path(decompose.__file__).parent
        for path in collector.glob("*.py"):
            for literal in re.findall(r'"scope": f?"([^"]+)"', path.read_text()):
                fixed |= {part for part in literal.split(":") if part and "{" not in part}
        assert sorted(fixed - check.SCOPE_WORDS) == []

    def test_a_run_not_reading_every_probed_source_still_reports(self, secrets, monkeypatch):
        """ANCHORE-6 on 0.5.0: probe:<source id> and source:<source id> print their id as a label and never refuse."""
        from tap_plugin.anchore.collectors.anchore_collector.manifest import shipped_manifest
        from tap_plugin.anchore.models.scan_run import AnchoreScanRun

        run_against(monkeypatch, instance())
        ids = [source.id for source in shipped_manifest()]
        AnchoreScanRun.objects.update(
            scopes_not_read=[
                {"scope": f"{kind}:{i}", "reason": "not offered by the instance"}
                for kind in ("probe", "source")
                for i in ids
            ]
            + [{"scope": f"sbom:cyclonedx:{DIGEST}", "reason": "not read"}]
        )
        text = _check(_operator("grid.read"))
        assert f"| probe:{ids[0]} | not offered by the instance | 1 |" in text
        assert "| sbom:cyclonedx | not read | 1 |" in text
        assert DIGEST not in text

    def test_neither_casing_nor_punctuation_of_stored_text_survives(self):
        """anchore-tap#117 round 2 (Codex): a listed word prints in the list's spelling, never the stored one."""
        assert check.reason_shape("ThE ImAgE;;; was NOT read!!") == "the image was not read"
        assert check.skeleton(check.parse_purl("pkg:deb/UbUnTu/x@1")) == "pkg:deb/ubuntu/<name>@<version>"

    def test_an_unknown_namespace_and_qualifier_key_are_placeholders(self):
        purl = check.parse_purl("pkg:maven/com.acme.payroll/ledger-core@1.2?private_repo=x&arch=x")
        assert check.skeleton(purl) == "pkg:maven/<namespace>/<name>@<version>?<key>&arch"
