"""The field check: what an Anchore pull left on the grid, safe to paste into an issue (req-anchore-field-check).

An operator's grid shows where Anchore's data stops short of finding → package → owner → reachability
(ANCHORE-1 to -5). The diagnosis needs counts and shapes from that grid, never its values. This check
reads only what the collector wrote and the edges around it, and prints for each scanner (numbered,
never named):

- the scheme the instance is read over and the run settings that decide what is written;
- the latest run's not-read reasons, grouped, with every value replaced by a placeholder;
- the SBOM documents behind its images: recorded, parsed by this scanner, or held by another writer;
- for each current image finding with a purl, how it compares with the packages its image installs
  (exact, same but for qualifier order, same without qualifiers, same key, other type, no match, no
  inventory) and whether the finding-to-package edge was written;
- the shapes of those purls, with every name, version and qualifier value replaced;
- the fix fields Anchore returned and the fix state the neutral edge carries;
- the Kubernetes objects, image links and found-on edges the chain needs.

Nothing an instance chose is printed unless it is on a fixed list, and then in the list's own spelling:
purl types, distribution namespaces, qualifier keys, reason and scope words, entity types and plugin names
come from the lists below; anything else becomes a placeholder such as ``<namespace>`` or ``<word>``, and no
casing or punctuation of the stored text survives. Scanners are numbered. That is the guarantee. As a second
net, the finished report is checked against the whole identifying values it read (scanner keys, instance
names, addresses, accounts, image digests, whole purls, fix values, selectors) and refused if any appears; it
does not take values apart, so it is a backstop for the lists, not a substitute for them.

    manage.py anchore_field_check --as <username>
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from tap_plugin.anchore.collectors.anchore_collector.decompose import SBOM_FORMATS
from tap_plugin.anchore.collectors.anchore_collector.manifest import shipped_manifest

#: Purl types printed as they are (the purl specification's registered types).
PURL_TYPES = frozenset(
    {
        "alpm",
        "apk",
        "bitbucket",
        "bitnami",
        "cargo",
        "cocoapods",
        "composer",
        "conan",
        "conda",
        "cpan",
        "cran",
        "deb",
        "docker",
        "gem",
        "generic",
        "github",
        "golang",
        "hackage",
        "hex",
        "huggingface",
        "luarocks",
        "maven",
        "mlflow",
        "npm",
        "nuget",
        "oci",
        "pub",
        "pypi",
        "qpkg",
        "rpm",
        "swid",
        "swift",
    }
)
#: Distribution namespaces printed as they are: os-release IDs (what Syft, and so Anchore, writes) and the spellings
#: the purl specification's examples use. Any other namespace is printed as ``<namespace>``.
DISTROS = frozenset(
    {
        "alinux",
        "almalinux",
        "alpine",
        "amazon",
        "amzn",
        "arch",
        "archlinux",
        "azurelinux",
        "centos",
        "chainguard",
        "debian",
        "fedora",
        "mariner",
        "minimos",
        "ol",
        "opensuse",
        "opensuse-leap",
        "opensuse-tumbleweed",
        "oracle",
        "photon",
        "redhat",
        "rhel",
        "rocky",
        "sles",
        "suse",
        "ubuntu",
        "wolfi",
    }
)
#: Qualifier keys printed as they are (the purl specification's known keys and those Syft writes).
QUALIFIER_KEYS = frozenset(
    {
        "arch",
        "checksum",
        "classifier",
        "distro",
        "download_url",
        "epoch",
        "extension",
        "file_name",
        "os",
        "package-id",
        "platform",
        "repository_url",
        "type",
        "upstream",
        "vcs_url",
        "vendor",
    }
)
#: Words printed as they are in a not-read reason: the collector's own reason texts. Any other word is ``<word>``.
_REASON_WORDS = """
    a absent account address an analysis analysis_status ancestor anchore and annotation annotations another are arn
    as at attribution auto aws_core base_digest base-image be because body but by ceiling characters collector
    complete computing_core container context could created cyclonedx decide deeply did document drift ecs entry
    excluded false findings finish for form from grid had has have holds http https id identity ies image image_digest
    images in installed instance inventory is it its json key kubernetes later left limit limits linked list listed
    lists long longer model name named narrow needed nests no node none not nothing not-in-anchore object objects of
    offered on one only or out over parsed partition plain pod reached read record recorded records refused region
    reported resolved row run running running_only run_time s sbom scanner scope selected selectors so source
    source-authenticated stored stores superseded tags than that the their them they this to too types under
    unverified usable uuid v verdict verifier vulnerability was well-formed were which withdrawn within without write
    written minute minutes time response responses shape committed contract match matched policy vex annotation
    timeout timed error failed request requests status returned return parameter refused: parse parsing
    """
REASON_WORDS = frozenset(_REASON_WORDS.split())
#: Scope words printed as they are; the scope's other parts (digests, ids) are dropped.
_LABELS = frozenset(
    {
        "ancestors",
        "annotations",
        "malware",
        "malware-file",
        "malware-resolution",
        "base",
        "create",
        "ecs",
        "ecs-containers",
        "entries",
        "excluded",
        "feeds",
        "image",
        "images",
        "inventories",
        "inventory",
        "kubernetes",
        "not_running",
        "link",
        "policy",
        "probe",
        "rejected",
        "resolution",
        "sbom",
        "sbom-inventory",
        "scope",
        "selectors-do-not-narrow-images",
        "source",
        "status",
        "supersession",
        "unresolved",
        "unusable",
        "vex",
        "withdrawal",
        "anchore-native",
        "spdx",
        "cyclonedx",
    }
)
#: Every shipped source id (probe:<id>, source:<id>) and SBOM format (sbom:<format>) is a fixed label too (ANCHORE-6).
SCOPE_WORDS = _LABELS | {source.id for source in shipped_manifest()} | set(SBOM_FORMATS.values())
#: Fix fields Anchore writes as text where a finding has no fix.
_NO_FIX = "None"

_DIGEST = re.compile(r"sha256:[0-9a-fA-F]{6,}|\b[0-9a-f]{32,}\b")
_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://\S+")
_QUOTED = re.compile(r"'[^']*'|\"[^\"]*\"")
_PAREN = re.compile(r"\([^()]*\)")
_PATH = re.compile(r"(?<![\w])/[^\s;,]+")
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")
#: Carrier types printed by name; any other type is ``<other type>``.
_CARRIER_TYPES = frozenset({"computing_core__package", "computing_core__host", "computing_core__library"})
#: Plugins whose runs-image edges are printed by name; any other is ``<other plugin>``.
_RUNS_IMAGE_WRITERS = frozenset({"anchore", "aws_core", "computing_core"})
#: The placeholders :func:`reason_shape` inserts, and the only angle-bracketed tokens it lets through.
_PLACEHOLDERS = frozenset({"<digest>", "<url>", "<quoted>", "<detail>", "<path>", "<n>"})
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_:.-]*")


class Leak(Exception):
    """The report would print a value it read."""


# ── purls ────────────────────────────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Purl:
    """A purl split into the parts the comparison needs; ``None`` from :func:`parse_purl` when it is not one."""

    type: str
    namespace: tuple[str, ...]
    name: str
    version: str
    qualifiers: tuple[tuple[str, str], ...]  # in the order written

    def without_qualifiers(self) -> tuple[str, tuple[str, ...], str, str]:
        return (self.type, self.namespace, self.name, self.version)

    def sorted_qualifiers(self) -> tuple[tuple[str, str], ...]:
        return tuple(sorted(self.qualifiers))


def parse_purl(text: Any) -> Purl | None:
    """``pkg:type/namespace/name@version?qualifiers#subpath``, decoded; None for anything that is not a purl."""
    if not isinstance(text, str) or text[:4].lower() != "pkg:":
        return None
    body = text[4:].split("#", 1)[0].lstrip("/")
    body, _, query = body.partition("?")
    path, at, version = body.rpartition("@")
    if not at or "/" not in path:
        path, version = body, ""
    parts = [unquote(p) for p in path.split("/") if p]
    if len(parts) < 2:
        return None
    qualifiers = []
    for pair in query.split("&") if query else []:
        key, _, value = pair.partition("=")
        if key:
            qualifiers.append((key.lower(), unquote(value)))
    return Purl(parts[0].lower(), tuple(parts[1:-1]), parts[-1], unquote(version), tuple(qualifiers))


def skeleton(purl: Purl) -> str:
    """The purl's shape: its type, distribution namespace and qualifier keys where they are on a fixed list, else placeholders."""
    kind = purl.type if purl.type in PURL_TYPES else "<type>"
    spaces = []
    for index, part in enumerate(purl.namespace):
        # The list's spelling, never the stored one: casing is the instance's choice (anchore-tap#117 round 2).
        spaces.append(part.lower() if index == 0 and part.lower() in DISTROS else "<namespace>")
    head = "/".join(["pkg:" + kind, *spaces, "<name>"])
    head += "@<version>" if purl.version else ""
    keys = [key if key in QUALIFIER_KEYS else "<key>" for key, _ in purl.qualifiers]
    return head + ("?" + "&".join(keys) if keys else "")


def compare(finding: Purl, inventory: list[Purl]) -> str:
    """How a finding's purl stands against its image's installed packages: the closest match, by a fixed order."""
    if not inventory:
        return "no inventory"
    if any(p == finding for p in inventory):
        return "exact"
    if any(
        p.without_qualifiers() == finding.without_qualifiers() and p.sorted_qualifiers() == finding.sorted_qualifiers()
        for p in inventory
    ):
        return "same but qualifier order"
    if any(p.without_qualifiers() == finding.without_qualifiers() for p in inventory):
        return "same without qualifiers"
    if any((p.type, p.name, p.version) == (finding.type, finding.name, finding.version) for p in inventory):
        return "same type, name and version; namespace differs"
    if any((p.name, p.version) == (finding.name, finding.version) for p in inventory):
        return "same name and version; type differs"
    if any((p.type, p.name) == (finding.type, finding.name) for p in inventory):
        return "same name; version differs"
    return "no match"


COMPARISONS = (
    "exact",
    "same but qualifier order",
    "same without qualifiers",
    "same type, name and version; namespace differs",
    "same name and version; type differs",
    "same name; version differs",
    "no match",
    "no inventory",
    "no image host link",
)


# ── reasons ──────────────────────────────────────────────────────────────────────────────────────────────────────


def scope_shape(scope: Any) -> str:
    """A not-read scope by its words on the fixed list; ids and digests are dropped."""
    if not isinstance(scope, str):
        return "<scope>"
    words = [part for part in scope.split(":") if part in SCOPE_WORDS]
    return ":".join(words) if words else "<scope>"


def reason_shape(reason: Any) -> str:
    """A not-read reason with every value replaced: digests, urls, quoted and bracketed text, paths, numbers, other words."""
    if not isinstance(reason, str):
        return "<reason>"
    text = _DIGEST.sub(" <digest> ", reason)
    text = _URL.sub(" <url> ", text)
    text = _QUOTED.sub(" <quoted> ", text)
    # Innermost first, and the placeholder carries no bracket, so each pass removes a pair and the loop ends.
    while _PAREN.search(text):
        text = _PAREN.sub(" <detail> ", text)
    text = _PATH.sub(" <path> ", text)
    text = _NUMBER.sub(" <n> ", text)
    out = []
    for token in text.split():
        # Only the placeholders this function inserts pass as they are: a stored reason's own angle-bracketed
        # text is a value like any other (anchore-tap#117 review, Codex).
        # Each token prints as a fixed placeholder, a listed word in its listed (lower-case) spelling, or <word>;
        # punctuation is dropped, so neither casing nor punctuation can carry a value (anchore-tap#117 round 2).
        if token.rstrip(".,;:") in _PLACEHOLDERS:
            out.append(token.rstrip(".,;:"))
            continue
        core = token.strip(".,;:!?()'\"").lower()
        if core:
            out.append(core if core in REASON_WORDS else "<word>")
    return " ".join(out)[:400]


# ── gathering ────────────────────────────────────────────────────────────────────────────────────────────────────


@dataclass
class ScannerFacts:
    """What one scanner's writes show, as counts and shapes only."""

    scheme: str = "unknown"
    runs: int = 0
    settings: dict[str, Any] = field(default_factory=dict)
    images: dict[str, Any] = field(default_factory=dict)
    not_read: Counter[tuple[str, str]] = field(default_factory=Counter)
    findings_current: int = 0
    findings_with_purl: int = 0
    comparisons: Counter[str] = field(default_factory=Counter)
    linked_by_comparison: Counter[str] = field(default_factory=Counter)
    finding_skeletons: Counter[str] = field(default_factory=Counter)
    package_skeletons: Counter[str] = field(default_factory=Counter)
    fix: Counter[str] = field(default_factory=Counter)
    will_not_fix: Counter[str] = field(default_factory=Counter)
    suggested_when_none: int = 0
    images_with_findings: int = 0
    images_with_inventory: int = 0


@dataclass
class GridFacts:
    """Grid-wide counts the chain needs, and everything identifying that was read (for the leak check)."""

    scanners: list[ScannerFacts] = field(default_factory=list)
    sboms: Counter[str] = field(default_factory=Counter)
    edges: dict[str, int] = field(default_factory=dict)
    nodes: dict[str, int | None] = field(default_factory=dict)
    fix_states: Counter[str] = field(default_factory=Counter)
    carriers: Counter[str] = field(default_factory=Counter)
    runs_image: Counter[str] = field(default_factory=Counter)
    #: Every identifying value read, mapped to a fixed, values-free description of its kind (for the refusal).
    seen: dict[str, str] = field(default_factory=dict)


def _live_edges(slug: str) -> Any:
    from tap_grid.models import Edge

    return Edge.objects.filter(edge_type=slug, entity__deleted_at__isnull=True)


def _remember(seen: dict[str, str], kind: str, *values: Any) -> None:
    """Guard each value of at least four characters, filed under ``kind``, a fixed phrase that names no value."""
    for value in values:
        if isinstance(value, str) and len(value) >= 4:
            seen.setdefault(value, kind)
        elif isinstance(value, (list, tuple, set)):
            _remember(seen, kind, *value)
        elif isinstance(value, dict):
            _remember(seen, kind, *value.values())


def _scheme(api_root: Any) -> str:
    if not isinstance(api_root, str) or not api_root:
        return "unknown"
    scheme = urlsplit(api_root).scheme.lower()
    return scheme if scheme in {"http", "https"} else "other"


def _flag(value: Any) -> str:
    return (
        {True: "true", False: "false", None: "not recorded"}.get(value, "other")
        if isinstance(value, (bool, type(None)))
        else "other"
    )


def _image_inventories(findings: Iterable[Any], seen: dict[str, str]) -> tuple[dict[Any, Any], dict[Any, list[Purl]]]:
    """Each finding's image host (by its found-on-image edge) and, per host, the purls of the packages it installs."""
    from tap_plugin.computing_core.models.package import Package

    host_of = dict(
        _live_edges("FOUND_ON_IMAGE__anchore")
        .filter(from_entity_id__in=list(findings))
        .values_list("from_entity_id", "to_entity_id")
    )
    hosts = set(host_of.values())
    installs: dict[Any, list[Any]] = {host: [] for host in hosts}
    for host, package in (
        _live_edges("INSTALLS_PACKAGE__computing_core")
        .filter(from_entity_id__in=list(hosts))
        .values_list("from_entity_id", "to_entity_id")
    ):
        installs[host].append(package)
    package_ids = {p for ps in installs.values() for p in ps}
    purls = dict(Package.objects.filter(entity_id__in=package_ids).values_list("entity_id", "purl"))
    _remember(seen, "an installed package's purl", list(purls.values()))
    inventories = {
        host: [p for p in (parse_purl(purls.get(pid)) for pid in ids) if p is not None]
        for host, ids in installs.items()
    }
    return host_of, inventories


def gather() -> GridFacts:
    """Read the grid; must run with a bound actor that holds ``grid.read``."""
    from tap_plugin.anchore import neutral
    from tap_plugin.anchore.models.finding import AnchoreFinding
    from tap_plugin.anchore.models.scan_run import AnchoreScanRun
    from tap_plugin.anchore.models.scanner import AnchoreScanner

    from tap_grid.registry import get_model_class

    facts = GridFacts()
    seen = facts.seen
    linked = set(_live_edges("FOUND_IN_PACKAGE__anchore").values_list("from_entity_id", flat=True))
    scanners = list(
        AnchoreScanner.objects.order_by("entity_id").values("scanner_key", "instance_name", "api_root", "account")
    )
    for scanner in scanners:
        key = scanner["scanner_key"]
        _remember(seen, "the scanner key", key)
        _remember(seen, "the instance name", scanner["instance_name"])
        _remember(seen, "the account", scanner["account"])
        _remember(seen, "the instance address", scanner["api_root"])
        host = urlsplit(scanner["api_root"] or "").hostname
        _remember(seen, "the instance host name", host)
        one = ScannerFacts(scheme=_scheme(scanner["api_root"]))
        runs = AnchoreScanRun.objects.filter(scanner_key=key, finished_at__isnull=False)
        one.runs = runs.count()
        latest = runs.order_by("-finished_at").first()
        if latest is not None:
            settings = latest.settings if isinstance(latest.settings, dict) else {}
            _remember(seen, "a run setting (a selector or the run configuration id)", settings)
            scope = settings.get("scope") if isinstance(settings.get("scope"), dict) else {}
            create = settings.get("create") if isinstance(settings.get("create"), dict) else {}
            one.settings = {
                "create.kubernetes": _flag(create.get("kubernetes")),
                "create.ecs": _flag(create.get("ecs")),
                "scope.running_only": _flag(scope.get("running_only")),
                "scope.aws_account_ids": f"{len(scope.get('aws_account_ids') or [])} listed",
                "scope.context_prefixes": f"{len(scope.get('context_prefixes') or [])} listed",
                "scope.repository_prefixes": f"{len(scope.get('repository_prefixes') or [])} listed",
                "vulnerabilities.vendor_only": _flag((settings.get("vulnerabilities") if isinstance(settings.get("vulnerabilities"), dict) else {}).get("vendor_only")),
            }
            one.images = {
                name: getattr(latest, name)
                for name in (
                    "images_listed",
                    "images_selected",
                    "images_out_of_scope",
                    "images_not_in_anchore",
                    "inventory_stale",
                )
            }
            for entry in latest.scopes_not_read or []:
                if isinstance(entry, dict):
                    # A scope is fixed labels plus, sometimes, an id (a digest). The labels are printed on purpose from
                    # SCOPE_WORDS, so only the parts that are not labels are values to guard (ANCHORE-6: the whole scope
                    # string made a bare label such as "inventory" read as a leaked value).
                    scope = entry.get("scope")
                    if isinstance(scope, str):
                        _remember(
                            seen,
                            "an id inside a not-read scope",
                            [part for part in scope.split(":") if part not in SCOPE_WORDS],
                        )
                    one.not_read[(scope_shape(entry.get("scope")), reason_shape(entry.get("reason")))] += 1
        findings = AnchoreFinding.objects.filter(scanner_key=key, state="current")
        rows = list(
            findings.values_list(
                "entity_id", "target_kind", "target_key", "purl", "fix", "will_not_fix", "suggested_fix_version"
            )
        )
        one.findings_current = len(rows)
        image_rows = [r for r in rows if r[1] == "image"]
        one.images_with_findings = len({r[2] for r in image_rows})
        host_of, inventories = _image_inventories([r[0] for r in image_rows], seen)
        one.images_with_inventory = sum(1 for ids in inventories.values() if ids)
        for inventory in inventories.values():
            for purl in inventory:
                one.package_skeletons[skeleton(purl)] += 1
        for entity_id, kind, target, purl_text, fix, will_not_fix, suggested in rows:
            # Anchore's fixed word for "no fix" is vocabulary the report prints, not a value of the instance's.
            _remember(seen, "an image digest", target)
            _remember(seen, "a finding's purl", purl_text)
            _remember(seen, "a fix version", None if fix == _NO_FIX else fix, suggested)
            if fix is None:
                one.fix["not returned (null)"] += 1
            elif isinstance(fix, str) and fix.strip() == _NO_FIX:
                one.fix['"None" (no fix in Anchore\'s feed)'] += 1
                one.suggested_when_none += bool(suggested)
            elif isinstance(fix, str) and fix.strip():
                one.fix["a fix version"] += 1
            else:
                one.fix["empty text"] += 1
            one.will_not_fix[_flag(will_not_fix)] += 1
            purl = parse_purl(purl_text)
            if purl is None or kind != "image":
                continue
            one.findings_with_purl += 1
            one.finding_skeletons[skeleton(purl)] += 1
            host = host_of.get(entity_id)
            verdict = "no image host link" if host is None else compare(purl, inventories.get(host, []))
            one.comparisons[verdict] += 1
            one.linked_by_comparison[verdict] += entity_id in linked
        facts.scanners.append(one)

    # SBOM documents describing image hosts, by format and by who holds them.
    from tap_plugin.computing_core.models.sbom_document import SbomDocument

    keys_ = {s["scanner_key"] for s in scanners}
    for fmt, source, note, parse_status, verified in SbomDocument.objects.values_list(
        "format", "authenticated_source", "verification_note", "parse_status", "verified"
    ):
        kind = fmt if fmt in {"cyclonedx", "spdx", "anchore-native"} else "<format>"
        if source in keys_:
            holder = "parsed by an Anchore scanner"
        elif isinstance(note, str) and note.startswith("unsigned; read from"):
            holder = "recorded by Anchore, not parsed"
        elif verified is True:
            holder = "verified by a signer"
        else:
            holder = "held by another writer"
        # computing_core's parse_status: valid, invalid, or null for never parsed.
        status = {None: "not checked", "valid": "valid", "invalid": "invalid"}.get(parse_status, "<status>")
        facts.sboms[f"{kind} · {holder} · parse {status}"] += 1

    for slug in (
        "FOUND_IN_PACKAGE__anchore",
        "FOUND_ON_IMAGE__anchore",
        "FOUND_IN_SBOM__anchore",
        "RECORDS_IMAGE__anchore",
        "OBSERVES_IMAGE__anchore",
        "INDEXES_PLATFORM_IMAGE__anchore",
        "RUNS_IMAGE__computing_core",
        "FOUND_ON_COMPLIANCE_TARGET__compliance_core",
        "INSTALLS_PACKAGE__computing_core",
        "DESCRIBES_HOST__computing_core",
        "RUNS_CONTAINER__computing_core",
        "SCHEDULED_ON_NODE__computing_core",
        "BACKED_BY_HOST__computing_core",
        "REGISTERS_NODE__computing_core",
        "CONTAINS_POD__computing_core",
    ):
        facts.edges[slug] = _live_edges(slug).count()
    for slug in (
        "computing_core__kubernetes_cluster",
        "computing_core__kubernetes_namespace",
        "computing_core__kubernetes_node",
        "computing_core__kubernetes_pod",
        "computing_core__kubernetes_container",
        "anchore__anchore_runtime_image",
        "computing_core__package",
    ):
        try:
            facts.nodes[slug] = get_model_class(slug).objects.count()
        except LookupError:
            facts.nodes[slug] = None

    # The neutral findings: what carries them, and the fix state on their edge to the vulnerability.
    from tap_plugin.compliance_core.models.compliance_finding import ComplianceFinding

    neutral_ids = set(ComplianceFinding.objects.filter(source=neutral.SOURCE).values_list("entity_id", flat=True))
    carriers = list(
        _live_edges(neutral.CARRIES)
        .filter(to_entity_id__in=neutral_ids)
        .values_list("from_entity__entity_type", flat=True)
    )
    # Entity types print only from a fixed list: a grid can register a plugin whose type names are its own.
    facts.carriers = Counter(kind if kind in _CARRIER_TYPES else "<other type>" for kind in carriers)
    facts.carriers["no carrier"] = len(neutral_ids) - len(
        set(_live_edges(neutral.CARRIES).filter(to_entity_id__in=neutral_ids).values_list("to_entity_id", flat=True))
    )
    for properties in (
        _live_edges(neutral.CONCERNS).filter(from_entity_id__in=neutral_ids).values_list("properties", flat=True)
    ):
        properties = properties if isinstance(properties, dict) else {}
        state = properties.get("fix_state")
        listed = properties.get("fixed_versions")
        facts.fix_states[
            f"fix_state {state if state in {'fixed', 'not-fixed', 'wont-fix', 'unknown'} else ('absent' if state is None else '<other>')} · fixed_versions {'absent' if listed is None else ('empty' if listed == [] else 'listed')}"
        ] += 1
    facts.edges["FOUND_ON_COMPLIANCE_TARGET__compliance_core (from Anchore's neutral findings)"] = (
        _live_edges("FOUND_ON_COMPLIANCE_TARGET__compliance_core").filter(from_entity_id__in=neutral_ids).count()
    )

    # Runs-image: where its targets stand against what Anchore holds.
    from tap_plugin.computing_core.models.host import Host

    targets = list(_live_edges("RUNS_IMAGE__computing_core").values_list("from_entity__entity_type", "to_entity_id"))
    recorded = set(_live_edges("RECORDS_IMAGE__anchore").values_list("to_entity_id", flat=True))
    carried = set(_live_edges("FOUND_ON_IMAGE__anchore").values_list("to_entity_id", flat=True))
    indexes = set(_live_edges("INDEXES_PLATFORM_IMAGE__anchore").values_list("from_entity_id", flat=True))
    for source_type, target in targets:
        owner = source_type.split("__", 1)[0] if isinstance(source_type, str) else ""
        owner = owner if owner in _RUNS_IMAGE_WRITERS else "<other plugin>"
        if target in carried:
            where = "an image with Anchore findings"
        elif target in indexes:
            where = "an index Anchore linked to its platform image"
        elif target in recorded:
            where = "an image Anchore records, with no finding"
        else:
            where = "an image Anchore does not record"
        facts.runs_image[f"from {owner} · to {where}"] += 1
    _remember(
        seen,
        "a runs-image host id",
        list(Host.objects.filter(entity_id__in={t for _, t in targets}).values_list("stable_id", flat=True)),
    )
    return facts


# ── the report ───────────────────────────────────────────────────────────────────────────────────────────────────


def _table(rows: Iterable[tuple[Any, ...]], header: tuple[str, ...]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    body = [("| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |") for row in rows]
    return lines + (body or ["| " + " | ".join(["(none)"] + [""] * (len(header) - 1)) + " |"])


def report(facts: GridFacts, plugin_version: str) -> str:
    """The Markdown report. Raises :class:`Leak` when any value it read appears in it."""
    out = [
        f"## anchore field check (anchore-tap {plugin_version})",
        "",
        "Counts and shapes only: every name, digest, version, address and selector is withheld.",
        "",
    ]
    out.append(f"Scanners on the grid: {len(facts.scanners)}")
    for number, one in enumerate(facts.scanners, start=1):
        out += ["", f"### Scanner {number}", "", f"- instance read over: {one.scheme}", f"- finished runs: {one.runs}"]
        out += [f"- {name}: {value}" for name, value in one.settings.items()]
        out += [
            f"- latest run {name}: {'not recorded' if value is None else value}" for name, value in one.images.items()
        ]
        out += ["", "Latest run, not read (scope · reason · count):", ""]
        out += _table(((s, r, n) for (s, r), n in sorted(one.not_read.items())), ("scope", "reason", "count"))
        out += [
            "",
            f"Current findings: {one.findings_current}; on {one.images_with_findings} image(s), {one.images_with_inventory} of which install packages on the grid; {one.findings_with_purl} image finding(s) carry a purl.",
            "",
        ]
        out += [
            "Finding purl against its image's installed packages (closest match · findings · with a finding-to-package edge):",
            "",
        ]
        out += _table(
            ((c, one.comparisons[c], one.linked_by_comparison[c]) for c in COMPARISONS if one.comparisons[c]),
            ("comparison", "findings", "linked"),
        )
        out += ["", "Finding purl shapes (top 15):", ""]
        out += _table(one.finding_skeletons.most_common(15), ("shape", "findings"))
        out += ["", "Installed package purl shapes on those images (top 15):", ""]
        out += _table(one.package_skeletons.most_common(15), ("shape", "packages"))
        out += ["", "Fix field as Anchore returned it:", ""]
        out += _table(sorted(one.fix.items()), ("fix", "findings"))
        out += [
            "",
            f'will_not_fix: {", ".join(f"{k} {v}" for k, v in sorted(one.will_not_fix.items())) or "none"}; findings with fix "None" that carry a suggested_fix_version: {one.suggested_when_none}',
        ]
    out += ["", "### Grid", "", "SBOM documents (format · holder · parse status):", ""]
    out += _table(sorted(facts.sboms.items()), ("document", "count"))
    out += ["", "Anchore's neutral findings, by carrier type:", ""]
    out += _table(sorted(facts.carriers.items()), ("carrier", "findings"))
    out += ["", "Fix state on their edge to the vulnerability:", ""]
    out += _table(sorted(facts.fix_states.items()), ("edge", "count"))
    out += ["", "Runs-image edges, by writer and where they land:", ""]
    out += _table(sorted(facts.runs_image.items()), ("edge", "count"))
    out += ["", "Edges:", ""]
    out += _table(facts.edges.items(), ("edge type", "live"))
    out += ["", "Nodes:", ""]
    out += _table(((k, "type not installed" if v is None else v) for k, v in facts.nodes.items()), ("type", "live"))
    text = "\n".join(out) + "\n"
    leaked = [kind for value, kind in facts.seen.items() if value in text]
    if leaked:
        # Name the kinds, never the values, so a refusal can be diagnosed without a bypass (ANCHORE-6).
        kinds = ", ".join(f"{kind} ({count})" for kind, count in sorted(Counter(leaked).items()))
        raise Leak(f"the report would print {len(leaked)} value(s) it read: {kinds}; nothing was printed")
    return text
