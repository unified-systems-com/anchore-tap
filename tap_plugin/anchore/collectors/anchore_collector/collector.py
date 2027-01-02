"""The Anchore collector: one run reads the one scanner its run configuration names and writes each image as it reads it.

A run reads the run configuration it was started with (req-anchore-run-configuration): its settings
name the account, the scope, the limits and what to create, and its ``secret_ref`` names the one
``anchore_api_credential`` envelope that reaches the instance. It probes the instance (the account
must be the configured one, and is then confirmed with core, req-tap-cares-runconfig-credential-6), runs the
self-test, lists the images, reads each analyzed image's vulnerabilities, and records what it read
and what it did not. A scanner that fails its probe or self-test, whose image list cannot be read, or that answers in a shape the
committed contract does not describe, is skipped: nothing more is written for it, and only the images already
written stay; a single image that cannot be read
(a failed request, a timeout) is recorded as not read and leaves its findings as they were. Reads only (``ReadOnlyClient``), each bounded by a wall-clock ceiling. Anchore's data is stored
as returned (req-anchore-findings-3); a finding a successful read of its image no longer reports is
marked withdrawn (not resolved: nobody reported a fix), never deleted, and an image that could not be read leaves its findings untouched.

Which images are read is the scope's decision (req-anchore-scope): the run reads Anchore's runtime
inventory, selects the records that count as running and are in scope, and reads only those images,
or every listed image when the settings set ``running_only`` false. Each selected inventory record
is written as a runtime image node. An image the scope leaves out is not read and its findings are
left as they were.

An ECS container Anchore reports is joined to the aws_core container with the same ARN, where the
grid has one, by ``RUNS_IMAGE`` to its image host; nothing on that container is written
(req-anchore-shared-1, -2). One the grid does not have is counted, unless the settings set
``create.ecs``: then the container and the task, service and cluster it leads to are created where
the grid has none, from what Anchore reported, with the hazards the spec lists.

With ``create.kubernetes``, the Kubernetes objects behind the running containers
are written into computing_core's Kubernetes types: cluster, namespace, node (with its host row),
pod and container, and the edges between them (req-anchore-inventory-kubernetes).

Each image is written as soon as it is read, one GRIFT write per image, and the run ends with a write of
the running inventory, then one of the scanner and the run record (req-anchore-limits-9). Each image's VEX annotations
are read and written with it (req-anchore-vex). Not in this slice: application reads.

Spec: specs/spec-anchore-v0.md (req-anchore-findings, -probe, -selftest, -states, -scope, -inventory).
"""

import copy
import json
import threading
import time
import uuid
from urllib.parse import unquote
from dataclasses import dataclass, field
from dataclasses import fields as dataclass_fields
from datetime import UTC, datetime, timedelta
from pathlib import Path
from collections import Counter, deque
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from itertools import repeat
from typing import Any, ClassVar, Protocol

from tap_cares.collectors import CeilingExceeded, CollectorBase, CollectorConfig, run_with_ceiling
from tap_cares.run_context import CollectionContext
from tap_cares.run_record import AccountMismatchError
from tap_cares.run_report import Scope
from tap_cares.secrets.models import SecretRef
from tap_cares.secrets.registry import resolve_secret
from tap_grid.falsifiers import DROPPED_FROM_OBSERVATION, Expected, FalsifyContext, Probe
from tap_grid.grift.upgrade import build_header
from tap_plugin.anchore import batching, kubernetes, neutral, scopes
from tap_plugin.computing_core.package_identity import from_purl
from tap_plugin.computing_core.sbom import SbomParseError, Verification, parse_cyclonedx
from tap_plugin.computing_core.sbom.parser import PACKAGE_PURL_TYPES
from tap_plugin.computing_core.sbom.verification import PLAINTEXT_SOURCES_ENV, plaintext_sources_allowed
from tap_plugin.anchore import scope as scoping
from tap_cares.collectors.readiness import CollectorReadinessStatus, CollectorSelfTestResult, check_fail, check_pass
from tap_plugin.anchore.client import TOTAL_BUDGET_SECONDS, ClientError, ReadOnlyClient, Reply, fill
from tap_plugin.anchore.collectors.anchore_collector import decompose, store
from tap_plugin.anchore.collectors.anchore_collector.gate import previous_spec_served, run_selftest
from tap_plugin.anchore.collectors.anchore_collector.manifest import Source, shipped_manifest
from tap_plugin.anchore.collectors.anchore_collector.probe import ProbeError, run_probe
from tap_plugin.anchore.collectors.anchore_collector.validate import validate_body
from tap_plugin.anchore.reconcile import image as image_probe
from tap_plugin.anchore.credential import KIND, SCOPE, Credential, CredentialError, SettingsError, canonical_root, connection_from_secret, credential_from, credential_schema, settings_schema

# record_* call-site tokens, minted with scripts/log-site-id.
_SITE_RUN_STARTED = "7797"
_SITE_ADDRESS_CHANGED = "a1d7"
_SITE_NO_CREDENTIAL = "863b"
_SITE_SCANNER_SKIPPED = "29b1"
_SITE_SELFTEST = "eb84"
_SITE_IMAGES_NOT_READ = "99cc"
_SITE_IMAGE_NOT_READ = "5753"
_SITE_FIELDS_DROPPED = "adfb"
_SITE_ENTRIES = "73f3"
_SITE_STALE_FEEDS = "d0d8"
_SITE_RUN_FINISHED = "5c3d"
_SITE_NOTHING_WRITTEN = "ecc2"
_SITE_SBOM_NOT_READ = "bf32"
_SITE_NOT_LINKED = "f422"
_SITE_HOST_CREATED = "729b"
_SITE_PLAINTEXT = "684a"
_SITE_INVENTORY_NOT_READ = "8828"
_SITE_SCOPE = "8f55"
_SITE_VULN_FILTER = "a7d1"
_SITE_INVENTORY_UNUSABLE = "a83a"
_SITE_ECS_LINK = "2f25"
_SITE_ECS_CREATE = "b1f6"
_SITE_KUBERNETES = "0070"
_SITE_BASE_IMAGE = "57eb"
_SITE_RUN_LIMIT = "49b9"
_SITE_PARENT_DIGEST = "7591"
_SITE_SBOM_PARSED = "dc6c"
_SITE_PACKAGE_JOINS = "63b0"
_SITE_SBOM_PLAINTEXT = "44c2"
_SITE_SBOM_LINKS = "932c"
_SITE_SBOM_NOT_PARSED = "5e0a"
_SITE_BATCHES = "c9cb"
_SITE_POLICY = "0c47"
_SITE_VEX = "2bfb"
_SITE_SCOPES = "c9fe"
_SITE_NEUTRAL = "6251"
_SITE_ACCOUNT_CONFIRMED = "a1cc"
_SITE_WRITE_REFUSED = "d7e2"
_SITE_WITHDRAWALS = "3e9a"
_SITE_MALWARE = "4c1e"
_SITE_THROTTLED = "a45a"

#: The run's one scope is the account its configuration names (TAP convention `account`).
_SCOPE_KIND = "account"

#: A read's own budget is TOTAL_BUDGET_SECONDS; the ceiling sits above it so the client's
#: retry accounting ends the call first and the ceiling only catches what that cannot (DNS, a trickle).
READ_CEILING_SECONDS = TOTAL_BUDGET_SECONDS + 30
#: A feed whose last sync is older than this is recorded as stale (req-anchore-probe-3); it is a fact, not a verdict.
FEED_MAX_AGE = timedelta(days=2)
#: How many dropped values a run record lists by name; the counts are always exact.
_LISTED = 50
#: The most pages of ECS containers one run reads. The list has no documented end marker, so a page
#: that adds nothing new ends it; this is the stop for an instance that never sends one.
ECS_PAGE_LIMIT = 500
#: computing_core's Kubernetes types (req-computing-core-kubernetes), by the plan's kind.
KUBERNETES_TYPES = {kind: f"computing_core__kubernetes_{kind}" for kind in ("cluster", "namespace", "node", "pod", "container")}
#: The four lists and the wrapper keys each may arrive under. The vendor's file puts the node and
#: pod lists under ``namespaces``, which looks like a copy of the namespace response; the natural
#: key is accepted too until a recorded response settles it (req-anchore-inventory-kubernetes-3).
KUBERNETES_LISTS = (
    ("kubernetes_namespaces", ("namespaces",)),
    ("kubernetes_nodes", ("nodes", "namespaces")),
    ("kubernetes_pods", ("pods", "namespaces")),
    ("kubernetes_containers", ("containers",)),
)


class AnchoreCollectorError(Exception):
    """The run wrote nothing."""


def _parse_refusal(exc: BaseException) -> str:
    """The parser's refusal as a fixed reason: which of its caps a document met, or that it refused it otherwise."""
    text = str(exc)
    if isinstance(exc, RecursionError) or "depth cap" in text:
        return "CycloneDX over the parser's depth cap (computing_core)"
    if "size cap" in text:
        return "CycloneDX over the parser's size cap (computing_core)"
    if "component cap" in text:
        return "CycloneDX over the parser's component cap (computing_core)"
    return "CycloneDX the parser refused (the not-read list names why)"


class _ScannerSkipped(Exception):
    """The scanner is skipped and nothing is written for it."""


def _resolve(config: CollectorConfig) -> Credential:
    """The configuration's credential and settings, validated; raises CredentialError or SettingsError."""
    qualified = config.secret_ref
    if not qualified:
        raise CredentialError("anchore", "the run configuration names no secret_ref")
    scope, _, key = qualified.partition(":")
    if scope != SCOPE:
        # Core checks the envelope's kind, not its scope; this collector reads only its own (req-anchore-connection).
        raise CredentialError(qualified, f"the run configuration's secret_ref is in scope {scope!r}; this collector reads only scope {SCOPE!r}")
    try:
        secret = resolve_secret(SecretRef(scope=scope, key=key))
    except Exception:  # noqa: BLE001 — any failure to resolve is "not loaded"; its text is not checked for values
        raise CredentialError(qualified, "the envelope is not loaded") from None
    return credential_from(connection_from_secret(qualified, secret.kind, secret.data), config.settings)


@dataclass
class _Scanner:
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    findings: int = 0
    #: Findings read this run that Anchore marked will_not_fix (only possible with vendor_only false).
    findings_will_not_fix: int = 0
    #: Held will-not-fix findings left as they were because vendor_only true hides them from the read.
    will_not_fix_unobserved: int = 0
    withdrawn: int = 0
    #: Of ``withdrawn``, the findings of images that stopped running, and of images Anchore no longer holds (req-anchore-withdrawal).
    withdrawn_not_running: int = 0
    withdrawn_target_not_returned: int = 0
    images_read: int = 0
    images_not_read: int = 0
    #: Of the images not read, those whose write was refused after part of it had landed (anchore-tap#105).
    images_partly_written: int = 0
    sboms: int = 0
    hosts_created: int = 0
    unlinked_images: int = 0
    vulnerability_links: int = 0
    hosts: set[str] = field(default_factory=set)
    sbom_refs: dict[str, str] = field(default_factory=dict)
    describes: set[tuple[str, str]] = field(default_factory=set)
    runtime_images: int = 0
    ecs_links: int = 0
    runs_image: set[tuple[str, str]] = field(default_factory=set)
    #: (image digest, ancestor digest) of each BUILT_ON_IMAGE edge this scanner staged.
    built_on: set[tuple[str, str]] = field(default_factory=set)
    #: Batch refs of the inventory rows (packages, libraries, operating systems, their edges) staged from parsed SBOMs.
    inventory_refs: set[str] = field(default_factory=set)
    #: The one row this scanner staged for each image host (a new host, or a fill of one the grid holds), with
    #: whether the host has a name and an operating system once it is written; and the image records staged.
    staged_hosts: dict[str, dict[str, Any]] = field(default_factory=dict)
    image_records: int = 0
    #: (registry, repository, tag) -> batch ref of each image tag staged; the (tag, image digest) edges staged; tags left out of scope.
    image_tags: dict[tuple[str, str, str], str] = field(default_factory=dict)
    tag_edges: set[tuple[tuple[str, str, str], str]] = field(default_factory=set)
    tags_out_of_scope: int = 0
    #: Policy evaluations read, and how many of them Anchore marked as failing.
    policy_evaluations: int = 0
    policy_failures: int = 0
    policy_untagged: int = 0
    policy_superseded: int = 0
    #: The shared vulnerability records this scanner's findings name and the batch will hold; how many
    #: of them it created and how many it gave a CVSS score; and the neutral findings it wrote.
    vulnerabilities: set[str] = field(default_factory=set)
    #: Of those, the ones still without a CVSS score: the record this run will create, or None for a
    #: record the grid holds. A later finding that carries a score fills it.
    unscored: dict[str, dict[str, Any] | None] = field(default_factory=dict)
    vulnerabilities_created: int = 0
    vulnerabilities_scored: int = 0
    neutral_findings: int = 0
    #: VEX annotations read, those that could not be stored, those joined to a finding, and earlier ones marked withdrawn.
    vex_annotations: int = 0
    vex_unusable: int = 0
    vex_finding_links: int = 0
    vex_withdrawn: int = 0
    #: Malware findings read, earlier ones withdrawn, images whose malware read said the scan ran, reads that did not
    #: return a usable answer, file nodes written, and findings with no file node (path too long, or no image host).
    malware_findings: int = 0
    malware_withdrawn: int = 0
    malware_images_scanned: int = 0
    malware_not_read: int = 0
    malware_files: int = 0
    malware_unlinked: int = 0
    #: Held malware findings left as they were because the read did not say their scanner ran.
    malware_unobserved: int = 0
    #: Content digests of the documents whose parsed inventory this scanner staged (not merely recorded).
    inventory_documents: set[str] = field(default_factory=set)
    #: SBOMs parsed into inventory, documents whose inventory was staged, rows staged, and findings joined to a package.
    sboms_parsed: int = 0
    sboms_staged: int = 0
    package_links: int = 0
    #: SBOMs parsed over plain http (the run asked and the installation allowed it), and ones the installation refused.
    sboms_plaintext: int = 0
    sboms_plaintext_refused: int = 0
    #: Every SBOM document recorded and not parsed into an inventory, by a fixed reason (ANCHORE-4, 2026-12-14).
    sboms_not_parsed: Counter[str] = field(default_factory=Counter)
    #: How each image finding met its package (req-anchore-sbom-6, George Q92): in its image's parsed SBOM, elsewhere
    #: on the grid, created from the finding, not created (setting off), or with no package identity in its purl.
    package_joins: dict[str, int] = field(default_factory=dict)
    #: Package keys this scanner created from findings, and the image findings joined to their SBOM document.
    packages_created: dict[tuple[str, str, str, str], str] = field(default_factory=dict)
    sbom_links: int = 0
    #: (index digest, platform image digest) of each INDEXES_PLATFORM_IMAGE__computing_core edge this scanner staged.
    platform_of: set[tuple[str, str]] = field(default_factory=set)
    #: Images whose vulnerabilities response named a base image, and images read without the base parameter.
    images_with_base: int = 0
    #: Images not read because the run reached its limits.run_time minutes.
    images_out_of_time: int = 0
    #: Ancestors left unwritten because none of their tags is inside repository_prefixes.
    ancestors_out_of_scope: int = 0
    #: Per-image reads attempted that did not return a usable answer (req-anchore-run-report-2):
    #: ancestor lists, policy evaluations (not counting those the run limit stopped) and VEX lists.
    ancestors_not_read: int = 0
    policy_not_read: int = 0
    vex_not_read: int = 0
    images_base_refused: int = 0
    #: ARN -> batch ref of each aws_core ECS node this scanner staged for creation.
    ecs_created: dict[str, str] = field(default_factory=dict)
    #: (kind, natural key) -> batch ref of each Kubernetes object, node host or edge this scanner staged.
    kubernetes: dict[tuple[str, Any], str] = field(default_factory=dict)
    #: The scope fields the scan run records (req-anchore-scope-14).
    run_fields: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Tally:
    """What the image walk could not store, summed over every image and reported once at the end."""

    dropped: list[dict[str, str]] = field(default_factory=list)
    skipped: int = 0
    duplicates: int = 0
    uncarried: set[str] = field(default_factory=set)


@dataclass
class _Shared:
    """What the batch already holds from scanners that finished, so two scanners never stage one node twice.

    A scanner that is skipped contributes nothing here, because everything it staged is dropped with it.
    """

    hosts: set[str] = field(default_factory=set)
    documents: set[str] = field(default_factory=set)
    describes: set[tuple[str, str]] = field(default_factory=set)
    runs_image: set[tuple[str, str]] = field(default_factory=set)
    built_on: set[tuple[str, str]] = field(default_factory=set)
    platform_of: set[tuple[str, str]] = field(default_factory=set)
    inventory_refs: set[str] = field(default_factory=set)
    inventory_documents: set[str] = field(default_factory=set)
    staged_hosts: dict[str, dict[str, Any]] = field(default_factory=dict)
    image_tags: dict[tuple[str, str, str], str] = field(default_factory=dict)
    tag_edges: set[tuple[tuple[str, str, str], str]] = field(default_factory=set)
    ecs_created: dict[str, str] = field(default_factory=dict)
    kubernetes: dict[tuple[str, Any], str] = field(default_factory=dict)
    vulnerabilities: set[str] = field(default_factory=set)
    unscored: dict[str, dict[str, Any] | None] = field(default_factory=dict)

    def absorb(self, scanner: _Scanner) -> None:
        self.vulnerabilities |= scanner.vulnerabilities
        self.unscored.update(scanner.unscored)
        self.ecs_created.update(scanner.ecs_created)
        self.kubernetes.update(scanner.kubernetes)
        self.hosts |= scanner.hosts
        self.documents |= set(scanner.sbom_refs)
        self.describes |= scanner.describes
        self.runs_image |= scanner.runs_image
        self.built_on |= scanner.built_on
        self.platform_of |= scanner.platform_of
        self.inventory_refs |= scanner.inventory_refs
        self.inventory_documents |= scanner.inventory_documents
        self.staged_hosts.update(scanner.staged_hosts)
        self.image_tags.update(scanner.image_tags)
        self.tag_edges |= scanner.tag_edges


@dataclass(frozen=True)
class _Written:
    """How one write of the run ended (req-anchore-limits-9). True only when every batch of it landed.

    A write over limits.max_batch_rows is several batches, sent in order until one is refused
    (req-anchore-limits-7). ``batches`` of ``of`` landed. ``read_landed`` says every batch before the
    closing rows landed, so what the write read is on the grid; ``closed`` of ``closing`` closing rows
    of this plugin's own types then landed with it.
    """

    whole: bool
    batches: int = 0
    of: int = 0
    read_landed: bool = False
    closed: int = 0
    closing: int = 0

    def __bool__(self) -> bool:
        return self.whole

    @property
    def partly(self) -> bool:
        return not self.whole and self.batches > 0

    @property
    def landed_text(self) -> str:
        return f"{self.batches} of {self.of} batch(es) landed"


def _issue_summary(issue: Any) -> str:
    """An importer issue by its code, phase, path and type: never its message, which can quote a refused value."""
    def get(name: str) -> Any:
        return issue.get(name) if isinstance(issue, dict) else getattr(issue, name, None)

    return ", ".join(f"{name} {get(name)}" for name in ("code", "phase", "path", "entity_type") if get(name)) or "with no code"


#: The clock the run time limit is measured on; a test replaces it.
_monotonic = time.monotonic


def _bounded(call: Any, what: str) -> Any:
    return run_with_ceiling(call, READ_CEILING_SECONDS, name=f"anchore-{what}")


@dataclass(frozen=True)
class Failure:
    """Why a read gave nothing. ``incompatible`` means the instance answered in a shape the committed contract does not describe."""

    reason: str
    incompatible: bool = False
    #: The HTTP status, when the instance answered with one that is not 200.
    status: int | None = None

    @property
    def refused(self) -> bool:
        """The instance said the request itself is not one it accepts: 400 or 422, and nothing else.

        Not 401 or 403 (who is asking), not 404 (what is asked for), and not 408 or 429, which are
        about now and not about the request.
        """
        return self.status in (400, 422)


class Reader(Protocol):
    """What the collector's reads need of a client: GET, and nothing else."""

    def get(self, path: str, *, params: dict[str, Any] | None = None, accept: str = "application/json", account_header: bool = True) -> Reply: ...


class _Stopped(Exception):
    """The run stopped reading ahead; the worker leaves its image as it is."""


def _read_key(path: str, params: dict[str, Any] | None) -> tuple[Any, ...]:
    return (path, tuple(sorted((params or {}).items())))


class _Ahead:
    """One image's reads, made ahead of its turn by a worker and kept for the run's thread (req-anchore-limits-10).

    A worker fills it through ``_fetch_image``, which touches nothing but the client. The run's thread
    then reads the image through it with the code it has always used, and each kept answer is handed
    back once in place of a request. A read the worker did not make is made live, so a difference
    between the two costs a request and never an answer. Whether the run's time limit had passed is
    kept too, as the worker found it: an image whose reads started before the limit is finished.
    """

    def __init__(self, live: Reader, stop: threading.Event) -> None:
        self.live = live
        self._stop = stop
        self._filling = True
        self._json: dict[tuple[Any, ...], tuple[Any, Failure | None]] = {}
        self._raw: dict[tuple[Any, ...], Reply | Exception] = {}
        self._past: dict[str, bool] = {}

    def hand_to(self, live: Reader) -> "_Ahead":
        """The worker is done: from here a kept answer is handed back, and a missing one is read through ``live``."""
        self.live, self._filling = live, False
        return self

    def past(self, what: str, deadline: float | None) -> bool:
        if what not in self._past:
            self._past[what] = deadline is not None and _monotonic() >= deadline
        return self._past[what]

    def get_json(self, extract: dict[str, Any], source: Source, path: str, params: dict[str, Any] | None) -> tuple[Any, Failure | None]:
        key = (source.id, *_read_key(path, params))
        if not self._filling:
            kept = self._json.pop(key, None)
            return kept if kept is not None else _read_json(self.live, extract, source, path, params)
        if self._stop.is_set():
            raise _Stopped
        self._json[key] = _read_json(self.live, extract, source, path, params)
        return self._json[key]

    def fetch(self, path: str, what: str) -> None:
        """Worker side of a read the run's thread makes with ``client.get``: the reply is kept, or what the read raised."""
        if self._stop.is_set():
            raise _Stopped
        try:
            self._raw[_read_key(path, None)] = _bounded(lambda: self.live.get(path), what)
        except (CeilingExceeded, ClientError) as exc:
            self._raw[_read_key(path, None)] = exc

    def get(self, path: str, *, params: dict[str, Any] | None = None, accept: str = "application/json", account_header: bool = True) -> Reply:
        kept = self._raw.pop(_read_key(path, params), None) if accept == "application/json" and account_header else None
        if kept is None:
            return self.live.get(path, params=params, accept=accept, account_header=account_header)
        if isinstance(kept, Exception):
            raise kept
        return kept


def _past(client: Reader, what: str, deadline: float | None) -> bool:
    """Whether the run's time limit had passed when this read came up: as the worker found it for an image read ahead, else now."""
    if isinstance(client, _Ahead):
        return client.past(what, deadline)
    return deadline is not None and _monotonic() >= deadline


def _get_json(client: Reader, extract: dict[str, Any], source: Source, path: str, params: dict[str, Any] | None = None) -> tuple[Any, Failure | None]:
    """(body, None) for a read that returned the committed shape, else (None, why). Never raises for what the instance does."""
    if isinstance(client, _Ahead):
        return client.get_json(extract, source, path, params)
    return _read_json(client, extract, source, path, params)


def _read_json(client: Reader, extract: dict[str, Any], source: Source, path: str, params: dict[str, Any] | None) -> tuple[Any, Failure | None]:
    try:
        reply = _bounded(lambda: client.get(path, params=params), source.id)
    except CeilingExceeded:
        return None, Failure("the read did not finish within its ceiling")
    except ClientError as exc:
        return None, Failure(f"not read ({type(exc).__name__})")
    if reply.status != 200:
        return None, Failure(f"HTTP {reply.status}", status=reply.status)
    try:
        body = json.loads(reply.body)
    except ValueError:
        return None, Failure("the body was not JSON", incompatible=True)
    checked = validate_body(extract, source, reply.status, body)
    return (body, None) if checked.ok else (None, Failure(checked.reason or "the body did not match the committed shape", incompatible=True))


def _image_entries(body: Any) -> list[Any] | None:
    items = body.get("items") if isinstance(body, dict) else body
    return items if isinstance(items, list) else None


#: A digest is the finding's target key; a longer one cannot be held, so the image is unidentified.
_MAX_DIGEST = 512


def _fetch_image(ahead: _Ahead, extract: dict[str, Any], by_id: dict[str, Source], settings: Any, deadline: float | None, image: dict[str, Any], digest: str) -> None:
    """Make one image's reads ahead, in the order ``AnchoreCollector._image`` makes them, keeping each answer.

    It repeats that method's conditions for which reads are made and decides nothing that is written. A
    test holds the two together: the requests of a run are the same at any ``limits.max_concurrent_requests``.
    """
    if ahead.past("image", deadline) or image.get("analysis_status") != "analyzed":
        return
    source = by_id["image_vulnerabilities"]
    vuln_path = fill(source.path, image_digest=digest, vuln_type="all")
    filtered = {"vendor_only": "true" if settings.vendor_only else "false"}
    body, failure = ahead.get_json(extract, source, vuln_path, {**filtered, "base_digest": "auto"})
    if failure is not None and failure.refused:
        body, failure = ahead.get_json(extract, source, vuln_path, filtered)
    if failure is not None and failure.incompatible:
        return
    sboms = [(fill(by_id[source_id].path, image_digest=digest), source_id) for source_id in decompose.SBOM_FORMATS]
    if failure is not None or not isinstance(body, dict) or not isinstance(body.get("vulnerabilities"), list):
        for path, source_id in sboms:
            ahead.fetch(path, source_id)
        return
    plain = decompose.OCI_DIGEST.fullmatch(digest) is not None
    if plain:
        ahead.get_json(extract, by_id["image_ancestors"], fill(by_id["image_ancestors"].path, image_digest=digest), None)
        policy = by_id["image_policy_check"]
        for image_tag in decompose.image_tags(image):
            if ahead.past(f"policy:{image_tag}", deadline):
                continue
            _, failure = ahead.get_json(extract, policy, fill(policy.path, image_digest=digest), {"tag": image_tag, "base_digest": "auto"})
            if failure is not None and failure.refused:
                ahead.get_json(extract, policy, fill(policy.path, image_digest=digest), {"tag": image_tag})
    for path, source_id in sboms:
        ahead.fetch(path, source_id)
    if plain:
        ahead.get_json(extract, by_id["image_vuln_annotations"], fill(by_id["image_vuln_annotations"].path, image_digest=digest), None)
    malware = by_id.get("image_malware")
    if malware is not None and not ahead.past("malware", deadline):
        ahead.get_json(extract, malware, fill(malware.path, image_digest=digest), None)


class _Fetcher:
    """Reads images ahead of the run's thread, ``width`` at once (req-anchore-limits-10).

    Each worker thread has its own client, so no connection or session is shared between threads, and a
    worker makes one image's reads one after another, so at most ``width`` requests are open at once.
    ``each`` hands the images back in the order given, and starts the next only when one has been taken
    and used, so at most ``width`` images' answers are held at once.
    """

    def __init__(self, credential: Credential, width: int, fetch: Callable[[_Ahead, str], None]) -> None:
        self._credential = credential
        self._width = width
        self._fetch = fetch
        self._pool = ThreadPoolExecutor(max_workers=width, thread_name_prefix="anchore-fetch")
        self._local = threading.local()
        self._lock = threading.Lock()
        self._clients: list[ReadOnlyClient] = []
        self._stop = threading.Event()

    def _client(self) -> ReadOnlyClient:
        client: ReadOnlyClient | None = getattr(self._local, "client", None)
        if client is None:
            client = self._local.client = ReadOnlyClient(self._credential)
            with self._lock:
                self._clients.append(client)
        return client

    def _one(self, digest: str) -> _Ahead:
        ahead = _Ahead(self._client(), self._stop)
        try:
            self._fetch(ahead, digest)
        except _Stopped:
            pass
        return ahead

    def each(self, digests: list[str], live: Reader) -> Iterator[Reader]:
        waiting: deque[Future[_Ahead]] = deque()
        rest = iter(digests)
        while True:
            for digest in rest:
                waiting.append(self._pool.submit(self._one, digest))
                if len(waiting) >= self._width:
                    break
            if not waiting:
                return
            yield waiting.popleft().result().hand_to(live)

    def close(self) -> int:
        """Stop reading ahead and wait for the reads in flight; how many requests the workers' clients saw answered 429."""
        self._stop.set()
        self._pool.shutdown(wait=True, cancel_futures=True)
        for client in self._clients:
            client.close()
        return sum(client.throttled for client in self._clients)


def add_instance_name(settings: dict[str, Any]) -> dict[str, Any]:
    """Run configuration version 1 -> 2: unchanged.

    Version 2 required ``instance_name`` in the settings; version 3 moved it to the envelope, so a
    version 1 configuration never needs it here and passes on to the 2 -> 3 step as it is.
    """
    return settings


def move_instance_name_to_envelope(settings: dict[str, Any]) -> dict[str, Any]:
    """Run configuration version 2 -> 3: ``instance_name`` moved from the settings to the envelope (ruled 2026-12-06).

    The step cannot see the envelope, so it cannot tell whether the name was copied there or whether
    the two agree. It refuses any configuration that still holds the name, and passes one that does
    not, so a name is never discarded unseen: the operator puts it in the envelope and removes it here.
    """
    if "instance_name" in settings:
        raise ValueError(
            "instance_name moved to the envelope: set it in the anchore_api_credential envelope this configuration names, "
            "then remove it from the settings (anchore-tap#106)"
        )
    return settings


def require_sbom_setting(settings: dict[str, Any]) -> dict[str, Any]:
    """Run configuration version 3 -> 4: ``sbom.plaintext_sources`` is required (George, Q97d, 2026-12-13).

    The choice is the operator's, with no default (explicit over silent), so a version 3 configuration
    is refused until it states it. ``create.packages_from_findings`` came with this version too, and
    has a default by the owner's ruling (Q92 D1c), so it needs nothing here.
    """
    if not isinstance(settings.get("sbom"), dict) or "plaintext_sources" not in settings["sbom"]:
        raise ValueError(
            "sbom.plaintext_sources is now required: set it to true to parse SBOMs from an instance read over plain http "
            "(where the installation allows it, TAP_COMPUTING_CORE_SBOM_PLAINTEXT_SOURCES=allow), or false to record them "
            "without parsing, then save the configuration again"
        )
    return settings


def require_vendor_only_setting(settings: dict[str, Any]) -> dict[str, Any]:
    """Run configuration version 4 -> 5: ``vulnerabilities.vendor_only`` is required (anchore-tap#128, Q85c).

    Before version 5 the collector never sent Anchore's vendor_only, so the instance applied its own
    default (true) and left out every vulnerability the vendor will not fix. The choice is the
    operator's, with no default, so a version 4 configuration is refused until it states it.
    """
    if not isinstance(settings.get("vulnerabilities"), dict) or "vendor_only" not in settings["vulnerabilities"]:
        raise ValueError(
            "vulnerabilities.vendor_only is now required: set it to false to read every vulnerability, including those the "
            "image's distribution vendor will not fix (each lands with will_not_fix true), or true to leave those out as "
            "earlier versions silently did, then save the configuration again"
        )
    return settings


def allow_concurrent_requests(settings: dict[str, Any]) -> dict[str, Any]:
    """Run configuration version 5 -> 6: unchanged.

    Version 6 adds ``limits.max_concurrent_requests``, which is optional and defaults to 4 by the
    owner's ruling (George, 2027-01-01), so a version 5 configuration needs nothing and runs as it is.
    """
    return settings


@dataclass
class ImageSbom:
    """What one image's CycloneDX SBOM gave this run: its packages and the document that was parsed (empty when none)."""

    #: Purl -> package key (ecosystem, distro, name, version), for the image's parsed packages.
    packages: dict[str, tuple[str, str, str, str]] = field(default_factory=dict)
    #: The one distribution the parsed document states for the image (its operating system), or "".
    distro: str = ""
    #: The content digest of the CycloneDX document parsed for this image in this run, or None.
    parsed_content: str | None = None

    @property
    def keys(self) -> set[tuple[str, str, str, str]]:
        return set(self.packages.values())


class AnchoreCollector(CollectorBase):
    """Collect vulnerability findings, SBOMs and inventory from the Anchore instance and account one run configuration names."""

    # The run configuration (req-anchore-run-configuration, req-tap-cares-runconfig-schema-1).
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = settings_schema()
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 6
    # Version 2 added the required instance_name (anchore-tap#106); version 3 moved it to the envelope (ruled
    # 2026-12-06). A step sees only the settings, never the envelope: a version 1 configuration passes, and one
    # still holding the name is refused until the operator moves it, so a name is never discarded unseen.
    # Version 4 requires sbom.plaintext_sources (Q97d) and refuses a configuration that does not state it.
    # Version 5 requires vulnerabilities.vendor_only (anchore-tap#128) and refuses one that does not state it.
    # Version 6 adds the optional limits.max_concurrent_requests (default 4); a version 5 configuration passes unchanged.
    CONFIG_MIGRATIONS: ClassVar[dict[int, Callable[[dict[str, Any]], dict[str, Any]]]] = {2: add_instance_name, 3: move_instance_name_to_envelope, 4: require_sbom_setting, 5: require_vendor_only_setting, 6: allow_concurrent_requests}
    # Two runs of one configuration read the same scanner and would resolve each other's findings
    # from reads taken at different times, so they do not overlap.
    OVERLAP_WITHIN_CONFIGURATION: ClassVar[bool] = False
    # Two configurations may name the same instance and account, which is one scanner key. Run concurrently, they
    # would resolve each other's findings from reads taken at different times (the duplicate refusal of
    # req-anchore-connection-9 that envelope discovery used to make), so runs of different configurations do not
    # overlap either.
    OVERLAP_ACROSS_CONFIGURATIONS: ClassVar[bool] = False
    SECRET_KINDS: ClassVar[dict[str, Any]] = {KIND: credential_schema()}

    @classmethod
    def self_test(cls, config: CollectorConfig) -> CollectorSelfTestResult:
        """Whether this configuration's envelope is loaded and valid and its settings usable. Reads no instance."""
        context = {"credential": config.secret_ref}
        try:
            credential = _resolve(config)
        except (CredentialError, SettingsError) as exc:
            return CollectorSelfTestResult.from_checks(
                [check_fail("NOT_CONFIGURED", str(exc), readiness_status=CollectorReadinessStatus.UNCONFIGURED, context=context)],
                summary="The configuration cannot be used.",
            )
        return CollectorSelfTestResult.from_checks(
            [check_pass("CONFIGURED", f"{credential.qualified} is valid and the settings are usable.", context=context)],
            summary="The configuration is usable.",
        )

    def run(self, ctx: CollectionContext) -> None:
        """One collection of the instance and account this configuration names (req-anchore-run-report).

        Everything the run says goes through `ctx`: one `account` scope, declared once the
        configuration resolves, and finished `complete`, `partial` (a read the run attempted did not
        return: its shortfall codes are the reason and message) or `failed` (the scanner was skipped).
        """
        self._ctx = ctx
        self._report = ctx.report
        self._shortfalls: list[str] = []
        #: Set when the scanner was last reached at another address (IR4, owner rulings ID3/ID5): the run writes
        #: what it reads and resolves, withdraws and supersedes nothing by absence.
        self._identity_drift = False
        self._report.info(_SITE_RUN_STARTED, "RUN_STARTED", "Anchore collection started.")
        try:
            credential = _resolve(self.config)
        except (CredentialError, SettingsError) as exc:
            # Raised before any scope is declared: core closes the run failed / error, scopes undeclared.
            self._report.error(_SITE_NO_CREDENTIAL, "NOT_CONFIGURED", f"{exc}; nothing was read or written.", message_data={"credential": self.config.secret_ref})
            self._report.set_summary(f"The configuration cannot be used: {exc}")
            raise AnchoreCollectorError(str(exc)) from None

        # One configuration is one instance and account, so the run has one scope (req-anchore-run-report-1).
        account = Scope(_SCOPE_KIND, credential.account)
        self._report.declare_scopes([account])
        shared = _Shared()
        # The run's writes (req-anchore-limits-9): which refs each landed write holds, by natural key; the
        # node rows already sent; the scope dimensions stamped; and each write refused, by what it held.
        self._declared = store.declared_dimensions(scopes.ALL)
        self._stamped: dict[str, int] = dict.fromkeys(sorted(scopes.ALL), 0)
        self._landed: dict[str, dict[str, Any]] = {}
        self._sent: set[str] = set()
        self._writes = 0
        self._partly = 0
        self._batches = 0
        self._refused: list[str] = []
        self._max_rows = credential.settings.max_batch_rows
        self._inventory_held: tuple[dict[str, Any], list[str]] | None = None
        self._throttled_ahead = 0
        try:
            scanner = self._scan(credential, "s0", shared)
        except _ScannerSkipped as exc:
            self._report.error(_SITE_SCANNER_SKIPPED, "SCANNER_SKIPPED", str(exc), message_data={"credential": credential.qualified})
            # Each image written before the stop is a whole unit and stays (req-anchore-limits-9).
            # A write that partly landed left rows on the grid too, so it is counted here (anchore-tap#105).
            summary = "The scanner could not be read; nothing was written." if not self._batches else f"The scanner could not be read to the end; the {self._writes} write(s) made before it stopped stay{f', with what landed of {self._partly} partly landed write(s)' if self._partly else ''}, and nothing after them was written."
            self._report.error(_SITE_NOTHING_WRITTEN, "NOTHING_WRITTEN" if not self._batches else "RUN_STOPPED", summary)
            self._report.scope_done(account, "failed", reason="scanner_skipped", message=str(exc))
            self._report.set_summary(summary)
            raise AnchoreCollectorError(summary) from None
        except AccountMismatchError as exc:
            # Core refused the account: this configuration's previous run reached another. Nothing was
            # written. The scope is closed here and core's own error is raised again unchanged, so core
            # still ends the run as it decides (req-tap-cares-runconfig-credential-6).
            summary = "The account was refused: this configuration's previous run reached another account; nothing was written."
            self._report.error(_SITE_NOTHING_WRITTEN, "NOTHING_WRITTEN", summary)
            self._report.scope_done(account, "failed", reason="account_mismatch", message=str(exc))
            self._report.set_summary(summary)
            raise
        written = [f"{credential.qualified}: {scanner.findings} finding(s), {scanner.withdrawn} withdrawn, {scanner.images_read} image(s) read, {scanner.images_not_read} not read, {scanner.sboms} SBOM(s) recorded, {scanner.runtime_images} running image record(s), {scanner.ecs_links} ECS container(s) linked"]
        missing = sorted(scopes.ALL - self._declared)
        self._report.info(_SITE_SCOPES, "SCOPE_DIMENSIONS", "Scope dimensions stamped: " + ", ".join(f"{count} node(s) with {key}" for key, count in self._stamped.items()) + (f". Not declared on this grid, so not stamped: {', '.join(missing)}." if missing else "."), message_data={"stamped": self._stamped, "not_declared": missing})
        self._report.info(_SITE_BATCHES, "WRITES", f"The run was written as {self._writes} document(s), one per image read and one for the inventory and the run record, in {self._batches} batch(es) of at most {credential.settings.max_batch_rows} row(s); {len(self._refused)} write(s) refused, {self._partly} of them after part had landed.", message_data={"documents": self._writes, "batches": self._batches, "max_rows": credential.settings.max_batch_rows, "refused": len(self._refused), "partly_landed": self._partly})
        summary = "; ".join(written)
        self._report.info(_SITE_RUN_FINISHED, "RUN_FINISHED", summary)
        self._report.set_summary(summary)
        for label in ("findings", "withdrawn", "withdrawn_not_running", "withdrawn_target_not_returned", "images_read", "images_not_read", "images_partly_written", "sboms", "runtime_images", "ecs_links", "malware_findings", "malware_withdrawn"):
            self._report.count(label, getattr(scanner, label))
        if self._shortfalls:
            # The first shortfall names the reason; the message lists each, in the order they happened.
            codes = list(dict.fromkeys(self._shortfalls))
            reason = "identity_drift" if "IDENTITY_DRIFT" in codes else codes[0].lower()
            self._report.scope_done(account, "partial", reason=reason, message=("Not read or not written: " if self._refused else "Not read: ") + ", ".join(codes) + ".")
        else:
            self._report.scope_done(account, "complete")

    def _snapshot(self, out: _Scanner) -> dict[str, Any]:
        """The scanner's staging state and counters before an image: restored if that image's write is refused.

        Sets, dicts and counters are copied. ``staged_hosts`` is copied one level deeper, because an image
        changes a host it did not stage by replacing the wrapper's node and growing its ``has`` set in
        place; the node objects themselves are kept, so a node an earlier write sent is still known as sent.
        """
        held: dict[str, Any] = {}
        for f in dataclass_fields(out):
            value = getattr(out, f.name)
            if isinstance(value, (set, dict)):
                held[f.name] = copy.copy(value)
            elif isinstance(value, int):
                held[f.name] = value
        held["staged_hosts"] = {digest: {"node": wrapper["node"], "has": set(wrapper["has"])} for digest, wrapper in out.staged_hosts.items()}
        return held

    @staticmethod
    def _restore(out: _Scanner, held: dict[str, Any]) -> None:
        """Forget what a refused write staged and counted, so a later image stages its shared records again rather than pointing at nothing, and the run record does not count what did not land."""
        for name, value in held.items():
            setattr(out, name, value)

    def _restage(self, out: _Scanner, node: dict[str, Any], ref: str) -> dict[str, Any]:
        """The node to change: itself while unsent; once an earlier write sent it, a copy staged with this write.

        A GRIFT node under an existing key replaces the row, so the copy carries every field the first
        write did plus the change, never the change alone.
        """
        # Outside a run (a unit test calling a staging step directly) nothing has been sent. Sent nodes are
        # known by their ref, unique in a run, never by object identity, which Python reuses once freed.
        if node.get("entity", {}).get("ref") not in getattr(self, "_sent", ()):
            return node
        again = copy.deepcopy(node)
        again["entity"]["ref"] = ref
        out.nodes.append(again)
        return again

    def _flush(self, out: _Scanner, label: str, unit: str) -> _Written:
        """Write what is staged as one write now; how it ended, true when all of it landed (req-anchore-limits-9).

        The rows staged since the last write are stamped with their scope dimensions, every edge end that
        names an earlier write's node by ref is renamed by that node's natural key, and the write is
        split at limits.max_batch_rows. A refused write loses only its own unit: it is reported, the scope
        ends partial, and nothing it would have withdrawn is.

        A split write is sent one batch at a time, in order, and stops at the first batch refused
        (anchore-tap#105). Core applies every batch of one document that passes its checks, also after
        an earlier one failed, so one document could land a later batch past a failed one. The closing
        rows are the last batches (``batching.plan``), so none lands unless everything read has.
        """
        nodes, edges = out.nodes, out.edges
        out.nodes, out.edges = [], []
        if not nodes and not edges:
            return _Written(True)
        for key, count in scopes.stamp(nodes, edges, self._declared, store.spine_key, decompose.host_key).items():
            self._stamped[key] = self._stamped.get(key, 0) + count
        edges, unresolved = batching.carry(nodes, edges, self._landed)
        if unresolved:
            self._refuse(label, unit, f"it points at {len(unresolved)} record(s) no earlier write landed ({unresolved[0][:80]})")
            return _Written(False)
        batches, closing_from, unsplit = batching.plan(nodes, edges, self._max_rows, self._key_of, decompose.closes)
        if unsplit is not None:
            self._report.warn(_SITE_BATCHES, "BATCH_NOT_SPLIT", f"The write for {label} held {len(nodes) + len(edges)} row(s) and was written as one batch, over the limit of {self._max_rows}: {unsplit}.")
        document = self._document(batches, label)
        parts = document["batches"]
        landed = 0
        why = ""
        for part in parts:
            single: dict[str, Any] = {**document, "batches": [part]}
            if len(parts) > 1:
                single["metadata"] = build_header(single)
            result = self._ctx.submit_grift(single, on_rejection="return")
            errors = getattr(result, "errors", None)
            # Core keeps an entry for a batch that failed while it ran, with ``landed`` false: only a batch
            # core says landed is one, and only its nodes are known as sent.
            took = not errors or any(str(batch.batch_entity_id) == part["batch_entity"]["entity_id"] and getattr(batch, "landed", False) for batch in getattr(result, "imported_batches", []))
            if took:
                landed += 1
                self._batches += 1
                self._landed_nodes(part["nodes"])
            if errors:
                # The importer's own message can quote a refused value, so only its structural fields are reported.
                why = f"{len(errors)} issue(s), first {_issue_summary(errors[0])}"
                break
        if landed == len(parts) and not why:
            self._writes += 1
            return _Written(True, landed, len(parts), True)
        if not landed:
            self._refuse(label, unit, why)
            return _Written(False, 0, len(parts))
        # Part of the write is on the grid: the run says which part, and counts only the closing rows that landed.
        staged = [node for node in nodes if node["entity"]["entity_type"] in decompose.CLOSING_COUNTERS and decompose.closes(node)]
        sent = {id(node) for part in parts[:landed] for node in part["nodes"]}
        for node in nodes:
            counter = {**decompose.CLOSING_COUNTERS, neutral.FINDING_TYPE: "neutral_findings"}.get(node["entity"]["entity_type"])
            if counter is not None and decompose.closes(node) and id(node) not in sent:
                setattr(out, counter, getattr(out, counter) - 1)
        done = _Written(False, landed, len(parts), landed >= closing_from, sum(1 for node in staged if id(node) in sent), len(staged))
        rows: Counter[str] = Counter(node["entity"]["entity_type"] for part in parts[:landed] for node in part["nodes"])
        self._partly += 1
        self._refused.append(unit)
        closing = f"{done.closed} of {done.closing} closing row(s) (withdrawals and supersessions) landed" if done.read_landed else "no withdrawal or supersession landed"
        self._shortfall(_SITE_WRITE_REFUSED, "WRITE_PARTLY_LANDED", f"The write for {label} was refused partway ({why}): {done.landed_text} and stay on the grid; {closing}. The rest was not written.", message_data={"unit": unit, "reason": why, "batches_landed": landed, "batches": len(parts), "read_landed": done.read_landed, "closing_landed": done.closed, "closing": done.closing, "nodes_landed": dict(sorted(rows.items())), "edges_landed": sum(len(part["edges"]) for part in parts[:landed])})
        return done

    def _key_of(self, node: dict[str, Any]) -> dict[str, Any] | None:
        """A staged node's natural key; the run record's is stated with the job id core stamps on it."""
        return store.natural_key_of(node, str(self.config.collection_job_entity_id))

    def _landed_nodes(self, nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            ref, key = node.get("entity", {}).get("ref"), self._key_of(node)
            if isinstance(ref, str) and key is not None:
                self._landed[ref] = dict(key)
            if isinstance(ref, str):
                self._sent.add(ref)

    def _refuse(self, label: str, unit: str, why: str) -> bool:
        self._refused.append(unit)
        self._shortfall(_SITE_WRITE_REFUSED, "WRITE_REFUSED", f"The write for {label} was refused ({why}); nothing it held was written, and it is counted as not read.", message_data={"unit": unit, "reason": why})
        return False

    def _shortfall(self, site: str, message_code: str, message: str, *, message_data: dict[str, Any] | None = None) -> None:
        """A read the run attempted did not return: a warning, and the account scope ends partial."""
        self._report.warn(site, message_code, message, message_data=message_data)
        self._shortfalls.append(message_code)

    def _scan(self, credential: Credential, tag: str, shared: _Shared) -> _Scanner:
        sources = shipped_manifest()
        by_id = {s.id: s for s in sources}
        extract = json.loads((_contract_dir() / "extract.json").read_text(encoding="utf-8"))
        # The run is the collection job: its id names the run on everything this run last saw, and core stamps
        # the same id on the run record as tap_run_id (req-tap-cares-run-id). Text, in the dashed form.
        run_id = str(self.config.collection_job_entity_id)
        started = datetime.now(UTC)
        previous = store.previous_run(credential.scanner_key)
        out = _Scanner()
        not_read: list[dict[str, str]] = []
        read: list[str] = []

        if credential.plaintext:
            # Allowed on purpose (the operator wrote the scheme), but never silent.
            self._report.warn(_SITE_PLAINTEXT, "PLAINTEXT_TRANSPORT", f"{credential.qualified}: this instance is read over plain http, so the credential and every response cross the network unencrypted.", message_data={"credential": credential.qualified})
            if credential.settings.sbom_plaintext_sources and not plaintext_sources_allowed():
                # Said before anything is read, so it shows even when the run reads no image or ends early (ANCHORE-4).
                self._report.warn(_SITE_PLAINTEXT, "SBOM_PLAINTEXT_SETTING_INEFFECTIVE", f"{credential.qualified}: sbom.plaintext_sources is true, but this installation refuses plaintext SBOM sources ({PLAINTEXT_SOURCES_ENV} is not allow), so no SBOM from this instance will be parsed. Set {PLAINTEXT_SOURCES_ENV}=allow on the installation and restart it, or set sbom.plaintext_sources to false.", message_data={"credential": credential.qualified, "setting": "sbom.plaintext_sources", "installation": PLAINTEXT_SOURCES_ENV})

        # The instance is named, not addressed (anchore-tap#106), so a second address is the same scanner. That is the
        # point when it is the same installation through another proxy, port or scheme, and a collision when two
        # installations were given one name. The collector cannot tell which, so it is never silent (req-anchore-connection-7).
        last_root, here = store.last_api_root(credential.scanner_key), canonical_root(credential.base_url)
        if last_root is not None and last_root != here:
            # Identity drift (IR4; owner rulings ID3 and ID5, 2026-12-07): the baseline is the address on the scanner's
            # own node, which this run's write moves, so the hold lasts this run only. Everything read is written; nothing
            # is withdrawn or superseded by absence, and the account scope ends partial, reason identity_drift.
            self._identity_drift = True
            self._shortfalls.append("IDENTITY_DRIFT")
            self._report.warn(
                _SITE_ADDRESS_CHANGED,
                "INSTANCE_ADDRESS_CHANGED",
                f"{credential.qualified}: this instance name and account were last read at another address. This run writes what it reads but resolves and withdraws nothing by absence, and ends partial (identity_drift); the next run at this address resolves as usual. If it is the same Anchore installation reached another way, nothing is wrong. If it is a different installation, give it its own instance_name: under one name the two share a scanner.",
                message_data={"credential": credential.qualified, "previous_api_root": last_root, "api_root": here},
            )

        # The run time limit counts from here, the first request (req-anchore-limits-3).
        limit = credential.settings.max_run_minutes
        deadline = _monotonic() + limit * 60 if limit is not None else None
        with ReadOnlyClient(credential) as client:
            try:
                probe = _bounded(lambda: run_probe(client, credential.account, sources, qualified=credential.qualified), "probe")
            except ProbeError as exc:
                raise _ScannerSkipped(str(exc)) from None
            except CeilingExceeded:
                raise _ScannerSkipped(f"{credential.qualified}: the probe did not finish within its ceiling; nothing was read or written") from None
            # The probe has read GET /account and it named the configured account; core refuses the run
            # (misconfigured) if this configuration's previous run reached another (req-tap-cares-runconfig-credential-6).
            self._ctx.confirm_account(credential.account)
            self._report.info(_SITE_ACCOUNT_CONFIRMED, "ACCOUNT_CONFIRMED", f"{credential.qualified}: GET /account named the configured account.", message_data={"credential": credential.qualified})
            try:
                gate = _bounded(lambda: run_selftest(client, previous_spec_served=previous_spec_served(previous.selftest_detail if previous else None), sources=sources), "selftest")
            except CeilingExceeded:
                raise _ScannerSkipped(f"{credential.qualified}: the self-test did not finish within its ceiling; nothing was written") from None
            if gate.stops_the_run:
                raise _ScannerSkipped(f"{credential.qualified}: the self-test failed: {gate.detail['differences'][0]['message'] if gate.detail.get('differences') else 'see the scan run'}; nothing was written")
            for difference in gate.detail.get("differences", []):
                self._report.warn(_SITE_SELFTEST, "SELFTEST_DIFFERENCE", f"{credential.qualified}: {difference.get('level')}: {difference.get('message')}")
            not_read.extend(probe.not_read())
            not_read.extend(gate.scan_run_fields()["scopes_not_read"])
            for stale in probe.stale_feeds(started, FEED_MAX_AGE):
                self._report.warn(_SITE_STALE_FEEDS, "FEED_STALE", f"{credential.qualified}: feed {stale['feed']} group {stale['group']} last synced {stale['age_seconds']} seconds ago.", message_data=stale)

            self._images(client, credential, extract, by_id, run_id, out, read, not_read, tag, shared, started, deadline)
            throttled = client.throttled + self._throttled_ahead
            if throttled:
                # Reporting only: each such request was retried as always, and nothing is paced or narrowed for it.
                width = credential.settings.max_concurrent_requests
                self._report.warn(_SITE_THROTTLED, "REQUESTS_THROTTLED", f"{credential.qualified}: Anchore answered {throttled} request(s) with 429 (too many requests) while limits.max_concurrent_requests was {width}. Each was retried; one that was still refused is listed as not read. Lower limits.max_concurrent_requests if this repeats.", message_data={"count": throttled, "max_concurrent_requests": width})

        # The running inventory is its own write: it links to image hosts the image writes landed, and a
        # refusal of it must not take the run record with it (req-anchore-limits-9).
        done = self._flush(out, "running inventory", "inventory")
        if not done and self._inventory_held is not None:
            # The inventory did not land whole: its counts are taken back and its reads are listed as not read.
            held, scopes_read = self._inventory_held
            self._restore(out, held)
            read[:] = [scope for scope in read if scope not in set(scopes_read)]
            not_read.append({"scope": "inventory", "reason": f"read, but its write was refused partway: {done.landed_text} and stay on the grid, the rest of the running records were left as they were; it is counted as not read" if done.partly else "read, but its write was refused; the running records were left as they were"})
        finished = datetime.now(UTC)
        scanner_ref, run_ref = f"{tag}:scanner", f"{tag}:run"
        out.nodes.insert(0, decompose.scanner_node(scanner_ref, credential.instance_name, canonical_root(credential.base_url), credential.account, credential.scanner_key, probe.reported_version))
        out.nodes.insert(1, decompose.scan_run_node(
            run_ref, credential.scanner_key, run_id,
            started_at=started.isoformat(), finished_at=finished.isoformat(), reported_version=probe.reported_version,
            status=probe.body("status") if isinstance(probe.body("status"), dict) else None,
            feeds=probe.body("feeds") if isinstance(probe.body("feeds"), list) else None,
            selftest_verdict=gate.verdict, selftest_detail=gate.detail, scopes_read=read, scopes_not_read=not_read,
            **out.run_fields,
        ))
        out.edges.append(decompose.edge(f"{tag}:run-of", "RUN_OF_SCANNER__anchore", run_ref, scanner_ref))
        # The last write: the scanner and the run record, which only now knows what the run read. If it is
        # refused the run has no record on the grid: the report says so and the scope ends partial.
        self._flush(out, "run record", "run")
        return out

    def _images(self, client: Reader, credential: Credential, extract: dict[str, Any], by_id: dict[str, Source], run_id: str, out: _Scanner, read: list[str], not_read: list[dict[str, str]], tag: str, shared: _Shared, started: datetime, deadline: float | None = None) -> None:
        # The image list is a required source (req-anchore-selftest-6): without it there is no walk, so the
        # scanner stops with nothing written rather than recording a run that read nothing.
        listed, failure = _get_json(client, extract, by_id["images"], by_id["images"].path)
        entries = _image_entries(listed) if failure is None else None
        if entries is None:
            raise _ScannerSkipped(f"{credential.qualified}: the image list could not be read ({failure.reason if failure else 'it was not a list'}); nothing was written")
        read.append("source:images")
        tally = _Tally()
        unidentified = repeated = 0
        # One entry per digest, in list order; of repeats the analyzed one is kept, so the order of a
        # repeated entry cannot hide an image that can be read.
        chosen: dict[str, dict[str, Any]] = {}
        for image in entries:
            digest = image.get("image_digest") if isinstance(image, dict) else None
            if not isinstance(digest, str) or not digest or len(digest) > _MAX_DIGEST:
                unidentified += 1
            elif digest in chosen:
                repeated += 1
                if chosen[digest].get("analysis_status") != "analyzed" and image.get("analysis_status") == "analyzed":
                    chosen[digest] = image
            else:
                chosen[digest] = image
        # Which of the listed images this run reads (req-anchore-scope). The rest are out of scope:
        # not read, not listed one by one, and their findings left exactly as they were.
        settings = credential.settings
        inventory_read: list[str] = []
        running = self._running(client, credential, extract, by_id, started, inventory_read, not_read)
        plan = scoping.images_to_read(chosen, running.digests if running is not None else None, settings)
        if not settings.running_only and settings.has_running_selector:
            not_read.append({"scope": "scope:selectors-do-not-narrow-images", "reason": "running_only is false, so the account and context selectors did not narrow the images read; they decide only which inventory records are written"})
        for absent in plan.not_in_anchore:
            # Running, by the inventory, and unknown to the image list: no findings, which is not none found.
            not_read.append({"scope": f"image:{absent}", "reason": "reported running by the inventory but not in Anchore's image list (scope:not-in-anchore)"})
        out.run_fields = {
            # Which configuration, at which revision, the settings came from (req-anchore-run-configuration-5).
            "settings": {"run_configuration": {"entity_id": str(self.config.run_configuration_entity_id), "version": self.config.run_configuration_version}, **settings.as_recorded()},
            "images_listed": plan.images_listed,
            "images_selected": plan.images_selected,
            "images_out_of_scope": plan.images_out_of_scope,
            "images_not_in_anchore": len(plan.not_in_anchore),
            "inventory_stale": running.stale if running is not None else None,
        }
        self._report.info(_SITE_SCOPE, "SCOPE_APPLIED", f"{credential.qualified}: {plan.images_selected} of {plan.images_listed} listed image(s) selected, {plan.images_out_of_scope} out of scope, {len(plan.not_in_anchore)} running digest(s) not in the image list, {running.out_of_repository if running is not None else 0} running record(s) outside the repository prefixes.", message_data={**out.run_fields, "inventory_out_of_repository": running.out_of_repository if running is not None else None})
        # At most limits.max_concurrent_requests requests are open at once (req-anchore-limits-10). Above 1,
        # workers make the images' reads ahead and only that: each image is still applied and written here, on
        # the run's thread, in list order, through the same code. At 1 nothing is read ahead.
        fetcher = _Fetcher(credential, settings.max_concurrent_requests, lambda ahead, digest: _fetch_image(ahead, extract, by_id, settings, deadline, chosen[digest], digest)) if settings.max_concurrent_requests > 1 else None
        try:
            readers: Iterator[Reader] = fetcher.each(plan.digests, client) if fetcher is not None else repeat(client)
            for index, (digest, reader) in enumerate(zip(plan.digests, readers)):
                # One write per image, as soon as it is read (req-anchore-limits-9): what the image staged,
                # and the shared records it was first to name, land before the next image is applied.
                held, read_before = self._snapshot(out), len(read)
                self._image(reader, credential, extract, by_id, run_id, out, read, not_read, tag, shared, settings, deadline, chosen[digest], index, digest, tally, started)
                done = self._flush(out, f"image {index + 1} of {len(plan.digests)}", f"image:{digest}")
                if not done and done.read_landed:
                    # What the image read is on the grid, so it counts as read; some of what it closed is not (anchore-tap#105).
                    not_read.append({"scope": f"resolution:{digest}", "reason": f"read and written, but the write was refused partway through what it closed: {done.closed} of {done.closing} withdrawal(s) and supersession(s) were written and the rest were left as they were"})
                elif not done:
                    # What the image read did not all land, so the run record lists it as not read, not as read.
                    self._restore(out, held)
                    del read[read_before:]
                    out.images_not_read += 1
                    out.images_partly_written += done.partly
                    not_read.append({"scope": f"image:{digest}", "reason": f"read, but its write was refused partway: {done.landed_text} and stay on the grid, the rest was not written, and nothing of it was withdrawn; it is counted as not read" if done.partly else "read, but its write was refused; its findings were left as they were"})
        finally:
            if fetcher is not None:
                self._throttled_ahead = fetcher.close()
        self._withdraw_absent(client, credential, extract, by_id, run_id, out, not_read, tag, shared, started, deadline, chosen, plan, running, inventory_read)
        # Everything after this point is the running inventory's write; held so a refusal of it can be undone.
        self._inventory_held = (self._snapshot(out), inventory_read)
        self._runtime_images(credential, running, out, tag, shared, plan.analyzed_for)
        # The two steps below make further reads; past the limit they are not started (req-anchore-limits-4).
        out_of_time = deadline is not None and _monotonic() >= deadline
        if out_of_time:
            why = f"not read: the run reached its {settings.max_run_minutes}-minute limit (limits.run_time)"
            if settings.create_ecs:
                not_read.append({"scope": "create:ecs", "reason": why})
            if settings.create_kubernetes:
                not_read.append({"scope": "create:kubernetes", "reason": why})
        else:
            self._ecs_create(client, credential, extract, by_id, running, out, tag, shared, inventory_read, not_read)
        self._ecs_links(credential, running, out, tag, shared, inventory_read, not_read)
        if not out_of_time:
            self._kubernetes(client, credential, extract, by_id, out, tag, shared, inventory_read, not_read, started)
        if out_of_time or out.images_out_of_time:
            self._shortfall(_SITE_RUN_LIMIT, "RUN_TIME_LIMIT_REACHED", f"{credential.qualified}: the run reached its {settings.max_run_minutes}-minute limit; {out.images_out_of_time} image(s) were not read and their findings were left as they were. What was read is written.", message_data={"max_run_minutes": settings.max_run_minutes, "images_not_read": out.images_out_of_time})
        read.extend(inventory_read)
        if out.images_read:
            self._report.info(_SITE_BASE_IMAGE, "BASE_IMAGES", f"{credential.qualified}: Anchore named a base image for {out.images_with_base} of {out.images_read} image(s) read; {out.images_base_refused} were read without the base parameter; {len(out.built_on)} ancestor link(s) written, {out.ancestors_out_of_scope} ancestor(s) outside the repository prefixes not written.", message_data={"images_read": out.images_read, "with_base": out.images_with_base, "base_refused": out.images_base_refused, "ancestor_links": len(out.built_on), "ancestors_out_of_scope": out.ancestors_out_of_scope})
        if out.policy_evaluations or out.policy_untagged or out.policy_superseded:
            self._report.info(_SITE_POLICY, "POLICY_EVALUATIONS", f"{credential.qualified}: {out.policy_evaluations} policy evaluation(s) read, {out.policy_failures} failing; {out.policy_untagged} image(s) carry no tag and so have no evaluation; {out.policy_superseded} earlier verdict(s) marked superseded.", message_data={"evaluations": out.policy_evaluations, "failing": out.policy_failures, "untagged_images": out.policy_untagged, "superseded": out.policy_superseded})
        if out.neutral_findings:
            self._report.info(_SITE_NEUTRAL, "NEUTRAL_FINDINGS", f"{credential.qualified}: {out.neutral_findings} neutral finding(s) written beside Anchore's own; {out.vulnerabilities_created} shared vulnerability record(s) created, {out.vulnerabilities_scored} given Anchore's CVSS score.", message_data={"findings": out.neutral_findings, "vulnerabilities_created": out.vulnerabilities_created, "vulnerabilities_scored": out.vulnerabilities_scored})
        if out.vex_annotations or out.vex_unusable or out.vex_withdrawn:
            self._report.info(_SITE_VEX, "VEX_ANNOTATIONS", f"{credential.qualified}: {out.vex_annotations} VEX annotation(s) read, {out.vex_finding_links} joined to a finding; {out.vex_unusable} could not be stored; {out.vex_withdrawn} earlier annotation(s) marked withdrawn.", message_data={"read": out.vex_annotations, "finding_links": out.vex_finding_links, "unusable": out.vex_unusable, "withdrawn": out.vex_withdrawn})
        if out.malware_findings or out.malware_withdrawn or out.malware_images_scanned or out.malware_unobserved:
            self._report.info(_SITE_MALWARE, "MALWARE_FINDINGS", f"{credential.qualified}: {out.malware_findings} malware finding(s) read from {out.malware_images_scanned} image(s) whose malware scan ran; {out.malware_files} file record(s) written, {out.malware_unlinked} finding(s) have none; {out.malware_withdrawn} earlier finding(s) withdrawn, {out.malware_unobserved} left as they were because the read did not say their scanner ran.", message_data={"findings": out.malware_findings, "images_scanned": out.malware_images_scanned, "files": out.malware_files, "unlinked": out.malware_unlinked, "withdrawn": out.malware_withdrawn, "unobserved": out.malware_unobserved})
        for count, site, code, what in (
            (out.malware_not_read, _SITE_MALWARE, "MALWARE_NOT_READ", "malware scan result(s)"),
            (out.ancestors_not_read, _SITE_BASE_IMAGE, "ANCESTORS_NOT_READ", "ancestor list(s)"),
            (out.policy_not_read, _SITE_POLICY, "POLICY_NOT_READ", "policy evaluation(s)"),
            (out.vex_not_read, _SITE_VEX, "VEX_NOT_READ", "VEX annotation list(s)"),
        ):
            if count:
                self._shortfall(site, code, f"{credential.qualified}: {count} {what} did not return a usable answer; each is listed as not read on the scan run, and what they would have updated was left as it was.", message_data={"count": count})
        if out.sboms_parsed:
            self._report.info(_SITE_SBOM_PARSED, "SBOMS_PARSED", f"{credential.qualified}: {out.sboms_parsed} CycloneDX SBOM(s) parsed as source-authenticated ({out.sboms_plaintext} over plain http); the inventory of {out.sboms_staged} was written ({len(out.inventory_refs)} row(s)).", message_data={"parsed": out.sboms_parsed, "plaintext": out.sboms_plaintext, "staged": out.sboms_staged, "rows": len(out.inventory_refs)})
        if out.sboms_plaintext:
            # Parsed over plain http because the run asked and the installation allowed it; never silent (Q97c, Q97d).
            self._report.warn(_SITE_SBOM_PLAINTEXT, "SBOMS_PARSED_OVER_PLAINTEXT", f"{credential.qualified}: {out.sboms_plaintext} SBOM(s) were parsed though fetched over plain http (sbom.plaintext_sources is true and {PLAINTEXT_SOURCES_ENV}=allow); nothing ties their bytes to the instance, and each document records its transport as plaintext.", message_data={"plaintext": out.sboms_plaintext})
        if out.sboms_plaintext_refused:
            self._report.warn(_SITE_SBOM_PLAINTEXT, "SBOMS_PLAINTEXT_REFUSED", f"{credential.qualified}: sbom.plaintext_sources is true, but this installation refuses plaintext SBOM sources ({PLAINTEXT_SOURCES_ENV}), so {out.sboms_plaintext_refused} SBOM(s) were recorded and not parsed.", message_data={"refused": out.sboms_plaintext_refused})
        if out.sboms_not_parsed:
            # Every document recorded and not parsed, with its reason; never only in the not-read list (ANCHORE-4).
            total = sum(out.sboms_not_parsed.values())
            reasons = "; ".join(f"{count} {why}" for why, count in sorted(out.sboms_not_parsed.items()))
            self._report.warn(_SITE_SBOM_NOT_PARSED, "SBOMS_NOT_PARSED", f"{credential.qualified}: {total} SBOM document(s) were recorded and not parsed, so no package inventory was written from them: {reasons}. Each CycloneDX one is also listed as not read on the scan run.", message_data={"not_parsed": total, "reasons": dict(sorted(out.sboms_not_parsed.items()))})
        if out.package_joins:
            # How each finding met its package, by the full key (Q92); a finding with no package identity is counted, not dropped.
            joins = ", ".join(f"{count} {how}" for how, count in sorted(out.package_joins.items()))
            self._report.info(_SITE_PACKAGE_JOINS, "PACKAGE_JOINS", f"{credential.qualified}: {out.package_links} finding(s) joined to a package ({joins}); {len(out.packages_created)} package(s) created from findings.", message_data={"links": out.package_links, "joins": dict(sorted(out.package_joins.items())), "created": len(out.packages_created)})
        if credential.settings.vendor_only:
            self._report.info(_SITE_VULN_FILTER, "VULNERABILITY_FILTER", f"{credential.qualified}: vulnerabilities.vendor_only is true, so Anchore left out the vulnerabilities the vendor will not fix; {out.will_not_fix_unobserved} held will-not-fix finding(s) were not in the read and were left as they were. Set it to false to read them.", message_data={"vendor_only": True, "will_not_fix_read": out.findings_will_not_fix, "will_not_fix_unobserved": out.will_not_fix_unobserved})
        else:
            self._report.info(_SITE_VULN_FILTER, "VULNERABILITY_FILTER", f"{credential.qualified}: vulnerabilities.vendor_only is false, so every vulnerability was read; {out.findings_will_not_fix} finding(s) Anchore marks will_not_fix.", message_data={"vendor_only": False, "will_not_fix_read": out.findings_will_not_fix, "will_not_fix_unobserved": 0})
        if out.sbom_links:
            self._report.info(_SITE_SBOM_LINKS, "FINDINGS_LINKED_TO_SBOM", f"{credential.qualified}: {out.sbom_links} finding(s) joined to the SBOM document parsed for their image.", message_data={"links": out.sbom_links})
        if out.hosts_created:
            self._report.info(_SITE_HOST_CREATED, "IMAGE_HOSTS_CREATED", f"{credential.qualified}: {out.hosts_created} image host(s) did not exist on the grid and were written with only their digest.")
        if out.unlinked_images:
            self._report.warn(_SITE_NOT_LINKED, "IMAGES_NOT_LINKED", f"{credential.qualified}: {out.unlinked_images} image(s) have a digest that is not a plain sha256 digest, so their findings and documents have no host edge.")
        missed = [n for n in not_read if n["scope"].startswith("sbom:")]
        if missed:
            self._shortfall(_SITE_SBOM_NOT_READ, "SBOM_NOT_READ", f"{credential.qualified}: {len(missed)} SBOM read(s) did not return a document.", message_data={"count": len(missed), "reads": missed[:_LISTED]})
        if unidentified:
            not_read.append({"scope": "source:images:entries", "reason": f"{unidentified} entry(ies) of the image list named no usable image_digest and were not read"})
            self._report.warn(_SITE_IMAGES_NOT_READ, "IMAGES_NOT_READ", f"{credential.qualified}: {unidentified} entry(ies) of the image list named no usable image_digest and were not read.")
        if repeated:
            self._report.warn(_SITE_IMAGES_NOT_READ, "IMAGES_REPEATED", f"{credential.qualified}: {repeated} entry(ies) of the image list repeated a digest already listed and were read once.")
        if tally.dropped:
            self._report.warn(_SITE_FIELDS_DROPPED, "FIELDS_DROPPED", f"{credential.qualified}: {len(tally.dropped)} value(s) could not be held by the model; each is listed with what became of it.", message_data={"count": len(tally.dropped), "values": tally.dropped[:_LISTED]})
        if tally.skipped or tally.duplicates or tally.uncarried:
            self._report.warn(_SITE_ENTRIES, "ENTRIES_NOT_STORED", f"{credential.qualified}: {tally.skipped} entry(ies) named no usable identifier, {tally.duplicates} repeated an assertion already held, and {len(tally.uncarried)} response key(s) are not stored.", message_data={"skipped": tally.skipped, "duplicates": tally.duplicates, "uncarried_keys": sorted(tally.uncarried)})

    def _withdraw_absent(self, client: Reader, credential: Credential, extract: dict[str, Any], by_id: dict[str, Source], run_id: str, out: _Scanner, not_read: list[dict[str, str]], tag: str, shared: _Shared, started: datetime, deadline: float | None, chosen: dict[str, dict[str, Any]], plan: scoping.ImagesToRead, running: scoping.Running | None, inventory_read: list[str]) -> None:
        """Withdraw the findings of held images that stopped running, or that Anchore no longer holds (req-anchore-withdrawal).

        Both need the run's reconcile authority, which core hands the run through its context; without
        it this step withdraws nothing and says so. Neither runs on a run that drifted identity or
        reached its time limit. ``not_running`` rests on the inventory this run read and is not probed;
        ``target_not_returned`` rests on one read of the image per candidate, each spending one unit
        of the run's reconcile budget. Only images in this configuration's own scope are candidates.
        An image left as it was that is no longer in the image list is named in ``not_read`` with why.
        """
        settings = credential.settings
        held = store.current_target_keys(credential.scanner_key)
        unlisted = sorted(held - set(chosen))
        reading = set(plan.digests)
        # Listed, in this configuration's repositories, holding current findings, and not selected as running.
        idle = sorted(d for d in held & set(chosen) if settings.running_only and d not in reading and scoping.passes_repository(chosen[d], settings.repository_prefixes))
        left = "no longer in the image list; its findings were left as they were"
        if not self._ctx.reconcile_authority:
            hold: str | None = "reconcile authority is off for this run"
        elif self._identity_drift:
            hold = "identity drift (the instance was reached at another address)"
        elif out.images_out_of_time or (deadline is not None and _monotonic() >= deadline):
            hold = f"the run reached its {settings.max_run_minutes}-minute limit (limits.run_time)"
        else:
            hold = None
        if hold is not None:
            for gone in unlisted:
                not_read.append({"scope": f"image:{gone}", "reason": left})
            self._report.info(_SITE_WITHDRAWALS, "WITHDRAWALS_HELD", f"{credential.qualified}: nothing was withdrawn as not running or as no longer held by Anchore: {hold}. {len(idle)} held image(s) are not selected as running and {len(unlisted)} are no longer in the image list; their findings were left as they were.", message_data={"reason": hold, "not_running": len(idle), "not_listed": len(unlisted)})
            return

        number = 0
        idle_withdrawn = 0
        unknown: str | None = None
        if settings.running_only:
            # The inventory is the evidence, so one that was not read whole, or that selects nothing, is none.
            if running is None:
                unknown = "the runtime inventory was not read"
            elif "source:ecs-containers" not in inventory_read:
                unknown = "the ECS container list was not read"
            elif not running.digests:
                unknown = "the inventory was read and selects no running image for this configuration, which is unknown, not none"
            if unknown is not None:
                if idle:
                    not_read.append({"scope": "withdrawal:not_running", "reason": f"{unknown}; the findings of {len(idle)} held image(s) not selected as running were left as they were"})
            else:
                for digest in idle:
                    # Each withdrawal is a write that takes time, so the limit is asked again before each one.
                    if deadline is not None and _monotonic() >= deadline:
                        not_read.append({"scope": f"withdrawal:{digest}", "reason": f"not selected as running; not withdrawn: the run reached its {settings.max_run_minutes}-minute limit (limits.run_time); its findings were left as they were"})
                        continue
                    number += 1
                    count = self._withdraw_image(credential, out, not_read, tag, shared, started, digest, decompose.NOT_RUNNING, number)
                    out.withdrawn_not_running += count
                    idle_withdrawn += count > 0

        # The one place that decides whether what stops ``not_running`` also stops the probes. It does not:
        # the image list and the probe are this reason's evidence, and a whole-estate configuration has
        # no running selection at all. Set this to ``unknown`` to make an unread or empty inventory stop both.
        probes_held: str | None = None
        budget = self._ctx.reconcile_budget
        offered = not any(entry.get("scope") == "source:image" for entry in not_read)
        records = store.held_image_records(credential.scanner_key, set(unlisted))
        source = by_id["image"]
        spent = skipped = inconclusive = unscoped = gone_images = 0
        for digest in unlisted:
            row = records.get(digest)
            if row is None or not isinstance(row.record, dict):
                # No stored record, so no tags to hold against this configuration's repositories (req-anchore-withdrawal-5).
                unscoped += 1
                not_read.append({"scope": f"image:{digest}", "reason": "no longer in the image list; no record of its tags is held, so whether it is in this configuration's scope is unknown and its findings were left as they were"})
                continue
            if not scoping.passes_repository(row.record, settings.repository_prefixes):
                not_read.append({"scope": f"image:{digest}", "reason": left})
                continue
            if probes_held is not None:
                not_read.append({"scope": f"image:{digest}", "reason": f"no longer in the image list; not probed: {probes_held}; its findings were left as they were"})
                continue
            if not offered:
                not_read.append({"scope": f"image:{digest}", "reason": "no longer in the image list; the instance does not offer the read that says whether Anchore still holds it, so its findings were left as they were"})
                continue
            if deadline is not None and _monotonic() >= deadline:
                not_read.append({"scope": f"image:{digest}", "reason": f"no longer in the image list; not probed: the run reached its {settings.max_run_minutes}-minute limit (limits.run_time); its findings were left as they were"})
                continue
            if spent >= budget:
                skipped += 1
                not_read.append({"scope": f"image:{digest}", "reason": f"no longer in the image list; not probed: the run's reconcile budget of {budget} probe(s) was spent; its findings were left as they were"})
                continue
            spent += 1
            prober = image_probe.ImageProbe(lambda wanted: self._probe_image(client, extract, source, wanted), {row.entity_id: Expected(source_id=digest)})
            verdict = prober.batch_falsify([image_probe.candidate(row.entity_id, digest)], FalsifyContext(batch_id=run_id, statement=None))[0]
            if verdict.verdict != DROPPED_FROM_OBSERVATION:
                inconclusive += 1
                detail = (verdict.probe or {}).get("detail") or verdict.reason or ""
                not_read.append({"scope": f"image:{digest}", "reason": f"no longer in the image list; the read of it did not say Anchore no longer holds it ({verdict.verdict}{', ' + detail if detail else ''}), so its findings were left as they were"})
                continue
            number += 1
            count = self._withdraw_image(credential, out, not_read, tag, shared, started, digest, decompose.TARGET_NOT_RETURNED, number)
            out.withdrawn_target_not_returned += count
            gone_images += count > 0
        running_part = f"not running: {unknown}, nothing withdrawn" if unknown is not None else f"not running: {out.withdrawn_not_running} finding(s) of {idle_withdrawn} image(s) withdrawn" if settings.running_only else "not running: not considered, scope.running_only is false"
        self._report.info(
            _SITE_WITHDRAWALS,
            "WITHDRAWALS",
            f"{credential.qualified}: {running_part}. No longer held by Anchore: {out.withdrawn_target_not_returned} finding(s) of {gone_images} image(s) withdrawn; {spent} probe(s) spent of a reconcile budget of {budget}, {skipped} image(s) not probed for budget, {inconclusive} probe(s) inconclusive, {unscoped} image(s) with no record of their tags.",
            message_data={"not_running": out.withdrawn_not_running, "not_running_images": idle_withdrawn, "not_running_unknown": unknown, "target_not_returned": out.withdrawn_target_not_returned, "target_not_returned_images": gone_images, "probes_spent": spent, "budget": budget, "skipped_for_budget": skipped, "inconclusive": inconclusive, "no_record": unscoped},
        )

    @staticmethod
    def _probe_image(client: Reader, extract: dict[str, Any], source: Source, digest: str) -> Probe:
        """One read of one image, in core's probe terms: only a 404 says Anchore does not hold it."""
        body, failure = _get_json(client, extract, source, fill(source.path, image_digest=digest))
        if failure is None:
            return image_probe.probe_of(200, body)
        if failure.status is not None:
            return image_probe.probe_of(failure.status, None)
        return Probe("errored", detail=failure.reason)

    def _withdraw_image(self, credential: Credential, out: _Scanner, not_read: list[dict[str, str]], tag: str, shared: _Shared, started: datetime, digest: str, reason: str, number: int) -> int:
        """Withdraw every current finding of one image, as one write; how many landed (0 when the write was refused).

        Each image is its own write, like an image read (req-anchore-limits-9), so a refusal loses one
        image's withdrawal and that image is listed as left alone. The neutral finding leaves the open
        set with its own, as it does for ``not_returned``.
        """
        held = self._snapshot(out)
        rows = store.current_findings(credential.scanner_key, digest)
        for index, row in enumerate(rows):
            gone = decompose.withdrawn_node(row, f"{tag}:w{number}:{index}", started.isoformat(), reason)
            out.nodes.append(gone)
            self._vulnerabilities(out, [gone], shared)
            self._neutral(out, [gone], digest, {}, shared)
        # The image's malware findings leave with its vulnerability findings, for the same reason and in the same
        # write (req-anchore-malware-4). They are counted apart and are not part of the number this returns.
        matches = store.current_malware_findings(credential.scanner_key, digest)
        for index, row in enumerate(matches):
            gone = decompose.withdrawn_malware_node(row, f"{tag}:wm{number}:{index}", started.isoformat(), reason)
            out.nodes.append(gone)
            self._malware_neutral(out, [gone], digest)
        out.malware_withdrawn += len(matches)
        # Counted as staged; a write refused partway takes back the ones that did not land.
        before = out.withdrawn
        out.withdrawn += len(rows)
        done = self._flush(out, f"withdrawal of image {digest}", f"withdrawal:{digest}")
        if not done and done.read_landed:
            count = out.withdrawn - before
            not_read.append({"scope": f"withdrawal:{digest}", "reason": f"its findings were to be withdrawn ({reason}), but the write was refused partway: {count} of {len(rows)} were withdrawn and the rest were left as they were"})
            return count
        if not done:
            self._restore(out, held)
            not_read.append({"scope": f"withdrawal:{digest}", "reason": f"its findings were to be withdrawn ({reason}), but the write was refused; they were left as they were"})
            return 0
        return len(rows)

    def _image(self, client: Reader, credential: Credential, extract: dict[str, Any], by_id: dict[str, Source], run_id: str, out: _Scanner, read: list[str], not_read: list[dict[str, str]], tag: str, shared: _Shared, settings: Any, deadline: float | None, image: dict[str, Any], index: int, digest: str, tally: _Tally, started: datetime) -> None:
        """Read one selected image and stage everything about it: one unit of the run's writes (req-anchore-limits-9)."""
        scope = f"image:{digest}"
        # Anchore's own record of the image comes from the list already read, so it is written
        # whether or not the image's findings can be read this run (req-anchore-image-1).
        self._image_record(credential, image, digest, f"{tag}:i{index}", out, shared)
        # The record staged just above: the malware read, when it answers, says on it whether the scan ran.
        record = next(node for node in reversed(out.nodes) if node["entity"]["ref"] == f"{tag}:i{index}")
        if _past(client, "image", deadline):
            # Out of time: not read is never clean, so each image left is named and nothing of it is withdrawn.
            not_read.append({"scope": scope, "reason": f"not read: the run reached its {settings.max_run_minutes}-minute limit (limits.run_time)"})
            out.images_not_read += 1
            out.images_out_of_time += 1
            return
        if image.get("analysis_status") != "analyzed":
            not_read.append({"scope": scope, "reason": f"analysis_status is {image.get('analysis_status')!r}"})
            out.images_not_read += 1
            return
        vuln_path = fill(by_id["image_vulnerabilities"].path, image_digest=digest, vuln_type="all")
        # vendor_only is always sent, as the configuration states it: left out, Anchore applies its own
        # default (true) and drops what the vendor will not fix (req-anchore-vulnerability-filter-1).
        filtered = {"vendor_only": "true" if settings.vendor_only else "false"}
        # Ask Anchore to work out the base image, so each finding says whether the base held it
        # (req-anchore-base-image-1). An instance that turns the parameter down is read without it.
        body, failure = _get_json(client, extract, by_id["image_vulnerabilities"], vuln_path, params={**filtered, "base_digest": "auto"})
        if failure is not None and failure.refused:
            refused = failure.reason
            body, failure = _get_json(client, extract, by_id["image_vulnerabilities"], vuln_path, params=filtered)
            if failure is None:
                out.images_base_refused += 1
                not_read.append({"scope": f"base:{digest}", "reason": f"the instance refused base_digest=auto ({refused}); the findings were read without base-image attribution"})
        if failure is not None and failure.incompatible:
            # A response that does not have the committed shape is not a transient failure: the contract this
            # collector parses no longer describes the instance, so no image of it is trusted this run.
            raise _ScannerSkipped(f"{credential.qualified}: a vulnerability response did not match the committed shape ({failure.reason}); nothing was written")
        vulns = body.get("vulnerabilities") if isinstance(body, dict) else None
        if failure is not None or not isinstance(vulns, list):
            why = failure.reason if failure else "the response held no vulnerability list"
            not_read.append({"scope": scope, "reason": why})
            out.images_not_read += 1
            self._shortfall(_SITE_IMAGE_NOT_READ, "IMAGE_NOT_READ", f"{credential.qualified}: image {index} was not read ({why}); its findings were left as they were.")
            # The documents are separate reads: a failed vulnerability read does not stop them.
            self._ensure_host(out, digest, f"{tag}:h{index}", shared)
            self._sboms(client, credential, by_id, digest, f"{tag}:d{index}", out, read, not_read, shared)
            return
        base = body.get("base_digest")
        base = base if isinstance(base, str) and decompose.OCI_DIGEST.fullmatch(base) and base != digest else None
        out.images_with_base += base is not None
        result = decompose.decompose_image(vulns, credential.scanner_key, digest, run_id, f"{tag}:f{index}", base)
        out.nodes.extend(result.nodes)
        out.findings += len(result.nodes)
        out.findings_will_not_fix += sum(1 for node in result.nodes if node["node"].get("will_not_fix") is True)
        if result.skipped_entries:
            # An entry that could not be stored may be a finding already held, so absence from this
            # read proves nothing: nothing of this image is withdrawn.
            not_read.append({"scope": f"resolution:{digest}", "reason": f"{result.skipped_entries} entry(ies) could not be stored, so findings absent from this read were not withdrawn"})
        elif self._identity_drift:
            not_read.append({"scope": f"resolution:{digest}", "reason": "identity drift (the instance was reached at another address): findings absent from this read were not withdrawn"})
        else:
            for row in store.current_findings(credential.scanner_key, digest):
                if settings.vendor_only and row.will_not_fix is True:
                    # vendor_only true asks Anchore to leave such a finding out, so its absence is not
                    # an observation that it went away (req-anchore-vulnerability-filter-4).
                    out.will_not_fix_unobserved += (row.vulnerability_id, row.package_key) not in result.seen_keys
                    continue
                if (row.vulnerability_id, row.package_key) not in result.seen_keys:
                    gone = decompose.withdrawn_node(row, f"{tag}:r{index}:{out.withdrawn}", started.isoformat(), decompose.NOT_RETURNED)
                    out.nodes.append(gone)
                    # The neutral finding leaves the open set with it: the same key, now withdrawn. Its record and
                    # edges are written too, for a finding stored before the neutral shape existed.
                    self._vulnerabilities(out, [gone], shared)
                    self._neutral(out, [gone], digest, {}, shared)
                    out.withdrawn += 1
        out.images_read += 1
        read.append(scope)
        self._ancestors(client, credential, extract, by_id["image_ancestors"], digest, f"{tag}:a{index}", out, shared, read, not_read)
        self._policy(client, credential, extract, by_id["image_policy_check"], image, digest, run_id, f"{tag}:p{index}", out, read, not_read, deadline)
        self._ensure_host(out, digest, f"{tag}:h{index}", shared)
        self._vulnerabilities(out, result.nodes, shared)
        self._link_image(out, result.nodes, digest, shared)
        sbom = self._sboms(client, credential, by_id, digest, f"{tag}:d{index}", out, read, not_read, shared)
        joined = self._link_packages(credential, out, result.nodes, sbom, f"{tag}:k{index}")
        self._link_sbom(out, result.nodes, sbom)
        self._neutral(out, result.nodes, digest, joined, shared)
        self._vex(client, credential, extract, by_id["image_vuln_annotations"], digest, run_id, f"{tag}:x{index}", out, result.nodes, sbom.keys, read, not_read, shared)
        self._malware(client, credential, extract, by_id.get("image_malware"), digest, run_id, f"{tag}:m{index}", out, record, read, not_read, started, deadline)
        tally.dropped.extend(result.dropped_fields)
        tally.skipped += result.skipped_entries
        tally.duplicates += result.duplicate_entries
        tally.uncarried |= result.uncarried_keys

    def _running(self, client: Reader, credential: Credential, extract: dict[str, Any], by_id: dict[str, Source], started: datetime, read: list[str], not_read: list[dict[str, str]]) -> scoping.Running | None:
        """The running selection from Anchore's inventory, or None when the inventory could not be read.

        None selects nothing (req-anchore-scope-9): a run never widens to every image because a selector
        failed. The ECS container list is a second read; without it no ECS container is in the selection
        and the account selector matches nothing, and the run says so.
        """
        source = by_id["inventories"]
        body, failure = _get_json(client, extract, source, source.path)
        items = body.get("items") if isinstance(body, dict) else None
        if failure is not None or not isinstance(items, list):
            why = failure.reason if failure is not None else "the response held no item list"
            not_read.append({"scope": "source:inventories", "reason": f"{why}; no running image was selected"})
            self._shortfall(_SITE_INVENTORY_NOT_READ, "INVENTORY_NOT_READ", f"{credential.qualified}: the runtime inventory was not read ({why}); no running image was selected.")
            return None
        read.append("source:inventories")
        containers, why = self._ecs_containers(client, extract, by_id["ecs_containers"])
        if why is None:
            read.append("source:ecs-containers")
        else:
            not_read.append({"scope": "source:ecs-containers", "reason": f"{why}; no ECS container was selected"})
            self._shortfall(_SITE_INVENTORY_NOT_READ, "ECS_CONTAINERS_NOT_READ", f"{credential.qualified}: the ECS container list was not read ({why}); no ECS container was selected.")
        return scoping.select_running([item for item in items if isinstance(item, dict)], containers, credential.settings, started)

    def _ecs_containers(self, client: Reader, extract: dict[str, Any], source: Source) -> tuple[list[dict[str, Any]], str | None]:
        """(every ECS container record, None), or ([], why) when the list could not be read whole."""
        return self._paged(client, extract, source, "containers")

    def _paged(self, client: Reader, extract: dict[str, Any], source: Source, wrapper: str | tuple[str, ...]) -> tuple[list[dict[str, Any]], str | None]:
        """(every record of a paged ECS list, None), or ([], why) when it could not be read whole.

        These lists are paged by a required ``page`` and document no end marker, so reading stops at
        the first page that adds no record not already seen: an empty page, or an instance that
        ignores the parameter and repeats itself. A partial list is no list: what depends on it
        fails closed.
        """
        seen: dict[str, dict[str, Any]] = {}
        for page in range(1, ECS_PAGE_LIMIT + 1):
            body, failure = _get_json(client, extract, source, source.path, params={"page": page})
            # The first wrapper key the body carries a list under; a body with none of them is no list.
            keys = (wrapper,) if isinstance(wrapper, str) else wrapper
            rows = next((body[key] for key in keys if isinstance(body.get(key), list)), None) if isinstance(body, dict) else None
            if failure is not None or rows is None:
                return [], f"page {page}: {failure.reason if failure is not None else 'the response held no record list'}"
            before = len(seen)
            for row in rows:
                if isinstance(row, dict):
                    seen.setdefault(json.dumps(row, sort_keys=True, default=str), row)
            if len(seen) == before:
                return list(seen.values()), None
        return [], f"the list did not end within {ECS_PAGE_LIMIT} pages"

    def _runtime_images(self, credential: Credential, running: scoping.Running | None, out: _Scanner, tag: str, shared: _Shared, analyzed_for: dict[str, list[str]]) -> None:
        """One runtime image node per selected inventory item, joined to its image host (req-anchore-scope-12).

        Written whatever else the run creates. The host is staged with only its digest where neither the
        batch nor the grid has one, for an image Anchore never analyzed as for any other.
        """
        if running is None:
            return
        unusable = several = 0
        for number, item in enumerate(running.items):
            if not decompose.runtime_image_identified(item):
                unusable += 1
                continue
            digest = item["image_digest"]
            self._ensure_host(out, digest, f"{tag}:rh{number}", shared)
            ref = f"{tag}:ri{number}"
            analyzed = sorted(analyzed_for.get(digest, ()))
            out.nodes.append(decompose.runtime_image_node(ref, credential.scanner_key, item, analyzed))
            out.edges.append(decompose.edge_to_key(f"{ref}:image", "OBSERVES_IMAGE__anchore", ref, "computing_core__host", decompose.host_key(digest)))
            out.runtime_images += 1
            # The running digest is an index and Anchore analyzed the platform image(s) under it: join the
            # two hosts, so what runs the index reaches the findings on the image (req-anchore-scope-16).
            for position, image in enumerate(analyzed):
                if image == digest or (digest, image) in out.platform_of or (digest, image) in shared.platform_of:
                    continue
                out.platform_of.add((digest, image))
                self._ensure_host(out, image, f"{ref}:p{position}:host", shared)
                out.edges.append(decompose.edge_between_keys(f"{ref}:p{position}", "INDEXES_PLATFORM_IMAGE__computing_core", "computing_core__host", decompose.host_key(digest), "computing_core__host", decompose.host_key(image)))
            several += len([image for image in analyzed if image != digest]) > 1
        if out.platform_of:
            self._report.info(_SITE_PARENT_DIGEST, "RUNNING_DIGESTS_MATCHED_BY_PARENT", f"{credential.qualified}: {len({index for index, _ in out.platform_of})} running digest(s) were matched to analyzed image(s) by parent_digest; {several} runtime record(s) had more than one analyzed image under their digest and all were read.", message_data={"indexes": len({index for index, _ in out.platform_of}), "links": len(out.platform_of), "records_with_several": several})
        if unusable or running.no_digest or running.ecs_without_inventory:
            self._report.warn(_SITE_INVENTORY_UNUSABLE, "INVENTORY_RECORDS_NOT_USED", f"{credential.qualified}: {running.no_digest} inventory record(s) named no usable digest, {unusable} named no usable type or context, and {running.ecs_without_inventory} ECS container(s) had no recent inventory item to take a last-seen time from.", message_data={"no_digest": running.no_digest, "unusable": unusable, "ecs_without_inventory": running.ecs_without_inventory})

    def _kubernetes(self, client: Reader, credential: Credential, extract: dict[str, Any], by_id: dict[str, Source], out: _Scanner, tag: str, shared: _Shared, read: list[str], not_read: list[dict[str, str]], started: datetime) -> None:
        """With ``create.kubernetes``: write the Kubernetes objects behind the running containers (req-anchore-inventory-kubernetes).

        No other collector writes these types, so this plugin creates them and keeps them current:
        each run writes what Anchore reported for the objects in scope. All four lists must be read
        whole, or nothing is written: a pod without its namespace list would lose its place.
        """
        if not credential.settings.create_kubernetes:
            return
        if not store.types_installed(list(KUBERNETES_TYPES.values())):
            not_read.append({"scope": "create:kubernetes", "reason": "the installed computing_core has no Kubernetes types (v0.10.4 or later is needed), so no Kubernetes object was written"})
            return
        lists: dict[str, list[dict[str, Any]]] = {}
        for source_id, wrappers in KUBERNETES_LISTS:
            rows, why = self._paged(client, extract, by_id[source_id], wrappers)
            if why is not None:
                not_read.append({"scope": "create:kubernetes", "reason": f"{by_id[source_id].path}: {why}; no Kubernetes object was written"})
                self._shortfall(_SITE_KUBERNETES, "KUBERNETES_NOT_READ", f"{credential.qualified}: {by_id[source_id].path} was not read ({why}); no Kubernetes object was written.")
                return
            lists[source_id] = rows
        read.append("create:kubernetes")
        refused = store.refused_annotation_keys()
        if refused is None:
            not_read.append({"scope": "create:kubernetes:annotations", "reason": "the installed computing_core stores no Kubernetes annotation (v0.10.7 or later is needed), so none was written"})
        excluded = None if refused is None else refused | frozenset(credential.annotation_excluded_keys)
        plan = kubernetes.plan(lists["kubernetes_containers"], lists["kubernetes_pods"], lists["kubernetes_namespaces"], lists["kubernetes_nodes"], credential.settings, started, credential.scanner_key, excluded)

        def node_host_key(uid: str) -> dict[str, str]:
            return {store.scheme_field("computing_core__host"): kubernetes.KUBERNETES_NODE_UID, "stable_id": uid}

        def ref_of(kind: str, key: Any) -> str | None:
            return out.kubernetes.get((kind, key)) or shared.kubernetes.get((kind, key))

        def stage(kind: str, key: Any, entity_type: str, name: str, fields: dict[str, Any]) -> None:
            # One object, one node per batch: two scanners can report the same cluster.
            if ref_of(kind, key) is not None:
                return
            ref = f"{tag}:k:{kind}:{len(out.kubernetes)}"
            out.nodes.append(decompose.typed_node(ref, entity_type, name, fields, store.default_dimensions(entity_type)))
            out.kubernetes[(kind, key)] = ref

        for kind, objects in (("cluster", plan.clusters), ("namespace", plan.namespaces), ("node", plan.nodes), ("pod", plan.pods), ("container", plan.containers)):
            for key, fields in objects.items():
                # A label map the record did not carry is left out, so a stored one is kept; a container's
                # runtime id and image reference are sent as reported, null included (a container not yet started has no id).
                sent = {name: value for name, value in fields.items() if value is not None or name in ("container_id", "image_reference")}
                if kind == "cluster":
                    # The planner calls the cluster's identifier scheme by its own word; the type names the field.
                    sent[store.scheme_field(KUBERNETES_TYPES[kind])] = sent.pop(kubernetes.SCHEME)
                stage(kind, key, KUBERNETES_TYPES[kind], fields.get("name") or str(key), sent)
        for uid, fields in plan.nodes.items():
            # The machine behind a node is a host of its own host type, written only where the grid has none.
            if not store.host_exists(kubernetes.KUBERNETES_NODE_UID, uid):
                stage("host", uid, "computing_core__host", fields.get("name") or uid, {**node_host_key(uid), "name": fields.get("name") or ""})
            if ref_of("edge", ("BACKED_BY_HOST", uid)) is None:
                host_ref = ref_of("host", uid)
                target = {"ref": host_ref} if host_ref is not None else {"entity_type": "computing_core__host", "key": node_host_key(uid)}
                edge_ref = f"{tag}:k:edge:{len(out.kubernetes)}"
                out.edges.append(decompose.edge_ends(edge_ref, "BACKED_BY_HOST__computing_core", {"ref": ref_of("node", uid)}, target))
                out.kubernetes[("edge", ("BACKED_BY_HOST", uid))] = edge_ref
        for slug, source_kind, source_key, target_kind, target_key in plan.edges:
            identity = ("edge", (slug, source_key, target_key))
            if ref_of(*identity) is not None:
                continue
            edge_ref = f"{tag}:k:edge:{len(out.kubernetes)}"
            out.edges.append(decompose.edge(edge_ref, f"{slug}__computing_core", ref_of(source_kind, source_key), ref_of(target_kind, target_key)))
            out.kubernetes[identity] = edge_ref
        for key, digest in plan.images.items():
            identity = ("edge", ("RUNS_IMAGE", key, digest))
            if ref_of(*identity) is not None:
                continue
            edge_ref = f"{tag}:k:edge:{len(out.kubernetes)}"
            self._ensure_host(out, digest, f"{edge_ref}:host", shared)
            out.edges.append(decompose.edge_to_key(edge_ref, "RUNS_IMAGE__computing_core", ref_of("container", key), "computing_core__host", decompose.host_key(digest)))
            out.kubernetes[identity] = edge_ref
        counts = {"clusters": len(plan.clusters), "namespaces": len(plan.namespaces), "nodes": len(plan.nodes), "pods": len(plan.pods), "containers": len(plan.containers), "stale": plan.stale, "out_of_scope": plan.out_of_scope, "unusable": plan.unusable, "fallback_clusters": plan.fallback_clusters}
        left_out = sorted({key for _kind, _uid, key in plan.annotations_left_out})
        if left_out:
            # Named by key and never by value: the value is the reason the key is excluded.
            not_read.append({"scope": "create:kubernetes:annotations:excluded", "reason": f"{len(plan.annotations_left_out)} annotation(s) on written objects were left out because their key is excluded: {', '.join(left_out)}"})
        if plan.unusable:
            not_read.append({"scope": "create:kubernetes:unusable", "reason": f"{plan.unusable} Kubernetes container record(s) named no usable name, context or listed pod and were not written"})
        self._report.info(_SITE_KUBERNETES, "KUBERNETES_WRITTEN", f"{credential.qualified}: {counts['containers']} container(s) in {counts['pods']} pod(s), {counts['namespaces']} namespace(s), {counts['nodes']} node(s), {counts['clusters']} cluster(s); {counts['stale']} not seen recently, {counts['out_of_scope']} out of scope, {counts['unusable']} unusable, {counts['fallback_clusters']} cluster(s) keyed by name.", message_data=counts)

    def _ecs_create(self, client: Reader, credential: Credential, extract: dict[str, Any], by_id: dict[str, Source], running: scoping.Running | None, out: _Scanner, tag: str, shared: _Shared, read: list[str], not_read: list[dict[str, str]]) -> None:
        """With ``create.ecs``: stage the aws_core ECS nodes the grid does not hold (req-anchore-shared-5, -11, -12).

        Off by default. Creation starts from the selected containers and reaches only the task,
        service and cluster each leads to by ARN. A node the grid holds is never written here. The
        hazards this accepts are listed in the spec by what an operator would see.
        """
        if not credential.settings.create_ecs or running is None or not running.ecs_containers:
            return
        tasks, why_tasks = self._paged(client, extract, by_id["ecs_tasks"], "tasks")
        services, why_services = self._paged(client, extract, by_id["ecs_services"], "services")
        if why_tasks is not None or why_services is not None:
            why = f"ECS tasks: {why_tasks}" if why_tasks is not None else f"ECS services: {why_services}"
            not_read.append({"scope": "create:ecs", "reason": f"{why}; no ECS node was created"})
            self._shortfall(_SITE_ECS_CREATE, "ECS_CREATE_NOT_READ", f"{credential.qualified}: {why}; no ECS node was created.")
            return
        plan = scoping.plan_ecs_creation(running.ecs_containers, tasks, services, credential.settings)
        wanted = {"container": plan.containers, "task": plan.tasks, "service": plan.services, "cluster": plan.clusters}
        # WORKAROUND(unified-systems-com/tap#1071): read, then write. tap has no insert-only node form, so a
        # node the provider creates between this read and the batch's import is replaced by ours.
        # WORKAROUND(unified-systems-com/tap#1170): only live rows are visible here. A node the provider
        # retired is absent, and is created again as a new one if Anchore saw it within the window.
        # WORKAROUND(unified-systems-com/tap#1172): a node this plugin created earlier is found here like
        # any other and never rewritten, because it cannot tell its own fields from the provider's.
        existing: dict[str, set[str]] = {}
        for kind, nodes in wanted.items():
            entity_type, key = store.ECS_TYPES[kind], store.ecs_key(kind)
            found = store.aws_nodes_on_grid(entity_type, key, set(nodes))
            if found is None:
                not_read.append({"scope": "create:ecs", "reason": "aws_core is not installed, so no ECS node was created"})
                self._report.info(_SITE_ECS_CREATE, "ECS_CREATE_NOT_READ", f"{credential.qualified}: aws_core is not installed; no ECS node was created.")
                return
            existing[kind] = found
        try:
            names = store.aws_dimension_names()
        except store.AwsSeedUnreadable as exc:
            # Which names aws_core uses cannot be told, and a guess would mislabel every node created.
            # The scope is recorded as not read, and only as that: nothing of it was done.
            not_read.append({"scope": "create:ecs", "reason": f"{exc}; no ECS node was created"})
            self._shortfall(_SITE_ECS_CREATE, "ECS_CREATE_NOT_READ", f"{credential.qualified}: {exc}; no ECS node was created.")
            return
        # A key with no Dimension node would have the grid refuse the whole batch, findings and all.
        # So the provider's dimensions are checked first, and where one is missing only this step is given up.
        stamped = {names["account"], names["region"]} | {key for kind in wanted for key in store.default_dimensions(store.ECS_TYPES[kind])}
        missing = store.undeclared_dimensions(stamped)
        if missing:
            why = f"the grid has no Dimension node for {', '.join(missing)}, which the installed aws_core does not declare; no ECS node was created"
            not_read.append({"scope": "create:ecs", "reason": why})
            self._shortfall(_SITE_ECS_CREATE, "ECS_CREATE_NOT_READ", f"{credential.qualified}: {why}.")
            return
        read.append("create:ecs")
        created = dict.fromkeys(wanted, 0)
        for kind, nodes in wanted.items():
            entity_type, key = store.ECS_TYPES[kind], store.ecs_key(kind)
            defaults = store.default_dimensions(entity_type)
            for arn, reported in sorted(nodes.items()):
                if arn in existing[kind] or arn in out.ecs_created or arn in shared.ecs_created:
                    continue
                parts = scoping.parse_ecs_arn(arn, kind)
                # WORKAROUND(unified-systems-com/tap#1173): aws_core requires a name on a container, a
                # service and a cluster, and Anchore reports none for a container. The last ARN segment
                # stands in (it is the real name of a cluster and a service) until the provider writes it.
                fields: dict[str, Any] = {key: arn}
                if kind != "task":
                    fields["name"] = parts.last
                # Only what Anchore reported: a field it did not carry is omitted, never sent empty.
                fields.update({name: value for name, value in reported.items() if value is not None})
                ref = f"{tag}:ec:{kind}:{len(out.ecs_created)}"
                out.nodes.append(decompose.provider_node(ref, entity_type, parts.last, fields, defaults, parts, names))
                out.ecs_created[arn] = ref
                created[kind] += 1

        def end(kind: str, arn: str) -> dict[str, Any] | None:
            entity_type, key = store.ECS_TYPES[kind], store.ecs_key(kind)
            if arn in out.ecs_created:
                return {"ref": out.ecs_created[arn]}
            if arn in shared.ecs_created:
                # Staged by an earlier scanner of this run: one batch, so its ref is good here too.
                return {"ref": shared.ecs_created[arn]}
            if arn in existing[kind]:
                return {"entity_type": entity_type, "key": {key: arn}}
            return None

        ends = {"RUNS_CONTAINER": ("task", "container"), "RUNS_SERVICE": ("cluster", "service")}
        for number, (slug, source_arn, target_arn) in enumerate(plan.edges):
            source_kind, target_kind = ends.get(slug, ("service" if ":service/" in source_arn else "cluster", "task"))
            # The owner's edges are drawn for the nodes this run creates, not between two the grid already held.
            if source_arn not in out.ecs_created and target_arn not in out.ecs_created:
                continue
            source, target = end(source_kind, source_arn), end(target_kind, target_arn)
            if source is not None and target is not None:
                out.edges.append(decompose.edge_ends(f"{tag}:ece{number}", f"{slug}__aws_core", source, target))
        if plan.rejected:
            not_read.append({"scope": "create:ecs:rejected", "reason": f"{plan.rejected} selected ECS container(s) had an ARN, or an ancestor's ARN, that is not a well-formed ECS ARN in one partition, region and listed account; nothing was created for them"})
        self._report.info(_SITE_ECS_CREATE, "ECS_CREATED", f"{credential.qualified}: created {created['container']} ECS container(s), {created['task']} task(s), {created['service']} service(s) and {created['cluster']} cluster(s) the grid did not hold; {plan.rejected} container(s) rejected.", message_data={"created": created, "rejected": plan.rejected})

    def _ecs_links(self, credential: Credential, running: scoping.Running | None, out: _Scanner, tag: str, shared: _Shared, read: list[str], not_read: list[dict[str, str]]) -> None:
        """Join each selected ECS container to the aws_core container with its ARN, where the grid has one.

        The join is ``RUNS_IMAGE`` from that container to the image host. No field of the container
        is written and none is created here (req-anchore-shared-1, -2): a container the grid does
        not hold is counted as unresolved (req-anchore-shared-3). Where aws_core is not installed
        the join is recorded as not read and the run goes on (req-anchore-shared-4).
        """
        if running is None or not running.ecs_containers:
            return
        by_arn: dict[str, str] = {}
        for container in running.ecs_containers:
            arn = container.get("arn")
            if isinstance(arn, str) and arn:
                by_arn.setdefault(arn, container["image_digest"])
        found = store.ecs_containers_on_grid(set(by_arn))
        if found is None:
            not_read.append({"scope": "link:ecs-containers", "reason": "aws_core is not installed, so no ECS container was linked"})
            self._report.info(_SITE_ECS_LINK, "ECS_LINK_NOT_READ", f"{credential.qualified}: aws_core is not installed; {len(by_arn)} ECS container(s) were not linked.")
            return
        read.append("link:ecs-containers")
        for number, (arn, digest) in enumerate(sorted(by_arn.items())):
            # A container an earlier scanner staged in this batch is as linkable as one this scanner staged.
            staged = out.ecs_created.get(arn) or shared.ecs_created.get(arn)
            known = arn in found or staged is not None
            if not known or (arn, digest) in out.runs_image or (arn, digest) in shared.runs_image:
                continue
            # One relationship, one edge per batch: two scanners can report the same container.
            out.runs_image.add((arn, digest))
            self._ensure_host(out, digest, f"{tag}:eh{number}", shared)
            source = {"ref": staged} if staged is not None else {"entity_type": store.ECS_CONTAINER_TYPE, "key": {store.ecs_key("container"): arn}}
            out.edges.append(decompose.edge_ends(f"{tag}:el{number}", "RUNS_IMAGE__computing_core", source, {"entity_type": "computing_core__host", "key": decompose.host_key(digest)}))
            out.ecs_links += 1
        unresolved = len(set(by_arn) - found - set(out.ecs_created) - set(shared.ecs_created))
        if unresolved:
            not_read.append({"scope": "link:ecs-containers:unresolved", "reason": f"{unresolved} ECS container(s) have no aws_core container on the grid and were not linked"})
        self._report.info(_SITE_ECS_LINK, "ECS_LINKED", f"{credential.qualified}: {out.ecs_links} ECS container(s) linked to their image, {unresolved} with no aws_core container on the grid.", message_data={"linked": out.ecs_links, "unresolved": unresolved})

    def _ancestors(self, client: Reader, credential: Credential, extract: dict[str, Any], source: Source, digest: str, ref: str, out: _Scanner, shared: _Shared, read: list[str], not_read: list[dict[str, str]]) -> None:
        """Join an image to each image Anchore says forms its base layers (req-anchore-base-image-4, -5).

        ``BUILT_ON_IMAGE`` from this image's host to the ancestor's, whose host is written as a
        digest-only stub where the grid has none. With ``repository_prefixes`` set, an ancestor
        none of whose tags begins with a listed prefix is outside the scope and is not written
        (req-anchore-scope-8); the finding's ``base_digest`` still names the base. A read that
        fails writes nothing and is recorded; it never fails the image.
        """
        if not decompose.OCI_DIGEST.fullmatch(digest):
            return
        body, failure = _get_json(client, extract, source, fill(source.path, image_digest=digest))
        if failure is not None or not isinstance(body, list):
            not_read.append({"scope": f"ancestors:{digest}", "reason": failure.reason if failure is not None else "the response held no ancestor list"})
            out.ancestors_not_read += 1
            return
        read.append(f"ancestors:{digest}")
        for number, entry in enumerate(body):
            ancestor = entry.get("image_digest") if isinstance(entry, dict) else None
            if not isinstance(ancestor, str) or not decompose.OCI_DIGEST.fullmatch(ancestor) or ancestor == digest:
                continue
            prefixes = credential.settings.repository_prefixes
            tags = entry.get("tags")
            if prefixes and not any(scoping.passes_reference(t, prefixes) for t in (tags if isinstance(tags, list) else [])):
                out.ancestors_out_of_scope += 1
                continue
            if (digest, ancestor) in out.built_on or (digest, ancestor) in shared.built_on:
                continue
            out.built_on.add((digest, ancestor))
            self._ensure_host(out, digest, f"{ref}:{number}:image", shared)
            self._ensure_host(out, ancestor, f"{ref}:{number}:host", shared)
            out.edges.append(decompose.edge_between_keys(f"{ref}:{number}", "BUILT_ON_IMAGE__anchore", "computing_core__host", decompose.host_key(digest), "computing_core__host", decompose.host_key(ancestor)))

    def _policy(self, client: Reader, credential: Credential, extract: dict[str, Any], source: Source, image: dict[str, Any], digest: str, run_id: str, ref: str, out: _Scanner, read: list[str], not_read: list[dict[str, str]], deadline: float | None = None) -> None:
        """Read Anchore's policy evaluation of an image under each tag it carries (req-anchore-image-policy).

        Anchore evaluates under a tag, so there is one read per tag. The base image is asked for as it
        is for the vulnerabilities, so a finding of the evaluation can say it was inherited. A tag whose
        read fails, or that names no policy, is recorded as not read; it never fails the image.
        """
        if not decompose.OCI_DIGEST.fullmatch(digest):
            return
        tags = decompose.image_tags(image)
        held = store.current_policy_evaluations(credential.scanner_key, digest)
        # A verdict under a tag the image record no longer lists has been replaced: the record was read. Not on identity
        # drift, when an absence proves nothing (IR4).
        gone = [row for row in held if row.evaluated_tag not in tags]
        if self._identity_drift and gone:
            not_read.append({"scope": f"policy:{digest}:supersession", "reason": f"identity drift (the instance was reached at another address): {len(gone)} verdict(s) under tags the image no longer lists were not superseded"})
            gone = []
        if not tags:
            # Anchore evaluates under a tag, so an image it lists no tag for has no evaluation to read.
            # That is nothing there, not something unread; the run's log gives the count.
            out.policy_untagged += 1
        answered: dict[str, str] = {}
        for number, image_tag in enumerate(tags):
            scope = f"policy:{digest}:{image_tag}"
            if _past(client, f"policy:{image_tag}", deadline):
                # An image can carry many tags; the run's limit holds between them as it does between images.
                not_read.append({"scope": scope, "reason": f"not read: the run reached its {credential.settings.max_run_minutes}-minute limit (limits.run_time)"})
                continue
            body, failure = _get_json(client, extract, source, fill(source.path, image_digest=digest), params={"tag": image_tag, "base_digest": "auto"})
            if failure is not None and failure.refused:
                body, failure = _get_json(client, extract, source, fill(source.path, image_digest=digest), params={"tag": image_tag})
            node = decompose.policy_evaluation_node(f"{ref}:{number}", credential.scanner_key, digest, image_tag, body, run_id) if failure is None and isinstance(body, dict) else None
            if node is None:
                not_read.append({"scope": scope, "reason": failure.reason if failure is not None else "the response named no policy, held no evaluation, or was for another tag or image"})
                out.policy_not_read += 1
                continue
            read.append(scope)
            out.nodes.append(node)
            out.edges.append(decompose.edge_to_key(f"{ref}:{number}:image", "EVALUATES_IMAGE__anchore", node["entity"]["ref"], "computing_core__host", decompose.host_key(digest)))
            out.policy_evaluations += 1
            out.policy_failures += node["node"]["status"] == "fail"
            answered[image_tag] = node["node"]["policy_id"]
        # A tag that was read and answered under another policy supersedes the verdict held for it. A tag
        # whose read failed supersedes nothing (req-anchore-image-policy-5).
        gone += [row for row in held if row.evaluated_tag in answered and row.policy_id != answered[row.evaluated_tag]]
        for number, row in enumerate(gone):
            out.nodes.append(decompose.superseded_policy_node(row, f"{ref}:s{number}"))
            out.policy_superseded += 1

    def _vex(self, client: Reader, credential: Credential, extract: dict[str, Any], source: Source, digest: str, run_id: str, ref: str, out: _Scanner, findings: list[dict[str, Any]], packages: set[tuple[str, str, str, str]], read: list[str], not_read: list[dict[str, str]], shared: _Shared) -> None:
        """Read the VEX annotations Anchore holds on an image and link each to what it is about (req-anchore-vex).

        One read per image. Each annotation is joined to the findings of this read that carry its
        uuid, to the shared vulnerability where that exists exactly, and to a package only when
        exactly one of the image's parsed packages has its name and version. An annotation held as
        current that a whole read no longer returns is marked withdrawn; a failed read, or one
        with an entry that could not be stored, withdraws nothing.
        """
        if not decompose.OCI_DIGEST.fullmatch(digest):
            return
        scope = f"vex:{digest}"
        body, failure = _get_json(client, extract, source, fill(source.path, image_digest=digest))
        items = body.get("items") if failure is None and isinstance(body, dict) else None
        if not isinstance(items, list):
            not_read.append({"scope": scope, "reason": failure.reason if failure is not None else "the response held no list of annotations"})
            out.vex_not_read += 1
            return
        staged: dict[str, dict[str, Any]] = {}
        unusable = 0
        for number, item in enumerate(items):
            node = decompose.vex_annotation_node(f"{ref}:{number}", credential.scanner_key, "image", digest, item, run_id)
            if node is None:
                unusable += 1
                continue
            # Anchore's uuid is the identity; a second entry with the same one is the same statement.
            staged.setdefault(node["node"]["annotation_id"], node)
        by_uuid: dict[str, list[str]] = {}
        for finding in findings:
            by_uuid.setdefault(finding["node"].get("annotation_uuid") or "", []).append(finding["entity"]["ref"])
        by_name: dict[tuple[str, str], list[tuple[str, str, str, str]]] = {}
        for key in sorted(packages):
            by_name.setdefault((key[2], key[3]), []).append(key)
        # A record this run's findings created is as linkable as one the grid held. An annotation about a
        # vulnerability no finding names creates none: it links only where the record exists.
        named = {node["node"]["vulnerability_id"] for node in staged.values()}
        known = store.known_vulnerabilities(named) | (named & (out.vulnerabilities | shared.vulnerabilities))
        for uuid_, node in staged.items():
            node_ref = node["entity"]["ref"]
            out.nodes.append(node)
            out.edges.append(decompose.edge_to_key(f"{node_ref}:image", "ANNOTATES_IMAGE__anchore", node_ref, "computing_core__host", decompose.host_key(digest)))
            for number, finding_ref in enumerate(by_uuid.get(uuid_, [])):
                out.edges.append(decompose.edge(f"{node_ref}:f{number}", "ANNOTATES_FINDING__anchore", node_ref, finding_ref))
                out.vex_finding_links += 1
            if node["node"]["vulnerability_id"] in known:
                out.edges.append(decompose.edge_to_key(f"{node_ref}:vuln", "ABOUT_VULNERABILITY__anchore", node_ref, "compliance_core__compliance_vulnerability", {"vuln_id": node["node"]["vulnerability_id"]}))
            named = by_name.get((node["node"]["package_name"] or "", node["node"]["package_version"] or ""), [])
            if len(named) == 1:
                out.edges.append(decompose.edge_to_key(f"{node_ref}:package", "ABOUT_PACKAGE__anchore", node_ref, "computing_core__package", decompose.package_key(named[0])))
        out.vex_annotations += len(staged)
        out.vex_unusable += unusable
        if unusable:
            # An entry that could not be stored may be a statement already held, so its absence proves nothing.
            not_read.append({"scope": f"{scope}:withdrawal", "reason": f"{unusable} annotation(s) had no usable uuid or vulnerability id and were not stored, so annotations absent from this read were not withdrawn"})
        elif self._identity_drift:
            not_read.append({"scope": f"{scope}:withdrawal", "reason": "identity drift (the instance was reached at another address): annotations absent from this read were not withdrawn"})
        else:
            for number, row in enumerate(store.current_vex_annotations(credential.scanner_key, "image", digest)):
                if row.annotation_id not in staged:
                    out.nodes.append(decompose.withdrawn_vex_node(row, f"{ref}:w{number}"))
                    out.vex_withdrawn += 1
        read.append(scope)

    def _malware(self, client: Reader, credential: Credential, extract: dict[str, Any], source: Source | None, digest: str, run_id: str, ref: str, out: _Scanner, record: dict[str, Any], read: list[str], not_read: list[dict[str, str]], started: datetime, deadline: float | None) -> None:
        """Read Anchore's malware scan result for an image (req-anchore-malware).

        One read per image read, where the committed contract offers the path. The image record says
        whether the scan ran, each match becomes a finding, and a held finding a scan that ran no longer
        reports is withdrawn. A read that fails, or does not say the scan ran, ends nothing: unknown
        and not enabled are never clean.
        """
        if source is None:
            return
        scope = f"malware:{digest}"
        if _past(client, "malware", deadline):
            not_read.append({"scope": scope, "reason": f"not read: the run reached its {credential.settings.max_run_minutes}-minute limit (limits.run_time); its malware findings were left as they were"})
            return
        body, failure = _get_json(client, extract, source, fill(source.path, image_digest=digest))
        if failure is not None or not isinstance(body, dict) or not isinstance(body.get("content"), list):
            why = failure.reason if failure is not None else "the response held no content list"
            not_read.append({"scope": scope, "reason": f"{why}; its malware findings were left as they were"})
            out.malware_not_read += 1
            return
        result = decompose.malware_read(body, credential.scanner_key, digest, run_id, ref)
        read.append(scope)
        record["node"].update(malware_scan_status=result.status, malware_scanners=result.scanners, malware_last_read_run_id=run_id)
        ran = result.status == decompose.MALWARE_RAN
        out.malware_images_scanned += ran
        held = store.current_malware_findings(credential.scanner_key, digest)
        named = {row.match_key: row.malware_scanner for row in held}
        for node in result.nodes:
            fields = node["node"]
            if fields["match_key"] in named and named[fields["match_key"]] != fields["malware_scanner"]:
                # Held as current under another scanner's name, or under none: more than one scanner has
                # asserted this match, and this read re-checks only one of them. No scanner name is kept.
                fields["malware_scanner"] = None
        if result.skipped_entries:
            # Said whether or not anything is absent: a discarded entry is never silent.
            not_read.append({"scope": f"malware-resolution:{digest}", "reason": f"{result.skipped_entries} entry(ies) could not be stored; malware findings absent from this read were not withdrawn"})
        out.nodes.extend(result.nodes)
        out.malware_findings += len(result.nodes)
        image = decompose.OCI_DIGEST.fullmatch(digest) is not None
        files: dict[str, str] = {}
        for number, node in enumerate(result.nodes):
            own_ref, path = node["entity"]["ref"], node["node"]["file_path"]
            if not image:
                # No image host can be named for this digest, so there is nothing to hold the file.
                out.malware_unlinked += 1
                continue
            out.edges.append(decompose.edge_to_key(f"{own_ref}:image", "FOUND_ON_IMAGE__anchore", own_ref, "computing_core__host", decompose.host_key(digest)))
            if len(path) > decompose.MAX_FILE_PATH:
                # Never cut short: a cut path would name another file. The finding keeps the whole path.
                not_read.append({"scope": f"malware-file:{digest}:{node['node']['match_key']}", "reason": f"the path is {len(path)} characters, longer than the {decompose.MAX_FILE_PATH} a file record holds; the finding was written with its path and no file record"})
                out.malware_unlinked += 1
                continue
            if path not in files:
                files[path] = f"{ref}:file{number}"
                out.nodes.append(decompose.file_node(files[path], digest, path))
                # Navigation from the image to the file; the file's identity is its own two fields.
                out.edges.append(decompose.edge_ends(f"{files[path]}:in", "CONTAINS_FILE__computing_core", {"entity_type": "computing_core__host", "key": decompose.host_key(digest)}, {"ref": files[path]}))
                out.malware_files += 1
            out.edges.append(decompose.edge(f"{own_ref}:file", "LOCATED_IN_FILE__anchore", own_ref, files[path]))
        self._malware_neutral(out, result.nodes, digest)
        absent = [row for row in held if row.match_key not in result.seen_keys]
        if not absent or result.skipped_entries:
            # An entry that could not be stored may be a match already held, so its absence proves nothing.
            return
        if self._identity_drift:
            not_read.append({"scope": f"malware-resolution:{digest}", "reason": "identity drift (the instance was reached at another address): malware findings absent from this read were not withdrawn"})
            return
        unobserved = 0
        for number, row in enumerate(absent):
            # Absence is an observation only from a scan that ran, by the scanner that made the match.
            # A match whose scanner was not named cannot be tied to a scanner that ran, so absence never ends it.
            if not ran or row.malware_scanner is None or row.malware_scanner not in result.scanners:
                unobserved += 1
                continue
            gone = decompose.withdrawn_malware_node(row, f"{ref}:r{number}", started.isoformat(), decompose.NOT_RETURNED)
            out.nodes.append(gone)
            self._malware_neutral(out, [gone], digest)
            out.malware_withdrawn += 1
        if unobserved:
            out.malware_unobserved += unobserved
            not_read.append({"scope": f"malware-resolution:{digest}", "reason": f"{unobserved} held malware finding(s) were not in the read and were left as they were: the read says the scan status is {result.status}" + (f", and the scanners that ran are {', '.join(result.scanners) or 'not named'}" if ran else "")})

    def _malware_neutral(self, out: _Scanner, findings: list[dict[str, Any]], digest: str) -> None:
        """Write the neutral finding beside each malware finding (req-anchore-malware-5).

        The neutral type has no field that says what kind of finding it is (compliance-core-tap#166), so
        the kind is read through the edge to Anchore's own record. The image carries it and it is found
        on the image; a finding something already carries gains no second carrier.
        """
        dimensions = store.default_dimensions(neutral.FINDING_TYPE)
        image = decompose.OCI_DIGEST.fullmatch(digest) is not None
        carried = store.carriers_of(neutral.SOURCE, {neutral.malware_source_key(node["node"]) for node in findings})
        for node in findings:
            fields = node["node"]
            own_ref = node["entity"]["ref"]
            ref = f"{own_ref}:n"
            out.nodes.append(neutral.malware_finding_node(ref, fields, dimensions))
            out.edges.append(decompose.edge(f"{ref}:details", neutral.DETAILS, own_ref, ref))
            if image:
                host = {"entity_type": "computing_core__host", "key": decompose.host_key(digest)}
                if not carried.get(neutral.malware_source_key(fields)):
                    out.edges.append(decompose.edge_ends(f"{ref}:carries", neutral.CARRIES, host, {"ref": ref}))
                out.edges.append(decompose.edge_ends(f"{ref}:found-on", neutral.FOUND_ON, {"ref": ref}, host))
            out.neutral_findings += 1

    def _image_record(self, credential: Credential, image: dict[str, Any], digest: str, ref: str, out: _Scanner, shared: _Shared) -> None:
        """Stage Anchore's record of an image, and give the image's host its name and operating system.

        The record is this plugin's node and is written every run (req-anchore-image-1, -2). The host is
        computing_core's: a host this batch creates carries the name and operating system Anchore reports,
        and a host the grid already holds gets only the ones it lacks (req-anchore-image-3, -4).
        """
        out.nodes.append(decompose.image_node(ref, credential.scanner_key, image))
        out.image_records += 1
        if not decompose.OCI_DIGEST.fullmatch(digest):
            return
        facts = decompose.image_facts(image)
        if not store.host_holds_image_facts():
            facts = {key: value for key, value in facts.items() if key not in decompose.IMAGE_FACT_FIELDS}
        self._ensure_host(out, digest, f"{ref}:host", shared, count_unlinked=False)
        out.edges.append(decompose.edge_to_key(f"{ref}:image", "RECORDS_IMAGE__anchore", ref, "computing_core__host", decompose.host_key(digest)))
        self._image_tags(credential, image, digest, f"{ref}:t", out, shared)
        if not facts:
            return
        # One staged row per host per batch, whichever scanner or step staged it: what this record
        # adds is put on that row, so two scanners that each know a different fact give the host both.
        staged = out.staged_hosts.get(digest) or shared.staged_hosts.get(digest)
        if staged is None:
            held = store.image_host_fields(digest)
            if held is None:
                return
            # WORKAROUND(unified-systems-com/tap#1172): tap has no write that yields to a value already
            # held, so the host is read and only the fields it lacks are sent. A collector that fills the
            # same field between this read and the write is overwritten.
            has = {key for key, value in held.items() if value not in (None, "")}
            if not set(facts) - has:
                return
            staged = {"node": decompose.host_fill(f"{ref}:fill", digest, held["name"] or digest, None, None), "has": has}
            out.staged_hosts[digest] = staged
            out.nodes.append(staged["node"])
        if set(facts) - staged["has"]:
            # The host may have gone out with an earlier image's write: then the facts go on a full copy in this one.
            staged["node"] = self._restage(out, staged["node"], f"{ref}:host-facts")
        for key, value in facts.items():
            if key in staged["has"]:
                continue
            staged["node"]["node"][key] = value
            if key == "name":
                staged["node"]["entity"]["name"] = value
            staged["has"].add(key)

    def _image_tags(self, credential: Credential, image: dict[str, Any], digest: str, ref: str, out: _Scanner, shared: _Shared) -> None:
        """Write each tag Anchore lists for an image as computing_core's image tag, pointing at the image's host (req-anchore-image-5).

        A tag is a generic thing a registry or another scanner also knows, so it goes in the generic
        type. ``TAGS_IMAGE`` says Anchore saw the tag on this image and when; it makes no claim about
        now. A tag outside ``repository_prefixes`` is outside the scope and is not written. Nothing is
        written where the installed computing_core has no image tag type.
        """
        if not store.types_installed(["computing_core__image_tag"]):
            return
        prefixes = credential.settings.repository_prefixes
        for number, row in enumerate(decompose.image_tag_rows(image)):
            if not scoping.passes_reference(row["reference"], prefixes):
                out.tags_out_of_scope += 1
                continue
            key = (row["registry"], row["repository"], row["tag"])
            tag_ref = out.image_tags.get(key) or shared.image_tags.get(key)
            if tag_ref is None:
                tag_ref = f"{ref}{number}"
                out.image_tags[key] = tag_ref
                out.nodes.append(decompose.image_tag_node(tag_ref, row))
            if (key, digest) in out.tag_edges or (key, digest) in shared.tag_edges:
                continue
            out.tag_edges.add((key, digest))
            properties = {"detected_at": row["detected_at"]} if row["detected_at"] else None
            out.edges.append(decompose.edge_to_key(f"{ref}{number}:image", "TAGS_IMAGE__computing_core", tag_ref, "computing_core__host", decompose.host_key(digest), properties))

    def _ensure_host(self, out: _Scanner, digest: str, host_ref: str, shared: _Shared, name: str | None = None, os: str | None = None, count_unlinked: bool = True) -> None:
        """Stage the image host for a digest only where neither this batch nor the grid has one.

        Where the grid has one it is not staged here, whatever another collector filled in. A digest that
        is not a plain sha256 digest names no host key, so nothing is staged and the image is counted.
        """
        if not decompose.OCI_DIGEST.fullmatch(digest):
            out.unlinked_images += count_unlinked
            return
        if digest not in shared.hosts and digest not in out.hosts and not store.image_host_exists(digest):
            node = decompose.host_node(host_ref, digest, name, os)
            out.nodes.append(node)
            out.staged_hosts[digest] = {"node": node, "has": {key for key, value in (("name", name), ("os", os)) if value}}
            out.hosts.add(digest)
            out.hosts_created += 1

    def _vulnerabilities(self, out: _Scanner, findings: list[dict[str, Any]], shared: _Shared) -> None:
        """Make sure the shared vulnerability record each finding names exists, and give it Anchore's CVSS where it has none (req-anchore-neutral-3, -4).

        A record the grid does not hold is created with its identifier. Anchore's NVD score is
        written when the record is created, and onto a record the grid holds with no score. A
        record that already has a score is never touched: another source scored it.
        """
        scores: dict[str, dict[str, Any]] = {}
        for node in findings:
            vuln_id = node["node"]["vulnerability_id"]
            if neutral.usable_vuln_id(vuln_id) and not scores.get(vuln_id):
                scores[vuln_id] = neutral.cvss_of(node["node"])
        dimensions = store.default_dimensions(neutral.VULNERABILITY_TYPE)
        # A record met earlier in the run with no score takes the first score a later finding carries,
        # so what a record ends with does not depend on the order images and scanners were read in.
        for pending in (out.unscored, shared.unscored):
            for vuln_id in sorted(v for v in pending if scores.get(v)):
                staged = pending.pop(vuln_id)
                if staged is not None:
                    # A record an earlier image's write created goes again, whole, with the score (req-anchore-limits-9).
                    staged = self._restage(out, staged, f"vuln:{vuln_id}:scored")
                    staged["node"].update(scores[vuln_id])
                else:
                    out.nodes.append(neutral.vulnerability_node(f"vuln:{vuln_id}", vuln_id, store.vulnerability_dimensions(vuln_id), scores[vuln_id]))
                out.vulnerabilities_scored += 1
        wanted = set(scores) - out.vulnerabilities - shared.vulnerabilities
        if not wanted:
            return
        held = store.known_vulnerabilities(wanted)
        # WORKAROUND(unified-systems-com/tap#1172): read, then write. tap has no write that yields to a
        # held value, so a score another source writes between this read and the import is replaced.
        unscored = store.vulnerabilities_without_cvss(held)
        for vuln_id in sorted(wanted):
            staged = None
            if vuln_id not in held or (vuln_id in unscored and scores[vuln_id]):
                staged = neutral.vulnerability_node(f"vuln:{vuln_id}", vuln_id, dimensions if vuln_id not in held else store.vulnerability_dimensions(vuln_id), scores[vuln_id])
                out.nodes.append(staged)
                out.vulnerabilities_created += vuln_id not in held
                out.vulnerabilities_scored += bool(scores[vuln_id])
            if not scores[vuln_id] and (vuln_id not in held or vuln_id in unscored):
                out.unscored[vuln_id] = staged
            out.vulnerabilities.add(vuln_id)

    def _neutral(self, out: _Scanner, findings: list[dict[str, Any]], digest: str, joined: dict[str, tuple[tuple[str, str, str, str], bool]], shared: _Shared) -> None:
        """Write the neutral finding beside each Anchore finding, with the edges that shape needs (req-anchore-neutral-1, -2, -8).

        The component that carries it is the package the finding's purl names, where the image's
        parsed inventory holds it (``joined`` says so), and otherwise the image itself. A finding has one carrier: the
        choice is made when the neutral finding is first written and a finding that has a carrier
        gains no second, so one finding is never counted under both its image and its package.
        """
        dimensions = store.default_dimensions(neutral.FINDING_TYPE)
        image = decompose.OCI_DIGEST.fullmatch(digest) is not None
        # One carrier per finding (req-anchore-neutral-2): the edge is sent only for a finding nothing
        # carries yet, so a finding first carried by its image gains no second carrier when its package
        # is known later. Before compliance_core v0.8.13 this read also stood in for the edge's missing
        # identity (compliance-core-tap#91, fixed there); it is no longer needed for that.
        carried = store.carriers_of(neutral.SOURCE, {neutral.source_key(node["node"]) for node in findings})
        for node in findings:
            fields = node["node"]
            own_ref = node["entity"]["ref"]
            ref = f"{own_ref}:n"
            out.nodes.append(neutral.finding_node(ref, fields, dimensions))
            out.edges.append(decompose.edge(f"{ref}:details", neutral.DETAILS, own_ref, ref))
            join = joined.get(own_ref)
            if join is not None and join[1]:
                carrier = {"entity_type": "computing_core__package", "key": decompose.package_key(join[0])}
            elif image:
                carrier = {"entity_type": "computing_core__host", "key": decompose.host_key(digest)}
            else:
                carrier = None
            if carrier is not None and not carried.get(neutral.source_key(fields)):
                out.edges.append(decompose.edge_ends(f"{ref}:carries", neutral.CARRIES, carrier, {"ref": ref}))
            if image:
                # Found on the image, whatever carries it (req-anchore-neutral-8; owner ruling Q7a): the VDR keeps only
                # the hosts a finding was found on, so a finding on this image is never credited to another one.
                found_on = {"entity_type": "computing_core__host", "key": decompose.host_key(digest)}
                out.edges.append(decompose.edge_ends(f"{ref}:found-on", neutral.FOUND_ON, {"ref": ref}, found_on))
            vuln_id = fields["vulnerability_id"]
            if vuln_id in out.vulnerabilities or vuln_id in shared.vulnerabilities:
                target = {"entity_type": neutral.VULNERABILITY_TYPE, "key": {"vuln_id": vuln_id}}
                out.edges.append(decompose.edge_ends(f"{ref}:concerns", neutral.CONCERNS, {"ref": ref}, target, neutral.concerns_properties(fields)))
            out.neutral_findings += 1

    def _link_image(self, out: _Scanner, findings: list[dict[str, Any]], digest: str, shared: _Shared) -> None:
        """Edges from this image's findings to its host and to the shared vulnerability record."""
        if decompose.OCI_DIGEST.fullmatch(digest):
            for node in findings:
                ref = node["entity"]["ref"]
                out.edges.append(decompose.edge_to_key(f"{ref}:image", "FOUND_ON_IMAGE__anchore", ref, "computing_core__host", decompose.host_key(digest)))
        known = out.vulnerabilities | shared.vulnerabilities
        for node in findings:
            if node["node"]["vulnerability_id"] in known:
                ref = node["entity"]["ref"]
                out.edges.append(decompose.edge_to_key(f"{ref}:vuln", "ABOUT_VULNERABILITY__anchore", ref, "compliance_core__compliance_vulnerability", {"vuln_id": node["node"]["vulnerability_id"]}))
                out.vulnerability_links += 1

    def _sboms(self, client: Reader, credential: Credential, by_id: dict[str, Source], digest: str, ref: str, out: _Scanner, read: list[str], not_read: list[dict[str, str]], shared: _Shared) -> ImageSbom:
        """Record each SBOM format Anchore serves for an image as a document describing the image host.

        The body is hashed as received and never stored. The CycloneDX one is also parsed into the
        image's package inventory where it qualifies as source-authenticated (req-anchore-sbom-2).
        The vendor file calls these bodies strings, which they are not, so they are checked only for being JSON.
        Returns the image's parsed packages and the document parsed, for the finding joins; empty when nothing was parsed.
        """
        sbom = ImageSbom()
        for source_id in decompose.SBOM_FORMATS:
            source = by_id[source_id]
            scope = f"sbom:{decompose.SBOM_FORMATS[source_id]}:{digest}"
            try:
                reply = _bounded(lambda: client.get(fill(source.path, image_digest=digest)), source_id)
            except CeilingExceeded:
                not_read.append({"scope": scope, "reason": "the read did not finish within its ceiling"})
                continue
            except ClientError as exc:
                not_read.append({"scope": scope, "reason": f"not read ({type(exc).__name__})"})
                continue
            if reply.status != 200:
                not_read.append({"scope": scope, "reason": f"HTTP {reply.status}"})
                continue
            try:
                parsed = decompose.loads_strict(reply.body)
            except ValueError:
                parsed = None
            except RecursionError:
                not_read.append({"scope": scope, "reason": "the body nests too deeply to read"})
                continue
            if not isinstance(parsed, (dict, list)):
                not_read.append({"scope": scope, "reason": "the body was not a JSON document"})
                continue
            node = decompose.sbom_node(f"{ref}:{source_id}", source_id, reply.body, parsed, digest, credential.instance_name, credential.account)
            content = node["node"]["content_digest"]
            if source_id == "sbom_cyclonedx":
                staged, sbom = self._inventory(credential, digest, reply.body, content, out, shared, not_read)
                if staged:
                    # The parser's own document row and its edge to the host stand in for this plugin's.
                    read.append(scope)
                    out.sboms += 1
                    continue
            # A document is keyed by the digest of its bytes alone. Bytes already in this batch, or already on the
            # grid (possibly written by another collector, verified and signed), are linked to and never rewritten.
            if content in out.sbom_refs:
                doc_ref: str | None = out.sbom_refs[content]
            elif content in shared.documents or store.sbom_document_exists(content):
                doc_ref = None
            else:
                doc_ref = node["entity"]["ref"]
                out.sbom_refs[content] = doc_ref
                out.nodes.append(node)
            read.append(scope)
            out.sboms += 1
            if source_id != "sbom_cyclonedx":
                out.sboms_not_parsed[f"{decompose.SBOM_FORMATS[source_id]}: this plugin parses only CycloneDX"] += 1
            # One relationship, one edge per batch: the same bytes can be served under two formats, or by two scanners.
            if decompose.OCI_DIGEST.fullmatch(digest) and (content, digest) not in out.describes and (content, digest) not in shared.describes:
                out.describes.add((content, digest))
                edge_ref = f"{ref}:{source_id}:host"
                if doc_ref is not None:
                    out.edges.append(decompose.edge_to_key(edge_ref, "DESCRIBES_HOST__computing_core", doc_ref, "computing_core__host", decompose.host_key(digest)))
                else:
                    out.edges.append(decompose.edge_between_keys(edge_ref, "DESCRIBES_HOST__computing_core", "computing_core__sbom_document", {"content_digest": content}, "computing_core__host", decompose.host_key(digest)))
        return sbom

    def _inventory(self, credential: Credential, digest: str, body: bytes, content: str, out: _Scanner, shared: _Shared, not_read: list[dict[str, str]]) -> tuple[bool, ImageSbom]:
        """Parse a CycloneDX SBOM into the image's inventory with computing_core's parser (req-anchore-sbom-2).

        Returns (whether the parser's rows, its document row included, were staged; the image's parsed SBOM).

        The document is unsigned. It is parsed as source-authenticated only when that outcome's
        three conditions hold (req-computing-core-sbom-source-auth): this client fetched it, with
        the operator's credential, over verified TLS. Over plain http it is parsed only where the run
        configuration asks (``sbom.plaintext_sources``) and the installation allows it
        (``TAP_COMPUTING_CORE_SBOM_PLAINTEXT_SOURCES=allow``), stated to computing_core as a plaintext
        transport; otherwise it is recorded and not parsed, and the reason says which refused (Q97d).
        A document the grid holds as refused is not read. One a signer verified, or another collector
        recorded, is parsed only to learn its packages for the finding joins: nothing of it is staged,
        so a row another collector wrote is never rewritten. One this plugin already staged for this
        host is not staged again.
        """
        none: tuple[bool, ImageSbom] = (False, ImageSbom())
        if not decompose.OCI_DIGEST.fullmatch(digest):
            out.sboms_not_parsed["the image digest is not a plain sha256 digest, so no host can be named"] += 1
            return none
        transport = "tls-verified"
        if credential.plaintext:
            if not credential.settings.sbom_plaintext_sources:
                out.sboms_not_parsed["plain http, and sbom.plaintext_sources is false"] += 1
                not_read.append({"scope": f"sbom-inventory:{digest}", "reason": "the instance is read over plain http and sbom.plaintext_sources is false, so its SBOM is not source-authenticated; it was recorded and not parsed"})
                return none
            if not plaintext_sources_allowed():
                out.sboms_plaintext_refused += 1
                out.sboms_not_parsed[f"plain http, and the installation refuses plaintext SBOM sources ({PLAINTEXT_SOURCES_ENV})"] += 1
                not_read.append({"scope": f"sbom-inventory:{digest}", "reason": f"the instance is read over plain http and sbom.plaintext_sources is true, but this installation refuses plaintext SBOM sources ({PLAINTEXT_SOURCES_ENV}); it was recorded and not parsed"})
                return none
            transport = "plaintext"
        if len(credential.scanner_key) > 512:
            out.sboms_not_parsed["the scanner key is too long to name as the document's source"] += 1
            not_read.append({"scope": f"sbom-inventory:{digest}", "reason": "the scanner key is too long to name as the document's source; the SBOM was recorded and not parsed"})
            return none
        state = store.sbom_document_state(content)
        if state is not None and state["verified"] is False:
            # Not read is never clean: the inventory was deliberately not taken, and the run says so.
            out.sboms_not_parsed["the grid holds the document as refused by a verifier"] += 1
            not_read.append({"scope": f"sbom-inventory:{digest}", "reason": "the grid holds this document as refused by a verifier, so it was not parsed"})
            return none
        # The parser names the host by entity id; a host staged in this batch has none yet. A placeholder
        # derived from the digest stands in, and each edge end that carries it is rewritten to the host's key.
        placeholder = str(uuid.uuid5(uuid.NAMESPACE_URL, f"anchore-image-host:{digest}"))
        try:
            parsed = parse_cyclonedx(body, host_id=placeholder, verification=Verification("source-authenticated", source=credential.scanner_key, transport=transport))
        except (SbomParseError, ValueError, RecursionError) as exc:
            out.sboms_not_parsed[_parse_refusal(exc)] += 1
            not_read.append({"scope": f"sbom-inventory:{digest}", "reason": f"the CycloneDX document was recorded and not parsed ({str(exc)[:200]})"})
            return none
        out.sboms_parsed += 1
        out.sboms_plaintext += transport == "plaintext"
        packages = {
            row.properties["purl"]: (row.properties["ecosystem"], row.properties["distro"], row.properties["name"], row.properties["version"])
            for row in parsed.nodes_of("computing_core__package")
            if isinstance(row.properties.get("purl"), str) and row.properties["purl"]
        }
        systems = {row.properties.get("os_id") for row in parsed.nodes_of("computing_core__operating_system")}
        image_distro = next(iter(systems)).lower() if len(systems) == 1 and next(iter(systems)) else ""
        # This scanner's own row: one it staged before (its key is the source), or one this plugin
        # recorded before it could parse (its note). Another scanner's row, of this plugin or any other, is foreign.
        ours = (
            state is not None
            and state["verified"] is None
            and not state["signer"]
            and (
                state["authenticated_source"] == credential.scanner_key
                # The note names the instance; before anchore-tap#106 it named the address, and a row recorded then
                # from this same address and account is still this plugin's own.
                or (not state["authenticated_source"] and state["verification_note"] in {decompose.unsigned_note(credential.instance_name, credential.account), decompose.unsigned_note(canonical_root(credential.base_url), credential.account)})
            )
        )
        # The same bytes recorded earlier in this batch without being parsed (another scanner read them over
        # plain http): the batch already holds that document row, so this scanner stages nothing over it.
        recorded_in_batch = (content in out.sbom_refs or content in shared.documents) and content not in out.inventory_documents and content not in shared.inventory_documents
        foreign = (state is not None and not ours) or recorded_in_batch
        already = ours and bool(state["authenticated_source"]) and store.sbom_describes_host(content, digest)
        if foreign or already:
            if foreign:
                # Only the packages the grid really holds can count as this image's inventory.
                held = store.packages_on_grid(set(packages.values()))
                packages = {purl: key for purl, key in packages.items() if key in held}
                if state is None or state["verified"] is not True:
                    out.sboms_not_parsed["another scanner or collector holds the document unverified; no inventory was written from it"] += 1
                    not_read.append({"scope": f"sbom-inventory:{digest}", "reason": "another scanner or collector holds this document unverified, so its row was left as it is and no inventory was written from it"})
            return False, ImageSbom(packages, image_distro, content)
        host_key = {"entity_type": "computing_core__host", "key": decompose.host_key(digest)}
        for row in parsed.nodes:
            if row.ref in out.inventory_refs or row.ref in shared.inventory_refs:
                continue
            out.inventory_refs.add(row.ref)
            staged_node = row.as_grift()
            if row.entity_type == "computing_core__sbom_document":
                out.sbom_refs[content] = row.ref
                # The document may not name what it describes; this read does, by the image it was asked for.
                staged_node["node"]["subject_digest"] = staged_node["node"].get("subject_digest") or digest
            out.nodes.append(staged_node)
        for edge in parsed.edges:
            if edge.ref in out.inventory_refs or edge.ref in shared.inventory_refs:
                continue
            out.inventory_refs.add(edge.ref)
            staged = edge.as_grift()
            staged["entity"]["name"] = edge.edge_type
            for end in ("from", "to"):
                # Only the placeholder is this image's host; any other id the parser emitted is left as it is.
                if staged["edge"].get(f"{end}_entity_id") == placeholder:
                    del staged["edge"][f"{end}_entity_id"]
                    staged["edge"][f"{end}_key"] = host_key
            out.edges.append(staged)
        out.describes.add((content, digest))
        out.inventory_documents.add(content)
        out.sboms_staged += 1
        return True, ImageSbom(packages, image_distro, content)

    def _link_packages(self, credential: Credential, out: _Scanner, findings: list[dict[str, Any]], sbom: ImageSbom, ref: str) -> dict[str, tuple[tuple[str, str, str, str], bool]]:
        """Join each finding to its package by the full key (ecosystem, distro, name, version) (req-anchore-sbom-6).

        The key is read from the finding's purl by computing_core's own rule (``package_identity``, Q98): the
        distribution is the purl namespace, else the one distribution the image's parsed SBOM states. The package
        is looked for in the image's parsed SBOM, then anywhere on the grid (George, Q92 D1b), and otherwise
        created from the finding with its key fields only, where ``create.packages_from_findings`` is on (Q92
        D1c). Returns, per finding ref, the key and whether the image's parsed SBOM holds it.
        """
        joined: dict[str, tuple[tuple[str, str, str, str], bool]] = {}
        wanted: dict[str, tuple[str, str, str, str]] = {}
        for node in findings:
            key, why = self._package_key(node["node"], sbom.distro)
            if key is None:
                out.package_joins[why] = out.package_joins.get(why, 0) + 1
                continue
            wanted[node["entity"]["ref"]] = key
        inventory = sbom.keys
        on_grid = store.packages_on_grid({key for key in wanted.values() if key not in inventory and key not in out.packages_created})
        for finding_ref, key in wanted.items():
            if key in inventory:
                how = "in its image's parsed SBOM"
            elif key in on_grid:
                how = "elsewhere on the grid"
            elif key in out.packages_created:
                how = "created from a finding"
            elif credential.settings.create_packages_from_findings:
                package_ref = f"{ref}:p{len(out.packages_created)}"
                out.packages_created[key] = package_ref
                fields = decompose.package_key(key)
                # The envelope name is the package name, as computing_core's parser stages it (GRIFT requires the two to agree).
                out.nodes.append(decompose.typed_node(package_ref, "computing_core__package", key[2], fields, store.default_dimensions("computing_core__package")))
                how = "created from a finding"
            else:
                out.package_joins["not created (create.packages_from_findings is false)"] = out.package_joins.get("not created (create.packages_from_findings is false)", 0) + 1
                continue
            out.package_joins[how] = out.package_joins.get(how, 0) + 1
            out.edges.append(decompose.edge_to_key(f"{finding_ref}:package", "FOUND_IN_PACKAGE__anchore", finding_ref, "computing_core__package", decompose.package_key(key)))
            out.package_links += 1
            joined[finding_ref] = (key, key in inventory)
        return joined

    @staticmethod
    def _package_key(fields: dict[str, Any], distro_fallback: str) -> tuple[tuple[str, str, str, str] | None, str]:
        """The package key a finding names, or None and why not, by computing_core's identity rule."""
        purl = fields.get("purl")
        if not isinstance(purl, str) or purl[:4].lower() != "pkg:":
            return None, "no purl"
        ecosystem = purl[4:].lstrip("/").split("/", 1)[0].split("@", 1)[0].lower()
        if ecosystem not in PACKAGE_PURL_TYPES:
            return None, "not a package type (a library or other component)"
        head = purl.split("?", 1)[0].split("#", 1)[0]
        last = head.rsplit("/", 1)[-1]
        # The purl's own name and version: the purl is the identity both sides share, where Anchore's package_name
        # field may be spelled otherwise (computing_core's parser keys an SBOM component by the same purl name).
        purl_name, _, purl_version = last.partition("@")
        identity = from_purl(purl, ecosystem, unquote(purl_name), distro_fallback)
        if identity.problem:
            return None, "no package identity in its purl"
        version = unquote(purl_version) if purl_version else (fields.get("package_version") or "")
        if not identity.name or not version:
            return None, "no package identity in its purl"
        return (ecosystem, identity.distro, identity.name, version), ""

    def _link_sbom(self, out: _Scanner, findings: list[dict[str, Any]], sbom: ImageSbom) -> None:
        """Join each image finding to the CycloneDX document parsed for its image in this run (req-anchore-sbom-11, Q93 D4).

        Only a document this run parsed: an SBOM recorded without parsing is not the component list a finding
        can be traced to, so it gets no edge.
        """
        if sbom.parsed_content is None:
            return
        for node in findings:
            finding_ref = node["entity"]["ref"]
            out.edges.append(decompose.edge_to_key(f"{finding_ref}:sbom", "FOUND_IN_SBOM__anchore", finding_ref, "computing_core__sbom_document", {"content_digest": sbom.parsed_content}))
            out.sbom_links += 1

    @staticmethod
    def _document(batches: list[tuple[list[dict[str, Any]], list[dict[str, Any]]]], label: str) -> dict[str, Any]:
        """One GRIFT document for one write of the run (an image, the running inventory, or the run record): its batches in the order they are applied.

        Every node leaves through here, whichever function built it, so this is where the instance
        scope is checked (req-anchore-dimensions-2): a node of this plugin's own types must carry
        ``anchore.instance`` equal to its own scanner key, and a node of any other type must not
        have the key at all. A document that breaks either rule is not produced.
        """
        for nodes, _edges in batches:
            for node in nodes:
                entity = node["entity"]
                own = entity["entity_type"].startswith(decompose.OWN_TYPE_PREFIX)
                present = decompose.INSTANCE_DIMENSION in entity.get("dimensions", {})
                if own != present:
                    raise AnchoreCollectorError(f"a {entity['entity_type']} node {'lacks' if own else 'carries'} {decompose.INSTANCE_DIMENSION}; nothing was written")
                scanner_key = node["node"].get("scanner_key")
                if own and (not scanner_key or entity["dimensions"][decompose.INSTANCE_DIMENSION] != scanner_key):
                    raise AnchoreCollectorError(f"a {entity['entity_type']} node's {decompose.INSTANCE_DIMENSION} is not its own scanner key; nothing was written")
        total = len(batches)
        out = []
        for number, (nodes, edges) in enumerate(batches, start=1):
            name = f"Anchore collection: {label}" if total == 1 else f"Anchore collection: {label} ({number} of {total})"
            out.append({
                "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": name, "dimensions": {}},
                "batch_node": {
                    "source": "tap_plugin.anchore.collectors.anchore_collector",
                    "name": name,
                    "description": f"The {label} of one run of the Anchore collector." if total == 1 else f"Part {number} of {total} of the {label} of one run of the Anchore collector.",
                    # The part numbers appear only when one write is split.
                    "description_json": {"format": "tap.anchore.collection-v1", "data": {"write": label} if total == 1 else {"write": label, "part": number, "parts": total}},
                },
                "nodes": nodes,
                "edges": edges,
            })
        document: dict[str, Any] = {"metadata": {}, "_reserved": {}, "batches": out}
        # The header core states for a document this grid writes: format "1", the spine's version and
        # every type's (req-grift-header-versions). Core refuses format "0" (tap#1284).
        document["metadata"] = build_header(document)
        return document


def _contract_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "contract"


__all__ = ["AnchoreCollector", "AnchoreCollectorError"]
