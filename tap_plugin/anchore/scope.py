"""Collection scope: which images a run reads and which inventory records count as running (req-anchore-scope).

Pure functions over what Anchore returned and what the operator configured. This module imports
no Django and no ``tap_*`` app, makes no request and reads no grid: the collector fetches, this
decides. Everything Anchore-shaped here is taken from the vendor's OpenAPI file (2.20.0) and not
from a recorded response.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

#: A digest that can name an image host: ``sha256:`` and 64 lower-case hex characters.
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

DEFAULT_MAX_AGE_HOURS = 24
MIB = 1024 * 1024
#: The response cap the pure functions' tests assume; a run takes its value from the settings.
DEFAULT_MAX_RESPONSE_MIB = 64
#: The batch size the pure functions' tests assume; a run takes its value from the settings.
DEFAULT_MAX_BATCH_ROWS = 5000
#: How many requests a run has open at once when ``limits.max_concurrent_requests`` is left out
#: (George, 2027-01-01: "default it to 4 at a time"). The one limit with a default.
DEFAULT_MAX_CONCURRENT_REQUESTS = 4


@dataclass(frozen=True)
class Settings:
    """The operator's scope, creation and limit settings, from one run configuration (req-anchore-run-configuration).

    A run builds this only through :meth:`from_data`, which takes every value from the settings; the
    field defaults here are for the pure functions' tests. A list setting that is empty here was
    absent from the settings: the schema refuses an empty list.
    """

    running_only: bool
    aws_account_ids: tuple[str, ...] = ()
    context_prefixes: tuple[str, ...] = ()
    repository_prefixes: tuple[str, ...] = ()
    inventory_max_age_hours: int = DEFAULT_MAX_AGE_HOURS
    create_kubernetes: bool = True
    create_ecs: bool = False
    #: Create a finding's package from the finding where no parsed SBOM or grid row holds it (George, Q92 D1c).
    create_packages_from_findings: bool = True
    #: Parse an SBOM fetched over plain http, where the installation allows it (George, Q97d).
    sbom_plaintext_sources: bool = False
    #: The largest response body read, in bytes (req-anchore-limits-1).
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_MIB * MIB
    #: Minutes a run may keep starting reads, from ``limits.run_time``; None is the stated
    #: ``{"kind": "unlimited"}``, never an absence (req-anchore-limits-3, -5).
    max_run_minutes: int | None = None
    #: The most rows (nodes and edges) one batch of a run holds (req-anchore-limits-7).
    max_batch_rows: int = DEFAULT_MAX_BATCH_ROWS
    #: How many requests a run has open at once while it reads images (req-anchore-limits-10). A run takes it
    #: from the settings, or 4 when they leave it out; 1 here, one at a time, for the pure functions' tests.
    max_concurrent_requests: int = 1
    #: Sent as vendor_only on every vulnerability read (req-anchore-vulnerability-filter); a run takes it
    #: from the settings, where it is required with no default. False here only for the pure functions' tests.
    vendor_only: bool = False

    @classmethod
    def from_data(cls, data: Mapping[str, Any]) -> Settings:
        """Build from a run configuration's validated settings, every one of which is required.

        Only the three scope selectors may be absent: an absent selector selects nothing more, and the
        schema refuses an empty list, so "configured to select nothing" cannot reach this class.
        """
        scope, create, limits = data["scope"], data["create"], data["limits"]
        return cls(
            max_response_bytes=limits["max_response_mib"] * MIB,
            max_run_minutes=run_minutes(limits["run_time"]),
            max_batch_rows=limits["max_batch_rows"],
            # The one limit with a default: 4, by the owner's explicit ruling (George, 2027-01-01).
            max_concurrent_requests=limits.get("max_concurrent_requests", DEFAULT_MAX_CONCURRENT_REQUESTS),
            running_only=scope["running_only"],
            aws_account_ids=tuple(scope.get("aws_account_ids", ())),
            context_prefixes=tuple(scope.get("context_prefixes", ())),
            repository_prefixes=tuple(scope.get("repository_prefixes", ())),
            inventory_max_age_hours=data["inventory_max_age_hours"],
            create_kubernetes=create["kubernetes"],
            create_ecs=create["ecs"],
            # The one setting with a default: on, by the owner's explicit ruling (Q92 D1c, 2026-12-13).
            create_packages_from_findings=create.get("packages_from_findings", True),
            sbom_plaintext_sources=data["sbom"]["plaintext_sources"],
            vendor_only=data["vulnerabilities"]["vendor_only"],
        )

    @property
    def has_running_selector(self) -> bool:
        return bool(self.aws_account_ids or self.context_prefixes)

    def as_recorded(self) -> dict[str, Any]:
        """The settings as the scan run records them (req-anchore-scope-14). No secret is among them."""
        return {
            "scope": {
                "running_only": self.running_only,
                "aws_account_ids": list(self.aws_account_ids),
                "context_prefixes": list(self.context_prefixes),
                "repository_prefixes": list(self.repository_prefixes),
            },
            "inventory_max_age_hours": self.inventory_max_age_hours,
            "create": {"kubernetes": self.create_kubernetes, "ecs": self.create_ecs, "packages_from_findings": self.create_packages_from_findings},
            "sbom": {"plaintext_sources": self.sbom_plaintext_sources},
            "vulnerabilities": {"vendor_only": self.vendor_only},
            "limits": {"max_response_mib": self.max_response_bytes // MIB, "run_time": run_time(self.max_run_minutes), "max_batch_rows": self.max_batch_rows, "max_concurrent_requests": self.max_concurrent_requests},
        }


def run_minutes(choice: Mapping[str, Any]) -> int | None:
    """The minutes ``limits.run_time`` states, or None for its stated ``unlimited`` (req-anchore-limits-5)."""
    if choice["kind"] == "unlimited":
        return None
    if choice["kind"] == "minutes":
        return int(choice["minutes"])
    raise ValueError(f"limits.run_time has an unknown kind: {choice['kind']!r}")


def run_time(minutes: int | None) -> dict[str, Any]:
    """The ``limits.run_time`` choice a minute count (or None, unlimited) is recorded as."""
    return {"kind": "unlimited"} if minutes is None else {"kind": "minutes", "minutes": minutes}


def account_of_arn(arn: Any) -> str | None:
    """The account id in an AWS ARN (its fifth colon-separated field), or None when there is none.

    ``arn:partition:service:region:account-id:resource``. Only a 12-digit account is returned;
    anything else (not a string, too few fields, an empty or malformed account) is None.
    """
    if not isinstance(arn, str):
        return None
    parts = arn.split(":", 5)
    if len(parts) < 6 or parts[0] != "arn":
        return None
    return parts[4] if re.fullmatch(r"[0-9]{12}", parts[4]) else None


def parse_time(value: Any) -> datetime | None:
    """An RFC 3339 timestamp as an aware datetime, or None when it is absent or not one."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00") if value.endswith("Z") else value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def is_fresh(last_seen: Any, now: datetime, max_age_hours: int) -> bool:
    """Whether a record was seen recently enough to count as running (req-anchore-scope-4).

    Anchore keeps a record for up to 120 days after its agent last reported it, so presence is
    not evidence of running. No ``last_seen``, or one that cannot be read, is not fresh. The
    window is applied on both sides of ``now``: a ``last_seen`` a little ahead of ours is a clock
    that runs fast and is fresh, but one further ahead than the window is not evidence of
    anything, and would otherwise count as running for as long as its date stays in the future.
    """
    seen = parse_time(last_seen)
    return seen is not None and abs(now - seen) <= timedelta(hours=max_age_hours)


def _starts_with_any(value: Any, prefixes: Iterable[str]) -> bool:
    return isinstance(value, str) and any(value.startswith(prefix) for prefix in prefixes)


def passes_reference(reference: Any, prefixes: Iterable[str]) -> bool:
    """Whether an inventory record's image reference passes the repository filter (req-anchore-scope-8).

    True when no prefix is set, or when the reference (``registry/repo:tag``, as Anchore reports
    it in ``image_tag``) begins with a listed prefix, compared as written. A record with no
    reference passes no prefix: what cannot be shown to be in scope is not written.
    """
    prefixes = tuple(prefixes)
    return not prefixes or _starts_with_any(reference, prefixes)


def _digest(value: Any) -> str | None:
    return value if isinstance(value, str) and DIGEST.fullmatch(value) else None


@dataclass
class Running:
    """What a run's running selection came to."""

    #: The selected inventory items, each ``{inventory_type, context, image_digest, ...}`` as returned.
    items: list[Mapping[str, Any]] = field(default_factory=list)
    #: The in-scope ECS container records, as returned, for linking and creation.
    ecs_containers: list[Mapping[str, Any]] = field(default_factory=list)
    #: Inventory items older than the window, or with no readable ``last_seen``.
    stale: int = 0
    #: Records with no digest that can name an image host.
    no_digest: int = 0
    #: ECS containers with no inventory item for their context and digest, so no ``last_seen``.
    ecs_without_inventory: int = 0
    #: Running records whose image reference is outside ``repository_prefixes``; not written.
    out_of_repository: int = 0

    @property
    def digests(self) -> set[str]:
        return {item["image_digest"] for item in self.items}


def select_running(
    inventory: Iterable[Mapping[str, Any]],
    ecs_containers: Iterable[Mapping[str, Any]],
    settings: Settings,
    now: datetime,
) -> Running:
    """The inventory records that count as running and are in scope (req-anchore-scope-4 to -7).

    ``context_prefixes`` and ``aws_account_ids`` are a union; with neither set every running
    record is selected. An ECS container has no ``last_seen`` of its own and takes the one of the
    inventory item with its context and digest. ``repository_prefixes`` then narrows both: a
    running record whose image reference is outside them is not selected, so nothing is written
    for it.
    """
    out = Running()
    fresh: dict[tuple[Any, str], Mapping[str, Any]] = {}
    selected: dict[tuple[Any, Any, str], Mapping[str, Any]] = {}
    for item in inventory:
        digest = _digest(item.get("image_digest"))
        if digest is None:
            out.no_digest += 1
            continue
        if not is_fresh(item.get("last_seen"), now, settings.inventory_max_age_hours):
            out.stale += 1
            continue
        fresh[(item.get("context"), digest)] = item
        if not passes_reference(item.get("image_tag"), settings.repository_prefixes):
            out.out_of_repository += 1
            continue
        if not settings.has_running_selector or _starts_with_any(item.get("context"), settings.context_prefixes):
            selected[(item.get("inventory_type"), item.get("context"), digest)] = item
    for container in ecs_containers:
        digest = _digest(container.get("image_digest"))
        if digest is None:
            out.no_digest += 1
            continue
        item = fresh.get((container.get("context"), digest))
        if item is None:
            out.ecs_without_inventory += 1
            continue
        if not passes_reference(container.get("image_tag"), settings.repository_prefixes):
            out.out_of_repository += 1
            continue
        in_scope = (
            not settings.has_running_selector
            or _starts_with_any(container.get("context"), settings.context_prefixes)
            or account_of_arn(container.get("arn")) in settings.aws_account_ids
        )
        if in_scope:
            out.ecs_containers.append(container)
            selected[(item.get("inventory_type"), item.get("context"), digest)] = item
    out.items = list(selected.values())
    return out


def passes_repository(image: Mapping[str, Any], prefixes: Iterable[str]) -> bool:
    """Whether an image record passes the repository filter (req-anchore-scope-8).

    True when no prefix is set, or when the registry, a slash, and the repo of at least one of the
    image's tags begin with a listed prefix, compared as written.
    """
    prefixes = tuple(prefixes)
    if not prefixes:
        return True
    details = image.get("image_detail")
    if not isinstance(details, list):
        return False
    for detail in details:
        if not isinstance(detail, Mapping):
            continue
        registry, repo = detail.get("registry"), detail.get("repo")
        if isinstance(registry, str) and isinstance(repo, str) and _starts_with_any(f"{registry}/{repo}", prefixes):
            return True
    return False


@dataclass
class ImagesToRead:
    """Which listed images a run reads, and the counts the scan run records (req-anchore-scope-14)."""

    digests: list[str] = field(default_factory=list)
    images_listed: int = 0
    images_selected: int = 0
    images_out_of_scope: int = 0
    #: Selected running digests Anchore's image list does not hold, as an image or as a parent (req-anchore-scope-11).
    not_in_anchore: list[str] = field(default_factory=list)
    #: Running digest -> the listed image digests this run reads for it (req-anchore-scope-16): itself
    #: when Anchore lists it as an image, else every image whose ``parent_digest`` it is, else none.
    analyzed_for: dict[str, list[str]] = field(default_factory=dict)


def images_by_parent(listed: Mapping[str, Mapping[str, Any]]) -> dict[str, list[str]]:
    """Parent digest -> the listed images that name it as ``parent_digest``, in list order.

    A runtime reports the digest a workload was started from, which for a multi-platform image is
    the index (manifest list). Anchore analyzes one platform's image under its own digest and
    keeps the index digest as ``parent_digest``. An image that is its own parent is not a child.
    """
    out: dict[str, list[str]] = {}
    for digest, image in listed.items():
        parent = _digest(image.get("parent_digest"))
        if parent is not None and parent != digest:
            out.setdefault(parent, []).append(digest)
    return out


def images_to_read(
    listed: Mapping[str, Mapping[str, Any]],
    running_digests: Iterable[str] | None,
    settings: Settings,
) -> ImagesToRead:
    """Combine the running selection with the repository filter (req-anchore-scope-3).

    ``listed`` is Anchore's image list by digest, one record per digest, in list order; the
    digests are returned in that order. ``running_digests`` is None when the running selection
    could not be read: with ``running_only`` that selects nothing (req-anchore-scope-9), never
    everything.

    A running digest matches a listed image by ``image_digest`` or, failing that, by
    ``parent_digest`` (req-anchore-scope-16). Where one running digest is the parent of several
    listed images (one per platform), all of them are read: none is picked over the others.
    """
    out = ImagesToRead()
    by_digest = listed
    out.images_listed = len(by_digest)
    by_parent = images_by_parent(by_digest)
    wanted = set(running_digests or ())
    stand_ins = {digest: [digest] if digest in by_digest else list(by_parent.get(digest, ())) for digest in wanted}
    if settings.running_only:
        out.not_in_anchore = sorted(digest for digest, found in stand_ins.items() if not found)
        reading = {image for found in stand_ins.values() for image in found}
        candidates = [digest for digest in by_digest if digest in reading]
    else:
        candidates = list(by_digest)
    out.digests = [digest for digest in candidates if passes_repository(by_digest[digest], settings.repository_prefixes)]
    selected = set(out.digests)
    out.analyzed_for = {digest: [image for image in found if image in selected] for digest, found in stand_ins.items()}
    out.images_selected = len(out.digests)
    out.images_out_of_scope = out.images_listed - out.images_selected
    return out


#: An ECS ARN. The partition is ``aws`` or ``aws-<words>`` and the region is words then a number
#: (``us-gov-west-1``). The resource path is one or more names separated by single slashes; ECS
#: names and ids are letters, digits, hyphens and underscores, at most 255 of them, so an empty
#: segment, a longer one or any other character is not an ECS ARN.
_ECS_ARN = re.compile(
    r"^arn:(aws(?:-[a-z]+)*):ecs:([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}):([0-9]{12}):(container|task|service|cluster)/([A-Za-z0-9_-]{1,255}(?:/[A-Za-z0-9_-]{1,255})*)$"
)
#: The longest ARN the provider's types hold; a longer one is rejected here, not at import.
ECS_ARN_MAX = 512


@dataclass(frozen=True)
class EcsArn:
    """An ECS ARN taken apart: ``arn:<partition>:ecs:<region>:<account>:<kind>/<path>``."""

    partition: str
    region: str
    account: str
    kind: str
    path: str

    @property
    def last(self) -> str:
        """The last path segment: a cluster's or service's name, a task's or container's id."""
        return self.path.rsplit("/", 1)[-1]

    def same_place(self, other: EcsArn) -> bool:
        return (self.partition, self.region, self.account) == (other.partition, other.region, other.account)


def parse_ecs_arn(arn: Any, kind: str) -> EcsArn | None:
    """The parts of a well-formed ECS ARN of this resource kind, else None (req-anchore-shared-12)."""
    match = _ECS_ARN.fullmatch(arn) if isinstance(arn, str) and len(arn) <= ECS_ARN_MAX else None
    if match is None or match.group(4) != kind:
        return None
    return EcsArn(match.group(1), match.group(2), match.group(3), kind, match.group(5))


def _flat_tags(value: Any) -> dict[str, str] | None:
    """A tag map as aws_core holds one, string keys to string values, or None when it is not one."""
    if isinstance(value, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        return dict(value)
    return None


@dataclass
class EcsPlan:
    """The ECS nodes a run may create and the edges between them, by ARN (req-anchore-shared, rules 6 to 9).

    Nothing here says a node is absent from the grid: the collector asks that and creates only
    what is. Each node maps its ARN to the fields Anchore reported for it.
    """

    containers: dict[str, dict[str, Any]] = field(default_factory=dict)
    tasks: dict[str, dict[str, Any]] = field(default_factory=dict)
    services: dict[str, dict[str, Any]] = field(default_factory=dict)
    clusters: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: (edge kind, from ARN, to ARN): ``RUNS_CONTAINER``, ``RUNS_TASK`` or ``RUNS_SERVICE``.
    edges: list[tuple[str, str, str]] = field(default_factory=list)
    #: Selected containers whose own ARN, or an ancestor's, failed a check; nothing is created for them.
    rejected: int = 0


def plan_ecs_creation(
    containers: Iterable[Mapping[str, Any]],
    tasks: Iterable[Mapping[str, Any]],
    services: Iterable[Mapping[str, Any]],
    settings: Settings,
) -> EcsPlan:
    """What ``create.ecs`` may create: the selected containers and the ancestors each leads to by ARN.

    A container is taken only when its ARN is a well-formed ECS container ARN, its account is a
    listed one where ``aws_account_ids`` is set, and its task, and that task's service and
    cluster, are well-formed ECS ARNs in the same partition, region and account. One that fails
    creates nothing, neither it nor its ancestors. A task or service no selected container leads
    to is never in the plan, whatever the lists hold.
    """
    plan = EcsPlan()
    task_records = {t.get("arn"): t for t in tasks if isinstance(t.get("arn"), str)}
    service_records = {s.get("arn"): s for s in services if isinstance(s.get("arn"), str)}
    edges: set[tuple[str, str, str]] = set()
    for container in containers:
        arn = parse_ecs_arn(container.get("arn"), "container")
        task = parse_ecs_arn(container.get("task_arn"), "task")
        if arn is None or task is None or not arn.same_place(task):
            plan.rejected += 1
            continue
        if settings.aws_account_ids and arn.account not in settings.aws_account_ids:
            plan.rejected += 1
            continue
        task_arn = container["task_arn"]
        record = task_records.get(task_arn, {})
        # An empty service or cluster ARN is "none reported"; a present one must be well formed and consistent.
        service_arn, cluster_arn = record.get("service_arn") or None, record.get("cluster_arn") or None
        service = parse_ecs_arn(service_arn, "service") if service_arn else None
        service_record = service_records.get(service_arn, {}) if service_arn else {}
        service_cluster = service_record.get("cluster_arn") or None
        if cluster_arn and service_cluster and cluster_arn != service_cluster:
            # The task and its service name different clusters: Anchore's own records disagree
            # about the ancestry, so there is no chain to create.
            plan.rejected += 1
            continue
        cluster_arn = cluster_arn or service_cluster
        cluster = parse_ecs_arn(cluster_arn, "cluster") if cluster_arn else None
        if (service_arn and (service is None or not arn.same_place(service))) or (cluster_arn and (cluster is None or not arn.same_place(cluster))):
            plan.rejected += 1
            continue
        plan.containers[container["arn"]] = {"image": container.get("image_tag"), "image_digest": container.get("image_digest")}
        plan.tasks[task_arn] = {
            "cluster_arn": cluster_arn,
            "task_definition_arn": record.get("task_definition_arn") or None,
            "tags": _flat_tags(record.get("tags")),
        }
        edges.add(("RUNS_CONTAINER", task_arn, container["arn"]))
        if service_arn:
            plan.services[service_arn] = {"tags": _flat_tags(service_record.get("tags"))}
            edges.add(("RUNS_TASK", service_arn, task_arn))
        if cluster_arn:
            plan.clusters[cluster_arn] = {}
            edges.add(("RUNS_TASK", cluster_arn, task_arn))
            if service_arn:
                edges.add(("RUNS_SERVICE", cluster_arn, service_arn))
    plan.edges = sorted(edges)
    return plan
