"""Does Anchore still hold an image its list no longer returns? (req-anchore-withdrawal-3)

The collector asks this of each held image that left the image list, with its own credential, and
withdraws the image's findings only on ``DROPPED_FROM_OBSERVATION``. The verdict is derived by
core's table (``tap_grid.falsifiers.classify``): identity decides, never the HTTP status alone. A
read that answers for another digest, is forbidden, is rate limited or fails is no evidence that
the image is gone.

This falsifier is not registered under ``[falsifiers]``: the reconcile verb has no credential for
the instance, so the collector calls it during its own run and spends its run's budget on it.
"""

import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from tap_grid.falsifiers import (
    UNDETERMINED,
    Candidate,
    Expected,
    Falsifier,
    FalsifyContext,
    Probe,
    Verdict,
    verdict_from_probe,
)

#: The candidate's reason, as the image's findings will carry it once withdrawn.
REASON = "target_not_returned"
ENTITY_TYPE = "anchore__anchore_image"


def probe_of(status: int | None, body: Any) -> Probe:
    """What one ``GET /images/{image_digest}`` said, in core's probe terms.

    ``status`` is None when no response came back. Only 404 says the image is not held. A 200
    is ``found`` only with the digest the record names, so the table can tell the same image
    from another one answered in its place; a 200 that names none answers nothing.
    """
    if status == 404:
        return Probe("not_found", detail="HTTP 404")
    if status == 200:
        digest = body.get("image_digest") if isinstance(body, Mapping) else None
        if isinstance(digest, str) and digest:
            return Probe("found", source_id=digest, detail="HTTP 200")
        return Probe("errored", detail="HTTP 200 with no image_digest")
    if status in (401, 403):
        return Probe("forbidden", detail=f"HTTP {status}")
    if status == 429:
        return Probe("rate_limited", detail="HTTP 429")
    return Probe("errored", detail=f"HTTP {status}" if status is not None else "no response")


def candidate(entity_id: uuid.UUID, digest: str) -> Candidate:
    """A held image that left the image list. The previous run read it, so there is no interval of this run's."""
    return Candidate(entity_id=entity_id, entity_type=ENTITY_TYPE, reason=REASON, surface=0, relation=None, subject=digest, edge_type=None, parent=None, interval_first=None)


class ImageProbe(Falsifier):
    """One read per candidate image, through the callable the collector hands in.

    ``read`` takes a digest and returns the probe; ``expected`` holds, per candidate, the digest
    the grid holds for it. A candidate with no expected digest is not probed.
    """

    def __init__(self, read: Callable[[str], Probe], expected: Mapping[uuid.UUID, Expected]) -> None:
        self.read = read
        self.expected = expected

    def batch_falsify(self, candidates: Sequence[Candidate], context: FalsifyContext) -> list[Verdict]:
        out: list[Verdict] = []
        for item in candidates:
            expected = self.expected.get(item.entity_id)
            if expected is None:
                out.append(Verdict(item.entity_id, UNDETERMINED, reason="scope_unknown", surface=item.surface, note="no digest held for this image"))
                continue
            out.append(verdict_from_probe(item, expected, self.read(expected.source_id)))
        return out
