"""Split one run's rows into several GRIFT batches (req-anchore-limits-7).

Pure: no grid, no request, no Django. A batch is applied whole or not at all, so one very large
batch makes a whole run depend on a single write. Splitting bounds each write. A batch's refs are
local to it, so an edge that would point across batches is rewritten to name its ends by natural
key, which resolves against what an earlier batch already wrote. Node batches therefore come
first and edge batches after. The rows that close something by absence come after both (``plan``,
anchore-tap#105).
"""

from collections.abc import Callable, Mapping
from typing import Any

Row = dict[str, Any]
#: A node's ``{"entity_type": ..., "key": {...}}``, or None when its natural key cannot be stated.
KeyOf = Callable[[Row], Mapping[str, Any] | None]


def _chunks(rows: list[Row], size: int) -> list[list[Row]]:
    return [rows[start : start + size] for start in range(0, len(rows), size)]


def plan(nodes: list[Row], edges: list[Row], max_rows: int, key_of: KeyOf, closes: Callable[[Row], bool]) -> tuple[list[tuple[list[Row], list[Row]]], int, str | None]:
    """(the batches as ``(nodes, edges)`` pairs in the order to apply them, the index of the first closing batch, why it was not split or None).

    One batch when everything fits in ``max_rows``. Otherwise the nodes in batches of ``max_rows``,
    then the edges in batches of ``max_rows`` with every ref replaced by its node's natural key. If
    any ref an edge uses names a node whose key cannot be stated, nothing is split and the reason is
    returned: a run that cannot be split safely is written as it always was.

    One more rule for a write that is split: the rows that close something by absence come last.
    ``closes`` says which nodes those are (a withdrawn finding, a superseded verdict). They are
    batched after every other node and edge, and an edge with an end on one of them follows them.
    So when the batches are applied in order and the first refusal stops the write, a closing row
    lands only after everything the write read has landed. The index is ``len(batches)`` when the
    write holds no closing row or was not split.
    """
    if max_rows <= 0 or len(nodes) + len(edges) <= max_rows:
        return [(nodes, edges)], 1, None
    keys: dict[str, Mapping[str, Any]] = {}
    closing_refs: set[str] = set()
    for node in nodes:
        ref = node.get("entity", {}).get("ref")
        key = key_of(node)
        if isinstance(ref, str) and key is not None:
            keys[ref] = key
        if isinstance(ref, str) and closes(node):
            closing_refs.add(ref)
    first: list[Row] = []
    last: list[Row] = []
    for edge in edges:
        body = dict(edge["edge"])
        after = False
        for end in ("from", "to"):
            ref = body.get(f"{end}_ref")
            if ref is None:
                continue
            if ref not in keys:
                return [(nodes, edges)], 1, f"an edge names a node ({str(ref)[:80]}) whose natural key cannot be stated"
            after = after or ref in closing_refs
            del body[f"{end}_ref"]
            body[f"{end}_key"] = dict(keys[ref])
        (last if after else first).append({**edge, "edge": body})
    read = [node for node in nodes if not closes(node)]
    closing = [node for node in nodes if closes(node)]
    before = [(chunk, []) for chunk in _chunks(read, max_rows)] + [([], chunk) for chunk in _chunks(first, max_rows)]
    return before + [(chunk, []) for chunk in _chunks(closing, max_rows)] + [([], chunk) for chunk in _chunks(last, max_rows)], len(before), None


def carry(nodes: list[Row], edges: list[Row], written: Mapping[str, Mapping[str, Any]]) -> tuple[list[Row], list[str]]:
    """(the edges with every ref to an earlier write's node replaced by its natural key, the refs no write holds).

    A run writes in several documents (req-anchore-limits-9): an edge staged with one document may
    name, by ref, a node an earlier document already wrote. A ref is local to its document, so such
    an end is renamed by that node's natural key, which resolves against the grid. ``written`` maps
    each ref an earlier write landed to its ``{"entity_type", "key"}``. A ref that is in neither this
    document nor ``written`` is returned, sorted, and its edges are left as they were: the document
    cannot be written as it stands, and the caller says so.
    """
    local = {node.get("entity", {}).get("ref") for node in nodes}
    missing: set[str] = set()
    out: list[Row] = []
    for edge in edges:
        body = edge["edge"]
        moved: dict[str, Any] | None = None
        for end in ("from", "to"):
            ref = body.get(f"{end}_ref")
            if ref is None or ref in local:
                continue
            if ref not in written:
                missing.add(str(ref))
                continue
            moved = moved if moved is not None else dict(body)
            del moved[f"{end}_ref"]
            moved[f"{end}_key"] = dict(written[ref])
        out.append(edge if moved is None else {**edge, "edge": moved})
    return out, sorted(missing)
