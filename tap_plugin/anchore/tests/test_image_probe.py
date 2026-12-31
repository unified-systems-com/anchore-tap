"""The image probe's verdicts (req-anchore-withdrawal-3): the four cases every falsifier ships, and what each answer of the read is taken as."""

import uuid

import pytest
from tap_plugin.anchore.reconcile.image import ImageProbe, candidate, probe_of

from tap_grid.falsifier_testing import (
    CASE_DROPPED,
    CASE_FORBIDDEN,
    CASE_PRESENT,
    CASE_REIDENTIFIED,
    run_four_cases,
)
from tap_grid.falsifiers import UNDETERMINED, Expected, FalsifyContext

HELD = {case: (uuid.uuid4(), "sha256:" + f"{index:02x}" * 32) for index, case in enumerate((CASE_PRESENT, CASE_DROPPED, CASE_FORBIDDEN, CASE_REIDENTIFIED), start=1)}
ANOTHER = "sha256:" + "ff" * 32
CONTEXT = FalsifyContext(batch_id="run", statement=None)


def answers() -> dict[str, tuple[int | None, object]]:
    """What the instance says for each held digest: status and body of GET /images/{image_digest}."""
    return {
        HELD[CASE_PRESENT][1]: (200, {"image_digest": HELD[CASE_PRESENT][1]}),
        HELD[CASE_DROPPED][1]: (404, None),
        HELD[CASE_FORBIDDEN][1]: (403, None),
        HELD[CASE_REIDENTIFIED][1]: (200, {"image_digest": ANOTHER}),
    }


def prober(asked: list[str] | None = None) -> ImageProbe:
    table = answers()

    def read(digest: str):
        if asked is not None:
            asked.append(digest)
        return probe_of(*table[digest])

    return ImageProbe(read, {entity_id: Expected(source_id=digest) for entity_id, digest in HELD.values()})


class TestTheFourCases:
    @pytest.mark.spec("req-anchore-withdrawal-3")
    def test_present_dropped_forbidden_and_reidentified(self):
        asked: list[str] = []
        verdicts = run_four_cases(prober(asked), {case: candidate(*held) for case, held in HELD.items()}, CONTEXT)
        assert sorted(asked) == sorted(digest for _, digest in HELD.values())
        assert verdicts[CASE_DROPPED].probe["detail"] == "HTTP 404"

    def test_an_image_with_no_digest_held_is_not_probed(self):
        asked: list[str] = []
        (verdict,) = prober(asked).batch_falsify([candidate(uuid.uuid4(), ANOTHER)], CONTEXT)
        assert (verdict.verdict, verdict.reason) == (UNDETERMINED, "scope_unknown") and asked == []


class TestWhatAnAnswerIsTakenAs:
    @pytest.mark.spec("req-anchore-withdrawal-3")
    @pytest.mark.parametrize(
        ("status", "body", "expected"),
        [
            (404, None, "not_found"),
            (200, {"image_digest": ANOTHER}, "found"),
            (200, {}, "errored"),
            (200, {"image_digest": ""}, "errored"),
            (200, [], "errored"),
            (401, None, "forbidden"),
            (403, None, "forbidden"),
            (429, None, "rate_limited"),
            (500, None, "errored"),
            (410, None, "errored"),
            (None, None, "errored"),
        ],
    )
    def test_only_a_404_says_the_image_is_not_held(self, status, body, expected):
        assert probe_of(status, body).status == expected
