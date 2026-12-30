"""The known-exploited flag and EPSS are read where the instance fills them (anchore-tap#136)."""

import pytest

from tap_plugin.anchore.collectors.anchore_collector import decompose


def fields_of(**entry):
    out = decompose.decompose_image([{"vuln": "CVE-2024-0001", "package": "openssl-1.0", **entry}], "scanner", "sha256:" + "a" * 64, "run", "f")
    # A value the model cannot hold (an nvd_data that is not a list) is dropped by the existing rule; nothing else is.
    assert [d["field"] for d in out.dropped_fields] in ([], ["nvd_data"])
    (node,) = out.nodes
    return node["node"]


def nvd(**values):
    return {"id": "CVE-2024-0001", "source": "nvd@nist.gov", "type": "Primary", **values}


class TestKnownExploited:
    def test_the_entrys_own_flag_is_used_when_it_carries_one(self):
        assert fields_of(is_kev=False, nvd_data=[nvd(is_kev=True)])["is_kev"] is False
        assert fields_of(is_kev=True, nvd_data=[nvd(is_kev=False)])["is_kev"] is True

    def test_it_is_read_from_nvd_data_when_the_entry_carries_none(self):
        assert fields_of(nvd_data=[nvd(is_kev=True)])["is_kev"] is True
        assert fields_of(nvd_data=[nvd(is_kev=False)])["is_kev"] is False

    def test_entries_that_disagree_give_true(self):
        assert fields_of(nvd_data=[nvd(is_kev=False), nvd(is_kev=True), nvd()])["is_kev"] is True

    @pytest.mark.parametrize("nvd_data", [None, [], [nvd()], [nvd(is_kev="yes")], ["text"], {"is_kev": True}])
    def test_no_entry_that_says_is_null_never_false(self, nvd_data):
        assert fields_of(nvd_data=nvd_data)["is_kev"] is None

    def test_nvd_data_is_stored_as_returned_either_way(self):
        entries = [nvd(is_kev=True, epss={"epss": 0.5, "percentile": 0.9})]
        assert fields_of(nvd_data=entries)["nvd_data"] == entries


class TestEpss:
    def test_the_entrys_own_list_is_used_when_it_carries_one(self):
        own = [{"epss": 0.01, "percentile": 0.2}]
        assert fields_of(epss=own, nvd_data=[nvd(epss={"epss": 0.5, "percentile": 0.9})])["epss"] == own
        assert fields_of(epss=[], nvd_data=[nvd(epss={"epss": 0.5, "percentile": 0.9})])["epss"] == []

    def test_it_is_every_nvd_data_entrys_score_in_order_when_the_entry_carries_none(self):
        first, second = {"epss": 0.5, "percentile": 0.9}, {"epss": 0.4, "percentile": 0.8}
        assert fields_of(nvd_data=[nvd(epss=first), nvd(), nvd(epss=second)])["epss"] == [first, second]

    @pytest.mark.parametrize("nvd_data", [None, [], [nvd()], [nvd(epss=0.5)]])
    def test_no_entry_that_carries_one_is_null(self, nvd_data):
        assert fields_of(nvd_data=nvd_data)["epss"] is None
