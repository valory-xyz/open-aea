# -*- coding: utf-8 -*-
# ------------------------------------------------------------------------------
#
#   Copyright 2024-2026 Valory AG
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
#
# ------------------------------------------------------------------------------

"""Tests for the Chainlist RPC enrichment module."""

import json
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterator, Optional
from unittest.mock import MagicMock, patch

import pytest
from aea_ledger_ethereum.chainlist import (
    CACHE_TTL,
    CHAINLIST_URL,
    ChainlistRPC,
    MAX_CHAINLIST_CANDIDATES,
    RPCNode,
    _SharedList,
    _filter_candidates,
    _is_template_url,
    _normalize_url,
    _rank_and_select,
    enrich_rpc_urls,
    probe_rpc,
)

URLOPEN = "aea_ledger_ethereum.chainlist.urllib.request.urlopen"
CHAIN_ID = 100
RPC_URL = "https://rpc.example.com"
RPC_LIST = [{"chainId": CHAIN_ID, "name": "Test", "rpc": [{"url": RPC_URL}]}]


def _response(body: Any) -> MagicMock:
    """Build a urlopen response carrying *body* as JSON."""
    response = MagicMock()
    response.read.return_value = json.dumps(body).encode()
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


class FakeNetwork:
    """Answers urlopen for Chainlist and for JSON-RPC endpoints."""

    def __init__(self, rpc_list: Any = None, **results: Any) -> None:
        """Set the Chainlist reply (None: unreachable) and result per method."""
        self.rpc_list = rpc_list
        self.results: Dict[str, Any] = {
            "eth_chainId": hex(CHAIN_ID),
            "eth_blockNumber": "0x1A4B5C",
            **results,
        }
        self.downloads = 0

    def __call__(self, request: Any, timeout: Optional[float] = None) -> MagicMock:
        """Answer one request."""
        if request.full_url == CHAINLIST_URL:
            self.downloads += 1
            if self.rpc_list is None:
                raise OSError("unreachable")
            return _response(self.rpc_list)
        result = self.results[json.loads(request.data)["method"]]
        if isinstance(result, Exception):
            raise result
        return _response({"jsonrpc": "2.0", "id": 1, "result": result})


@pytest.fixture(autouse=True)
def fresh_shared_list() -> Iterator[None]:
    """Give each test its own in-memory list."""
    with patch("aea_ledger_ethereum.chainlist._shared_list", _SharedList()):
        yield


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------


class TestNormalizeUrl:
    """Tests for _normalize_url."""

    def test_strips_trailing_slash(self) -> None:
        """Trailing slash is stripped."""
        assert _normalize_url("https://rpc.example.com/") == "https://rpc.example.com"

    def test_lowercases(self) -> None:
        """URL is lowercased."""
        assert _normalize_url("https://RPC.Example.COM") == "https://rpc.example.com"

    def test_no_change_needed(self) -> None:
        """Already-normalized URL is unchanged."""
        assert _normalize_url("https://rpc.example.com") == "https://rpc.example.com"


class TestIsTemplateUrl:
    """Tests for _is_template_url."""

    def test_dollar_brace(self) -> None:
        """Dollar-brace template is detected."""
        assert _is_template_url("https://rpc.example.com/${API_KEY}") is True

    def test_plain_brace(self) -> None:
        """Plain-brace template is detected."""
        assert _is_template_url("https://rpc.example.com/{key}") is True

    def test_no_template(self) -> None:
        """Plain URL is not a template."""
        assert _is_template_url("https://rpc.example.com") is False


# ---------------------------------------------------------------------------
# probe_rpc
# ---------------------------------------------------------------------------


class TestProbeRpc:
    """Tests for probe_rpc."""

    @patch("aea_ledger_ethereum.chainlist.time.monotonic", side_effect=[0.5, 1.0, 1.5])
    def test_probe_accepts_matching_chain(self, _mono: MagicMock) -> None:
        """An RPC on the requested chain returns (url, latency, block)."""
        with patch(URLOPEN, side_effect=FakeNetwork()):
            assert probe_rpc(RPC_URL, CHAIN_ID) == (RPC_URL, 500.0, 0x1A4B5C)

    def test_probe_rejects_other_chain(self) -> None:
        """An RPC on another chain is left out."""
        with patch(URLOPEN, side_effect=FakeNetwork(eth_chainId="0x1")):
            assert probe_rpc(RPC_URL, CHAIN_ID) is None

    @pytest.mark.parametrize(
        "chain_id", [None, "", "gnosis", CHAIN_ID, {}, TimeoutError("timed out")]
    )
    def test_probe_rejects_unreadable_chain_id(self, chain_id: Any) -> None:
        """A missing, malformed or failed chain ID leaves the RPC out."""
        with patch(URLOPEN, side_effect=FakeNetwork(eth_chainId=chain_id)):
            assert probe_rpc(RPC_URL, CHAIN_ID) is None

    @pytest.mark.parametrize("block", [None, "0x0", TimeoutError("timed out")])
    def test_probe_rejects_unreadable_block(self, block: Any) -> None:
        """A missing, zero or failed block number leaves the RPC out."""
        with patch(URLOPEN, side_effect=FakeNetwork(eth_blockNumber=block)):
            assert probe_rpc(RPC_URL, CHAIN_ID) is None

    @patch("aea_ledger_ethereum.chainlist.time.monotonic", side_effect=[0.0, 5.0])
    def test_probe_requests_share_the_timeout(self, _mono: MagicMock) -> None:
        """No block request is sent once the chain ID used up the timeout."""
        with patch(URLOPEN, side_effect=FakeNetwork()) as urlopen:
            assert probe_rpc(RPC_URL, CHAIN_ID, timeout=5.0) is None
        assert urlopen.call_count == 1


# ---------------------------------------------------------------------------
# RPCNode
# ---------------------------------------------------------------------------


class TestRPCNode:
    """Tests for RPCNode dataclass."""

    def test_tracking_limited(self) -> None:
        """Tracking 'limited' is flagged."""
        node = RPCNode(url="https://x.com", is_working=True, tracking="limited")
        assert node.is_tracking is True

    def test_tracking_yes(self) -> None:
        """Tracking 'yes' is flagged."""
        node = RPCNode(url="https://x.com", is_working=True, tracking="yes")
        assert node.is_tracking is True

    def test_tracking_none(self) -> None:
        """Tracking 'none' is not flagged."""
        node = RPCNode(url="https://x.com", is_working=True, tracking="none")
        assert node.is_tracking is False

    def test_tracking_default(self) -> None:
        """Default tracking (None) is not flagged."""
        node = RPCNode(url="https://x.com", is_working=True)
        assert node.is_tracking is False


# ---------------------------------------------------------------------------
# _filter_candidates
# ---------------------------------------------------------------------------


class TestFilterCandidates:
    """Tests for _filter_candidates."""

    def test_filters_non_https(self) -> None:
        """Non-HTTPS URLs are filtered out."""
        nodes = [
            RPCNode(url="http://insecure.com", is_working=True),
            RPCNode(url="wss://ws.com", is_working=True),
            RPCNode(url="https://good.com", is_working=True),
        ]
        result = _filter_candidates(nodes, set())
        assert result == ["https://good.com"]

    def test_filters_templates(self) -> None:
        """Template URLs are filtered out."""
        nodes = [
            RPCNode(url="https://rpc.com/${API_KEY}", is_working=True),
            RPCNode(url="https://good.com", is_working=True),
        ]
        result = _filter_candidates(nodes, set())
        assert result == ["https://good.com"]

    def test_deduplicates_existing(self) -> None:
        """Existing URLs are deduplicated."""
        nodes = [
            RPCNode(url="https://already.com", is_working=True),
            RPCNode(url="https://new.com", is_working=True),
        ]
        existing = {"https://already.com"}
        result = _filter_candidates(nodes, existing)
        assert result == ["https://new.com"]

    def test_max_candidates_limit(self) -> None:
        """Candidate list is capped at MAX_CHAINLIST_CANDIDATES."""
        nodes = [
            RPCNode(url=f"https://rpc{i}.com", is_working=True)
            for i in range(MAX_CHAINLIST_CANDIDATES + 10)
        ]
        result = _filter_candidates(nodes, set())
        assert len(result) == MAX_CHAINLIST_CANDIDATES


# ---------------------------------------------------------------------------
# _rank_and_select
# ---------------------------------------------------------------------------


class TestRankAndSelect:
    """Tests for _rank_and_select."""

    def test_sorts_by_latency(self) -> None:
        """Results are sorted by latency (fastest first)."""
        results = [
            ("https://slow.com", 200.0, 1000),
            ("https://fast.com", 10.0, 1000),
            ("https://med.com", 80.0, 1000),
        ]
        selected = _rank_and_select(results, [], chain_id=100, max_results=3)
        assert selected == ["https://fast.com", "https://med.com", "https://slow.com"]

    def test_filters_stale(self) -> None:
        """Stale RPCs lagging behind median block are filtered out."""
        results = [
            ("https://fresh.com", 50.0, 1000),
            ("https://stale.com", 30.0, 900),  # 100 blocks behind
            ("https://ok.com", 60.0, 999),
        ]
        selected = _rank_and_select(results, [], chain_id=100, max_results=5)
        assert selected == ["https://fresh.com", "https://ok.com"]

    def test_respects_max_results(self) -> None:
        """Output is capped at max_results."""
        results = [(f"https://rpc{i}.com", float(i), 1000) for i in range(10)]
        selected = _rank_and_select(results, [], chain_id=100, max_results=3)
        assert len(selected) == 3


# ---------------------------------------------------------------------------
# ChainlistRPC
# ---------------------------------------------------------------------------


class TestChainlistRPC:
    """Tests for ChainlistRPC."""

    def test_get_rpcs_parses_nodes(self) -> None:
        """get_rpcs parses RPC entries into RPCNode objects."""
        with patch.object(ChainlistRPC, "fetch_data"):
            cl = ChainlistRPC()
            cl._data = [
                {
                    "chainId": 100,
                    "rpc": [
                        {"url": "https://rpc1.example.com", "tracking": "none"},
                        {"url": "https://rpc2.example.com", "tracking": "yes"},
                    ],
                }
            ]
            result = cl.get_rpcs(100)
            assert len(result) == 2
            assert result[0].url == "https://rpc1.example.com"
            assert result[1].tracking == "yes"

    def test_get_rpcs_chain_not_found(self) -> None:
        """Unknown chain_id returns empty list."""
        with patch.object(ChainlistRPC, "fetch_data"):
            cl = ChainlistRPC()
            cl._data = [{"chainId": 1, "rpc": []}]
            assert cl.get_rpcs(999) == []

    @patch.object(ChainlistRPC, "get_rpcs")
    @patch("aea_ledger_ethereum.chainlist.probe_rpc")
    def test_get_validated_rpcs_full_pipeline(
        self, mock_probe: MagicMock, mock_get_rpcs: MagicMock
    ) -> None:
        """Full pipeline: filter → probe → rank → select."""
        mock_get_rpcs.return_value = [
            RPCNode(url="https://rpc.com/${API_KEY}", is_working=True),  # filtered
            RPCNode(url="https://good1.com", is_working=True),
            RPCNode(url="https://good2.com", is_working=True),
        ]
        mock_probe.side_effect = [
            ("https://good1.com", 100.0, 1000),
            ("https://good2.com", 50.0, 1000),
        ]

        cl = ChainlistRPC()
        result = cl.get_validated_rpcs(100, existing_rpcs=[])
        assert result == ["https://good2.com", "https://good1.com"]

    @patch.object(ChainlistRPC, "get_rpcs")
    def test_returns_empty_on_no_rpcs(self, mock_get_rpcs: MagicMock) -> None:
        """Returns empty when no RPCs exist for chain."""
        mock_get_rpcs.return_value = []
        cl = ChainlistRPC()
        assert cl.get_validated_rpcs(100, existing_rpcs=[]) == []

    @patch.object(ChainlistRPC, "get_rpcs")
    @patch("aea_ledger_ethereum.chainlist.probe_rpc")
    def test_returns_empty_when_all_probes_fail(
        self, mock_probe: MagicMock, mock_get_rpcs: MagicMock
    ) -> None:
        """Returns empty when all probes fail."""
        mock_get_rpcs.return_value = [
            RPCNode(url="https://dead.com", is_working=True),
        ]
        mock_probe.return_value = None
        cl = ChainlistRPC()
        assert cl.get_validated_rpcs(100, existing_rpcs=[]) == []


# ---------------------------------------------------------------------------
# Fetch data and caching
# ---------------------------------------------------------------------------


class TestFetchData:
    """Tests for the in-memory list."""

    def test_list_file_is_ignored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A list file in the temp folder is neither read nor changed."""
        monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
        list_file = tmp_path / "aea_chainlist_cache" / "rpcs.json"
        list_file.parent.mkdir()
        list_file.write_text('[{"chainId": 100, "rpc": []}]')

        with patch(URLOPEN, side_effect=FakeNetwork(RPC_LIST)):
            assert [n.url for n in ChainlistRPC().get_rpcs(CHAIN_ID)] == [RPC_URL]

        assert list_file.read_text() == '[{"chainId": 100, "rpc": []}]'
        assert list(tmp_path.rglob("*.*")) == [list_file]

    def test_list_reused_within_ttl(self) -> None:
        """A second provider within 24 hours downloads nothing."""
        network = FakeNetwork(RPC_LIST)
        with patch(URLOPEN, side_effect=network):
            ChainlistRPC().fetch_data()
            assert ChainlistRPC().get_rpcs(CHAIN_ID)
        assert network.downloads == 1

    def test_force_refresh_downloads_again(self) -> None:
        """A forced refresh downloads even when the list is recent."""
        network = FakeNetwork(RPC_LIST)
        with patch(URLOPEN, side_effect=network):
            ChainlistRPC().fetch_data()
            ChainlistRPC().fetch_data(force_refresh=True)
        assert network.downloads == 2

    def test_list_refreshed_after_ttl(self) -> None:
        """A list older than 24 hours is downloaded again."""
        network = FakeNetwork([{"chainId": CHAIN_ID, "rpc": []}])
        with patch(URLOPEN, side_effect=network), patch(
            "aea_ledger_ethereum.chainlist.time.time", return_value=1.0
        ) as clock:
            ChainlistRPC().fetch_data()
            network.rpc_list = RPC_LIST
            clock.return_value += CACHE_TTL
            assert ChainlistRPC().get_rpcs(CHAIN_ID)
        assert network.downloads == 2

    @pytest.mark.parametrize("reply", [None, [], {"error": "rate limited"}])
    def test_refresh_failure_keeps_list_in_memory(self, reply: Any) -> None:
        """After a failed refresh the older list is used, and still probed."""
        network = FakeNetwork(RPC_LIST)
        with patch(URLOPEN, side_effect=network), patch(
            "aea_ledger_ethereum.chainlist.time.time", return_value=1.0
        ) as clock:
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == [RPC_URL]
            network.rpc_list = reply
            clock.return_value += CACHE_TTL
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == [RPC_URL]
            network.results["eth_chainId"] = "0x1"
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == []
        assert network.downloads == 3

    @pytest.mark.parametrize("rpc_list", [RPC_LIST, None])
    def test_list_concurrent_access(self, rpc_list: Any) -> None:
        """Two threads asking at once share one download and its result."""
        network = FakeNetwork(rpc_list)
        shared = _SharedList()
        is_downloading = threading.Event()
        is_second_waiting = threading.Event()

        class SignallingLock:
            """A lock that tells when a second thread starts waiting."""

            def __init__(self) -> None:
                self._lock = threading.Lock()

            def __enter__(self) -> None:
                if is_downloading.is_set():
                    is_second_waiting.set()
                self._lock.acquire()

            def __exit__(self, *_: Any) -> None:
                self._lock.release()

        def slow_network(request: Any, timeout: Optional[float] = None) -> MagicMock:
            is_downloading.set()
            assert is_second_waiting.wait(timeout=10)
            return network(request, timeout)

        with patch(URLOPEN, side_effect=slow_network), patch.object(
            shared, "_lock", SignallingLock()
        ), ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(shared.get)
            assert is_downloading.wait(timeout=10)
            second = pool.submit(shared.get)
            assert first.result() == second.result() == (rpc_list or [])
        assert network.downloads == 1


# ---------------------------------------------------------------------------
# enrich_rpc_urls (main entry point)
# ---------------------------------------------------------------------------


class TestEnrichRpcUrls:
    """Tests for enrich_rpc_urls."""

    def test_no_chain_id_returns_unchanged(self) -> None:
        """No chain_id returns URLs unchanged."""
        urls = ["https://rpc1.com"]
        assert enrich_rpc_urls(urls) is urls

    def test_already_at_max_returns_unchanged(self) -> None:
        """Already at max RPCs returns URLs unchanged."""
        urls = [f"https://rpc{i}.com" for i in range(20)]
        assert enrich_rpc_urls(urls, chain_id=100) is urls

    @patch("aea_ledger_ethereum.chainlist.ChainlistRPC")
    def test_enriches_with_chainlist_rpcs(self, mock_cl_cls: MagicMock) -> None:
        """Chainlist RPCs are appended to the original list."""
        mock_cl = mock_cl_cls.return_value
        mock_cl.get_validated_rpcs.return_value = [
            "https://extra1.com",
            "https://extra2.com",
        ]

        result = enrich_rpc_urls(["https://original.com"], chain_id=100)
        assert result == [
            "https://original.com",
            "https://extra1.com",
            "https://extra2.com",
        ]

    def test_enrich_returns_configured_when_none_pass(self) -> None:
        """Only the configured RPCs are used when no candidate passes."""
        network = FakeNetwork(RPC_LIST, eth_chainId="0x1")
        with patch(URLOPEN, side_effect=network):
            assert enrich_rpc_urls(["https://own.com"], chain_id=CHAIN_ID) == [
                "https://own.com"
            ]

    def test_no_list_uses_configured(self) -> None:
        """Only the configured RPCs are used when Chainlist is unreachable."""
        with patch(URLOPEN, side_effect=FakeNetwork()):
            assert enrich_rpc_urls(["https://own.com"], chain_id=CHAIN_ID) == [
                "https://own.com"
            ]

    @patch("aea_ledger_ethereum.chainlist.ChainlistRPC")
    def test_survives_failure(self, mock_cl_cls: MagicMock) -> None:
        """Enrichment failure returns original URLs."""
        mock_cl_cls.side_effect = Exception("network error")
        urls = ["https://rpc1.com"]
        result = enrich_rpc_urls(urls, chain_id=100)
        assert result == ["https://rpc1.com"]

    @patch("aea_ledger_ethereum.chainlist.ChainlistRPC")
    def test_no_extra_rpcs_returns_original(self, mock_cl_cls: MagicMock) -> None:
        """No extra RPCs found returns original URLs."""
        mock_cl = mock_cl_cls.return_value
        mock_cl.get_validated_rpcs.return_value = []

        urls = ["https://rpc1.com"]
        result = enrich_rpc_urls(urls, chain_id=100)
        assert result == ["https://rpc1.com"]


# ---------------------------------------------------------------------------
# Integration: RotatingHTTPProvider with chain_id → Chainlist enrichment
# ---------------------------------------------------------------------------


class TestRotationMixinChainlistIntegration:
    """Test that RotatingHTTPProvider enriches RPCs when chain_id is given."""

    @patch("aea_ledger_ethereum.chainlist.ChainlistRPC")
    def test_init_rotation_enriches_with_chain_id(self, mock_cl_cls: MagicMock) -> None:
        """Test RotatingHTTPProvider enriches RPCs when chain_id is provided."""
        from aea_ledger_ethereum.rpc_rotation import RotatingHTTPProvider

        mock_cl = mock_cl_cls.return_value
        mock_cl.get_validated_rpcs.return_value = ["https://extra.com"]

        provider = RotatingHTTPProvider(
            rpc_urls=["https://original.com"],
            request_kwargs={},
            chain_id=100,
        )

        assert provider.rpc_count == 2
        assert provider._rpc_urls == ["https://original.com", "https://extra.com"]

    @patch("aea_ledger_ethereum.chainlist.ChainlistRPC")
    def test_init_rotation_no_chain_id_no_enrichment(
        self, mock_cl_cls: MagicMock
    ) -> None:
        """Test RotatingHTTPProvider skips enrichment when no chain_id is given."""
        from aea_ledger_ethereum.rpc_rotation import RotatingHTTPProvider

        provider = RotatingHTTPProvider(
            rpc_urls=["https://only.com"],
            request_kwargs={},
        )

        assert provider.rpc_count == 1
        mock_cl_cls.assert_not_called()
