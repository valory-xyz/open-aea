# -*- coding: utf-8 -*-
# ------------------------------------------------------------------------------
#
#   Copyright 2024-2027 Valory AG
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

import gzip
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import pytest
from aea_ledger_ethereum import chainlist
from aea_ledger_ethereum.chainlist import (
    CACHE_TTL,
    CHAINLIST_URL,
    ChainlistRPC,
    DOWNLOAD_RETRY_DELAY,
    DOWNLOAD_TIMEOUT,
    MAX_BLOCK_LAG,
    MAX_CHAINLIST_CANDIDATES,
    MAX_LOGGED_REPLY,
    MAX_RPC_REPLY_BYTES,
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


def _streamed_response(body: io.BytesIO, is_gzip: bool = False) -> MagicMock:
    """Build a urlopen response that reads from *body*."""
    response = _response(None)
    response.headers = {"Content-Encoding": "gzip"} if is_gzip else {}
    response.read.side_effect = body.read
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

    def test_probe_rejects_other_chain(self, caplog: pytest.LogCaptureFixture) -> None:
        """An RPC on another chain is left out."""
        with patch(
            URLOPEN, side_effect=FakeNetwork(eth_chainId="0x1")
        ), caplog.at_level("DEBUG"):
            assert probe_rpc(RPC_URL, CHAIN_ID) is None
        assert f"{RPC_URL}: it serves chain 1, not {CHAIN_ID}" in caplog.text

    @pytest.mark.parametrize(
        "chain_id",
        [
            None,
            "",
            "gnosis",
            "64",
            "0x_64",
            "0x6_4",
            CHAIN_ID,
            {},
            TimeoutError("timed out"),
        ],
    )
    def test_probe_rejects_unreadable_chain_id(self, chain_id: Any) -> None:
        """A missing, malformed or failed chain ID leaves the RPC out."""
        with patch(URLOPEN, side_effect=FakeNetwork(eth_chainId=chain_id)):
            assert probe_rpc(RPC_URL, CHAIN_ID) is None

    def test_unreadable_reply_is_logged_up_to_a_limit(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The log shows only the start of a long unreadable reply."""
        network = FakeNetwork(eth_chainId="x" * MAX_LOGGED_REPLY + "end")
        with patch(URLOPEN, side_effect=network), caplog.at_level("DEBUG"):
            assert probe_rpc(RPC_URL, CHAIN_ID) is None
        assert "eth_chainId replied {'jsonrpc'" in caplog.text
        assert "end" not in caplog.text

    @pytest.mark.parametrize(
        ("block", "reason"),
        [
            (None, "eth_blockNumber replied {'jsonrpc': '2.0', 'id': 1"),
            ("0x0", "its latest block is 0"),
            ("0x" + "f" * 65, "eth_blockNumber replied {'jsonrpc': '2.0', 'id': 1"),
            (TimeoutError(), "TimeoutError()"),
        ],
    )
    def test_probe_rejects_unreadable_block(
        self, block: Any, reason: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A missing, zero, oversized or failed block number leaves the RPC out."""
        with patch(
            URLOPEN, side_effect=FakeNetwork(eth_blockNumber=block)
        ), caplog.at_level("DEBUG"):
            assert probe_rpc(RPC_URL, CHAIN_ID) is None
        assert f"left out {RPC_URL}: " in caplog.text
        assert reason in caplog.text

    def test_probe_accepts_the_largest_number(self) -> None:
        """A number of 64 hex digits, the most an EVM value has, is read."""
        network = FakeNetwork(eth_blockNumber="0x" + "f" * 64)
        with patch(URLOPEN, side_effect=network):
            result = probe_rpc(RPC_URL, CHAIN_ID)
        assert result is not None
        assert result[2] == 2**256 - 1

    @pytest.mark.parametrize(
        ("clock", "timeouts"),
        [([0.0, 2.0, 2.5], [5.0, 3.0]), ([0.0, 5.0], [5.0])],
    )
    def test_probe_requests_share_the_timeout(
        self,
        clock: List[float],
        timeouts: List[float],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The block request gets what the chain ID request left, if anything."""
        with patch(
            "aea_ledger_ethereum.chainlist.time.monotonic", side_effect=clock
        ), patch(URLOPEN, side_effect=FakeNetwork()) as urlopen, caplog.at_level(
            "DEBUG"
        ):
            result = probe_rpc(RPC_URL, CHAIN_ID, timeout=5.0)
        assert [call.kwargs["timeout"] for call in urlopen.call_args_list] == timeouts
        is_left_out = len(timeouts) == 1
        assert (result is None) == is_left_out
        assert (f"left out {RPC_URL}: no time left" in caplog.text) == is_left_out

    def test_probe_rejects_oversized_reply(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A reply is read up to a limit, and a longer one leaves the RPC out."""
        padding = " " * MAX_RPC_REPLY_BYTES
        body = io.BytesIO(f'{{"result": "{hex(CHAIN_ID)}"{padding}}}'.encode())
        with patch(URLOPEN, return_value=_streamed_response(body)), caplog.at_level(
            "DEBUG"
        ):
            assert probe_rpc(RPC_URL, CHAIN_ID) is None
        assert body.tell() == MAX_RPC_REPLY_BYTES + 1
        assert f"eth_chainId reply is over {MAX_RPC_REPLY_BYTES} bytes" in caplog.text

    def test_probe_accepts_reply_at_the_size_limit(self) -> None:
        """A reply of exactly the largest size is read."""
        response = _response(None)
        reply = f'{{"result": "{hex(CHAIN_ID)}"}}'.encode()
        response.read.side_effect = lambda _: reply.ljust(MAX_RPC_REPLY_BYTES)
        with patch(URLOPEN, return_value=response):
            assert probe_rpc(RPC_URL, CHAIN_ID) is not None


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

    @pytest.mark.parametrize("url", [5, None, "https://[bad"])
    def test_unusable_url_is_left_out(
        self, url: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An unusable URL is left out; the other RPCs of its chain are kept."""
        rpc_list = [{"chainId": CHAIN_ID, "rpc": [{"url": url}, {"url": RPC_URL}]}]
        with patch(URLOPEN, side_effect=FakeNetwork(rpc_list)), caplog.at_level(
            "DEBUG"
        ):
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == [RPC_URL]
        assert f"left out {url!r}: not an HTTPS URL" in caplog.text

    def test_filters_templates(self, caplog: pytest.LogCaptureFixture) -> None:
        """Template URLs are filtered out."""
        nodes = [
            RPCNode(url="https://rpc.com/${API_KEY}", is_working=True),
            RPCNode(url="https://good.com", is_working=True),
        ]
        with caplog.at_level("DEBUG"):
            result = _filter_candidates(nodes, set())
        assert result == ["https://good.com"]
        assert "left out 'https://rpc.com/${API_KEY}': it needs" in caplog.text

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
# _probe_candidates
# ---------------------------------------------------------------------------


class TestProbeCandidates:
    """Tests for _probe_candidates."""

    def test_stuck_probe_keeps_other_results(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A probe that hangs is left behind; the RPCs that passed are kept."""
        stuck_url = "https://stuck.example"
        is_released = threading.Event()
        is_stuck_probe_over = threading.Event()
        is_daemon: List[bool] = []

        def probe(url: str, chain_id: int) -> Tuple[str, float, int]:
            is_daemon.append(threading.current_thread().daemon)
            if url == stuck_url:
                is_released.wait(timeout=10)
                is_stuck_probe_over.set()
            return (url, 1.0, 100)

        with patch("aea_ledger_ethereum.chainlist.PROBE_ALL_TIMEOUT", 0.2), patch(
            "aea_ledger_ethereum.chainlist.probe_rpc", side_effect=probe
        ), caplog.at_level("DEBUG"):
            try:
                results = chainlist._probe_candidates([stuck_url, RPC_URL], CHAIN_ID)
                assert not is_stuck_probe_over.is_set()
            finally:
                is_released.set()

        assert [url for url, _, _ in results] == [RPC_URL]
        assert is_daemon == [True, True]
        assert f"left out {stuck_url}: its probe did not finish" in caplog.text

    def test_probe_that_cannot_start_keeps_other_results(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An RPC whose thread can't be started is left out; the others are kept."""
        unstarted_url = "https://unstarted.example"
        start = threading.Thread.start
        starts = iter([start, MagicMock(side_effect=RuntimeError("no new thread"))])

        with patch.object(
            threading.Thread, "start", lambda thread: next(starts)(thread)
        ), patch(URLOPEN, side_effect=FakeNetwork()), caplog.at_level("WARNING"):
            results = chainlist._probe_candidates([RPC_URL, unstarted_url], CHAIN_ID)

        assert [url for url, _, _ in results] == [RPC_URL]
        assert f"could not probe {unstarted_url}: RuntimeError('no new" in caplog.text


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

    def test_filters_stale(self, caplog: pytest.LogCaptureFixture) -> None:
        """Stale RPCs lagging behind median block are filtered out."""
        stale_block = 1000 - MAX_BLOCK_LAG - 1
        results = [
            ("https://fresh.com", 50.0, 1000),
            ("https://stale.com", 30.0, stale_block),
            ("https://ok.com", 60.0, stale_block + 1),
            ("https://new.com", 70.0, 1001),
            ("https://newer.com", 80.0, 1002),
        ]
        with caplog.at_level("DEBUG"):
            selected = _rank_and_select(results, [], chain_id=100, max_results=2)
        assert selected == ["https://fresh.com", "https://ok.com"]
        assert [r.getMessage() for r in caplog.records if r.levelname == "DEBUG"] == [
            f"ChainList: left out https://stale.com: its block {stale_block}"
            " is behind the median 1000"
        ]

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

    def test_rpc_that_is_not_an_object_is_left_out(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A malformed RPC is left out; the other RPCs of its chain are kept."""
        malformed = ["bad", "x" * MAX_LOGGED_REPLY + "end"]
        rpc_list = [{"chainId": CHAIN_ID, "rpc": [*malformed, {"url": RPC_URL}]}]
        with patch(URLOPEN, side_effect=FakeNetwork(rpc_list)), caplog.at_level(
            "DEBUG"
        ):
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == [RPC_URL]
        assert "left out 'bad': not an RPC object" in caplog.text
        assert "xxx: not an RPC object" in caplog.text
        assert "end" not in caplog.text

    def test_rpc_without_a_url_is_left_out(self) -> None:
        """The other RPCs of its chain are kept."""
        rpc_list = [{"chainId": CHAIN_ID, "rpc": [{}, {"url": RPC_URL}]}]
        with patch(URLOPEN, side_effect=FakeNetwork(rpc_list)):
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == [RPC_URL]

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

    @pytest.mark.parametrize(
        "entries",
        [
            [],
            [{"chainId": CHAIN_ID}],
            [{"chainId": CHAIN_ID, "rpc": []}],
            [{"name": "x" * MAX_LOGGED_REPLY}, {"chainId": CHAIN_ID, "rpc": None}],
        ],
    )
    def test_chain_without_rpcs_is_named_in_a_warning(
        self, entries: List[Any], caplog: pytest.LogCaptureFixture
    ) -> None:
        """A chain that is missing, empty or left out as malformed is named."""
        rpc_list = [*entries, {"chainId": 1, "rpc": [{"url": RPC_URL}]}]
        with patch(URLOPEN, side_effect=FakeNetwork(rpc_list)), caplog.at_level(
            "WARNING"
        ):
            assert ChainlistRPC().get_validated_rpcs(CHAIN_ID, existing_rpcs=[]) == []
        assert f"no RPCs listed for chain {CHAIN_ID}" in caplog.text

    def test_missing_list_is_named_in_a_warning(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Without a list, the warning doesn't say that the chain has no RPCs."""
        with patch(URLOPEN, side_effect=FakeNetwork()), caplog.at_level("WARNING"):
            assert ChainlistRPC().get_validated_rpcs(CHAIN_ID, existing_rpcs=[]) == []
        assert f"no list available for chain {CHAIN_ID}" in caplog.text
        assert "no RPCs listed" not in caplog.text

    def test_chain_without_new_usable_rpcs_is_named_in_a_warning(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A chain whose RPCs are all unusable or configured is named."""
        urls = ["wss://rpc.example.com", "https://rpc.com/${API_KEY}", RPC_URL]
        rpc_list = [{"chainId": CHAIN_ID, "rpc": [{"url": url} for url in urls]}]
        with patch(URLOPEN, side_effect=FakeNetwork(rpc_list)), caplog.at_level(
            "WARNING"
        ):
            assert ChainlistRPC().get_validated_rpcs(CHAIN_ID, [RPC_URL]) == []
        assert f"each of the 3 RPCs listed for chain {CHAIN_ID} is" in caplog.text

    @patch.object(ChainlistRPC, "get_rpcs")
    @patch("aea_ledger_ethereum.chainlist.probe_rpc")
    def test_returns_empty_when_all_probes_fail(
        self,
        mock_probe: MagicMock,
        mock_get_rpcs: MagicMock,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Returns empty and logs a warning when all probes fail."""
        mock_get_rpcs.return_value = [
            RPCNode(url="https://dead.com", is_working=True),
        ]
        mock_probe.return_value = None
        cl = ChainlistRPC()
        assert cl.get_validated_rpcs(100, existing_rpcs=[]) == []
        assert "none of 1 candidates passed the probe for chain 100" in caplog.text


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

        # A fresh copy, so that a path resolved at import also sees `tmp_path`.
        spec = importlib.util.spec_from_file_location("chainlist", chainlist.__file__)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, "chainlist", module)
        spec.loader.exec_module(module)

        with patch(URLOPEN, side_effect=FakeNetwork(RPC_LIST)):
            nodes = module.ChainlistRPC().get_rpcs(CHAIN_ID)

        assert [node.url for node in nodes] == [RPC_URL]

        assert list_file.read_text() == '[{"chainId": 100, "rpc": []}]'
        assert list(tmp_path.rglob("*.*")) == [list_file]

    def test_list_reused_within_ttl(self) -> None:
        """A second provider reuses a list that has not expired."""
        network = FakeNetwork(RPC_LIST)
        with patch(URLOPEN, side_effect=network) as urlopen:
            ChainlistRPC().fetch_data()
            assert ChainlistRPC().get_rpcs(CHAIN_ID)
        assert network.downloads == 1
        assert urlopen.call_args.kwargs["timeout"] == DOWNLOAD_TIMEOUT

    def test_compressed_list_is_read(self) -> None:
        """The list is requested compressed, and read when it comes so."""
        body = io.BytesIO(gzip.compress(json.dumps(RPC_LIST).encode()))
        response = _streamed_response(body, is_gzip=True)
        with patch(URLOPEN, return_value=response) as urlopen:
            assert [node.url for node in ChainlistRPC().get_rpcs(CHAIN_ID)] == [RPC_URL]
        request = urlopen.call_args.args[0]
        assert request.get_header("Accept-encoding") == "gzip"

    def test_list_is_requested_with_own_user_agent(self) -> None:
        """The request names its client, as Chainlist refuses Python's default."""
        network = FakeNetwork(RPC_LIST)
        with patch(URLOPEN, side_effect=network) as urlopen:
            ChainlistRPC().fetch_data()
        request = urlopen.call_args.args[0]
        assert request.get_header("User-agent") == "open-aea"

    @pytest.mark.parametrize("is_gzip", [False, True])
    @pytest.mark.parametrize("size, expected", [(1000, RPC_LIST), (1001, [])])
    def test_list_over_the_limit_is_not_used(
        self,
        is_gzip: bool,
        size: int,
        expected: List[Dict[str, Any]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A list over the limit, measured after unpacking, isn't used."""
        data = json.dumps(RPC_LIST).encode().ljust(size)
        body = io.BytesIO(gzip.compress(data) if is_gzip else data)
        response = _streamed_response(body, is_gzip)
        with patch("aea_ledger_ethereum.chainlist.MAX_CHAINLIST_BYTES", 1000), patch(
            URLOPEN, return_value=response
        ):
            assert _SharedList().get() == expected
        assert ("the list is over 1000 bytes" in caplog.text) == (expected == [])

    def test_a_list_of_3_mb_is_used(self) -> None:
        """A list of this size is within the default limit."""
        body = io.BytesIO(json.dumps(RPC_LIST).encode().ljust(3 * 2**20))
        with patch(URLOPEN, return_value=_streamed_response(body)):
            assert _SharedList().get() == RPC_LIST

    def test_a_list_over_8_mb_is_not_used(self) -> None:
        """A list of this size is over the default limit."""
        body = io.BytesIO(json.dumps(RPC_LIST).encode().ljust(8 * 2**20 + 1))
        with patch(URLOPEN, return_value=_streamed_response(body)):
            assert _SharedList().get() == []

    @pytest.mark.parametrize("is_gzip", [False, True])
    def test_reading_stops_at_the_limit(self, is_gzip: bool) -> None:
        """The rest of a reply that is too long isn't even received."""
        data = os.urandom(2**20)
        body = io.BytesIO(gzip.compress(data) if is_gzip else data)
        response = _streamed_response(body, is_gzip)
        with patch("aea_ledger_ethereum.chainlist.MAX_CHAINLIST_BYTES", 1000), patch(
            URLOPEN, return_value=response
        ):
            assert _SharedList().get() == []
        assert body.tell() < len(body.getvalue()) / 2

    def test_force_refresh_downloads_again(self) -> None:
        """A forced refresh downloads even when the list is recent."""
        network = FakeNetwork(RPC_LIST)
        with patch(URLOPEN, side_effect=network):
            ChainlistRPC().fetch_data()
            ChainlistRPC().fetch_data(force_refresh=True)
        assert network.downloads == 2

    def test_list_refreshed_after_ttl(self) -> None:
        """An expired list is downloaded again."""
        network = FakeNetwork([{"chainId": 1, "rpc": [{"url": RPC_URL}]}])
        with patch(URLOPEN, side_effect=network), patch(
            "aea_ledger_ethereum.chainlist.time.monotonic", return_value=1.0
        ) as clock:
            assert ChainlistRPC().get_rpcs(CHAIN_ID) == []
            network.rpc_list = RPC_LIST
            clock.return_value += CACHE_TTL - 1
            assert ChainlistRPC().get_rpcs(CHAIN_ID) == []
            assert network.downloads == 1
            clock.return_value += 1
            assert ChainlistRPC().get_rpcs(CHAIN_ID)
        assert network.downloads == 2

    @pytest.mark.parametrize(
        "reply",
        [
            None,
            [],
            {"error": "rate limited"},
            ["rate limited"],
            [{"error": "rate limited"}],
            [{"chainId": str(CHAIN_ID), "rpc": []}],
            [{"chainId": CHAIN_ID, "rpc": None}],
            [{"chainId": CHAIN_ID, "rpc": {}}],
            [{"chainId": CHAIN_ID, "rpc": [RPC_URL]}],
            [{"chainId": CHAIN_ID, "rpc": [RPC_URL]}, {"chainId": 7, "rpc": []}],
            [{"chainId": CHAIN_ID, "rpc": [{"uri": RPC_URL}]}],
            [{"chainId": CHAIN_ID, "rpc": [{"url": "http://rpc.example.com"}]}],
            [{"chainId": CHAIN_ID, "rpc": [{"url": "https://rpc.com/${API_KEY}"}]}],
        ],
    )
    def test_refresh_failure_keeps_list_in_memory(
        self, reply: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        """After a failed refresh the older list is used, and still probed."""
        network = FakeNetwork(RPC_LIST)
        with patch(URLOPEN, side_effect=network), patch(
            "aea_ledger_ethereum.chainlist.time.monotonic", return_value=1.0
        ) as clock:
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == [RPC_URL]
            network.rpc_list = reply
            clock.return_value += CACHE_TTL
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == [RPC_URL]
            network.results["eth_chainId"] = "0x1"
            assert enrich_rpc_urls([], chain_id=CHAIN_ID) == []
            assert "download failed, keeping the older list: " in caplog.text
            clock.return_value += DOWNLOAD_RETRY_DELAY - 1
            ChainlistRPC().fetch_data()
            assert network.downloads == 2
            clock.return_value += 1
            ChainlistRPC().fetch_data()
            assert network.downloads == 3

    @pytest.mark.parametrize(
        "entry", ["bad", {"chainId": 7, "rpc": None}, {"chainId": "7", "rpc": []}]
    )
    def test_malformed_entry_is_left_out(
        self, entry: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A malformed entry is left out; the other chains are kept."""
        with patch(URLOPEN, side_effect=FakeNetwork([entry, *RPC_LIST])):
            assert _SharedList().get() == RPC_LIST
        assert f"left out 1 malformed entries: {[entry]}" in caplog.text

    def test_wall_clock_does_not_time_the_download(self) -> None:
        """Correcting the system clock neither delays nor repeats a download."""
        network = FakeNetwork(RPC_LIST)
        shared = _SharedList()
        with patch(URLOPEN, side_effect=network), patch(
            "aea_ledger_ethereum.chainlist.time.monotonic", return_value=-5.0
        ) as clock, patch(
            "aea_ledger_ethereum.chainlist.time.time", return_value=1e9
        ) as wall_clock:
            shared.get()
            wall_clock.return_value += 2 * CACHE_TTL
            shared.get()
            assert network.downloads == 1
            wall_clock.return_value = 0.0
            clock.return_value += CACHE_TTL
            shared.get()
            assert network.downloads == 2

    def test_malformed_entries_are_counted_and_quoted_up_to_a_limit(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The warning counts every malformed entry and quotes only the start."""
        malformed = ["x" * MAX_LOGGED_REPLY, "end"]
        network = FakeNetwork([*malformed, *RPC_LIST])
        with patch(URLOPEN, side_effect=network), caplog.at_level("WARNING"):
            assert _SharedList().get() == RPC_LIST
        assert "left out 2 malformed entries: ['xxx" in caplog.text
        assert "end" not in caplog.text

    def test_chain_without_rpcs_is_kept(self, caplog: pytest.LogCaptureFixture) -> None:
        """A chain that lists no RPCs is a valid entry."""
        rpc_list = [{"chainId": 1}, {"chainId": 2, "rpc": []}, *RPC_LIST]
        with patch(URLOPEN, side_effect=FakeNetwork(rpc_list)):
            assert _SharedList().get() == rpc_list
        assert "malformed" not in caplog.text

    def test_unusable_list_is_quoted_in_the_warning(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The warning shows the start of a reply that has no usable RPCs."""
        reply = {"error": "x" * MAX_LOGGED_REPLY + "end"}
        with patch(URLOPEN, side_effect=FakeNetwork(reply)):
            assert _SharedList().get() == []
        assert "no usable RPCs in {'error': 'xxx" in caplog.text
        assert "end" not in caplog.text

    def test_stalled_download_is_given_up(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A download that never ends is given up, and not retried at once."""
        is_released = threading.Event()
        is_download_over = threading.Event()
        is_daemon: List[bool] = []

        def stalled_network(request: Any, timeout: Optional[float] = None) -> MagicMock:
            is_daemon.append(threading.current_thread().daemon)
            is_released.wait(timeout=10)
            is_download_over.set()
            return _response(RPC_LIST)

        shared = _SharedList()
        with patch("aea_ledger_ethereum.chainlist.DOWNLOAD_TIMEOUT", 0.05), patch(
            URLOPEN, side_effect=stalled_network
        ), caplog.at_level("WARNING"):
            try:
                assert shared.get() == []
                assert shared.get() == []
                assert not is_download_over.is_set()
            finally:
                is_released.set()

        assert is_daemon == [True]
        assert "Chainlist download failed, no backup RPCs: TimeoutError" in caplog.text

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
