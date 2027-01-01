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

"""Chainlist RPC enrichment — fetch, probe, and rank public RPCs.

Optional module that downloads public RPC endpoints from chainlist.org,
validates them with ``eth_chainId`` and ``eth_blockNumber`` probes, filters
stale ones, and returns the best candidates sorted by latency.  Used as
fallback RPCs for the RPC rotation system.  The downloaded list is kept in
memory, one copy per process.
"""

# Chainlist is optional: a failed download or probe must never reach the caller.
# pylint: disable=broad-exception-caught

import gzip
import io
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import Future, wait
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

_logger = logging.getLogger(__name__)

T = TypeVar("T")

# -- Constants -----------------------------------------------------------------

CHAINLIST_URL = "https://chainlist.org/rpcs.json"
CACHE_TTL = 86400  # 24 hours
DOWNLOAD_TIMEOUT = 10.0  # seconds for the whole download
DOWNLOAD_RETRY_DELAY = 300  # seconds between attempts after a failed download
MAX_CHAINLIST_BYTES = 8 * 1024 * 1024  # after unpacking
MAX_CHAINLIST_CANDIDATES = 15
PROBE_TIMEOUT = 5.0  # seconds per probe
PROBE_ALL_TIMEOUT = 15.0  # seconds for all probes together
MAX_RPC_REPLY_BYTES = 65536
MAX_LOGGED_REPLY = 200  # characters of an unusable reply to log
MAX_BLOCK_LAG = 10  # blocks behind median → stale
MAX_RPCS = 20  # don't enrich beyond this


# -- Helpers -------------------------------------------------------------------


def _normalize_url(url: str) -> str:
    """Lowercase + strip trailing slash for dedup comparison."""
    return url.rstrip("/").lower()


def _is_template_url(url: str) -> bool:
    """Return True if URL has template vars (requires API key)."""
    return "${" in url or "{" in url


def _is_https_url(url: Any) -> bool:
    """Return True if *url* is a readable HTTPS URL."""
    try:
        return isinstance(url, str) and urllib.parse.urlparse(url).scheme == "https"
    except ValueError:
        return False


def _unusable_reason(url: Any) -> Optional[str]:
    """Return why *url* can't be a backup RPC, or None if it can."""
    if not _is_https_url(url):
        return "not an HTTPS URL"
    return "it needs an API key" if _is_template_url(url) else None


def _run_in_daemon(task: Callable[..., T], *args: Any) -> "Future[T]":
    """Run *task* on a daemon thread, which never holds up process exit."""
    future: "Future[T]" = Future()

    def run() -> None:
        try:
            future.set_result(task(*args))
        except Exception as exc:  # noqa: BLE001
            future.set_exception(exc)

    try:
        threading.Thread(target=run, daemon=True).start()
    except Exception as exc:  # noqa: BLE001
        future.set_exception(exc)
    return future


def _read_up_to(reader: io.BufferedIOBase, limit: int, name: str) -> bytes:
    """Return the whole body of *reader*, which may hold *limit* bytes at most."""
    body = reader.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"{name} is over {limit} bytes")
    return body


def _call_rpc(url: str, method: str, timeout: float) -> int:
    """Call the parameterless *method* on *url* and return its hex quantity."""
    payload = json.dumps(
        {"jsonrpc": "2.0", "method": method, "params": [], "id": 1}
    ).encode()
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        body = _read_up_to(resp, MAX_RPC_REPLY_BYTES, f"{method} reply")
    reply = json.loads(body)
    result = str(reply.get("result"))
    if not re.fullmatch("0x[0-9a-fA-F]{1,64}", result):
        raise ValueError(f"{method} replied {str(reply)[:MAX_LOGGED_REPLY]}")
    return int(result, 16)


def probe_rpc(
    url: str,
    chain_id: int,
    timeout: float = PROBE_TIMEOUT,
) -> Optional[Tuple[str, float, int]]:
    """Probe *url* for its chain ID and latest block.

    :param url: RPC endpoint URL to probe.
    :param chain_id: numeric EVM chain identifier the RPC must serve.
    :param timeout: socket timeout in seconds, shared by both requests.
    :return: (url, latency_ms, block_number), or None if any check fails.
    """
    try:
        probe_start = time.monotonic()
        served_chain_id = _call_rpc(url, "eth_chainId", timeout)
        if served_chain_id != chain_id:
            _logger.debug(
                "ChainList: left out %s: it serves chain %d, not %d",
                url,
                served_chain_id,
                chain_id,
            )
            return None
        start = time.monotonic()
        remaining = timeout - (start - probe_start)
        if remaining <= 0:
            _logger.debug("ChainList: left out %s: no time left for the block", url)
            return None
        block = _call_rpc(url, "eth_blockNumber", remaining)
        latency_ms = (time.monotonic() - start) * 1000
        if block == 0:
            _logger.debug("ChainList: left out %s: its latest block is 0", url)
            return None
        return (url, latency_ms, block)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("ChainList: left out %s: %r", url, exc)
        return None


@dataclass
class RPCNode:
    """A single RPC entry from Chainlist."""

    url: str
    is_working: bool
    tracking: Optional[str] = None

    @property
    def is_tracking(self) -> bool:
        """True if the RPC is known to track user data."""
        return self.tracking in ("limited", "yes")


# -- Pipeline stages -----------------------------------------------------------


def _filter_candidates(
    nodes: List[RPCNode],
    existing_normalized: set,
) -> List[str]:
    """Filter to usable HTTPS candidates, dedup against existing."""
    candidates: List[str] = []
    for node in nodes:
        url = node.url
        reason = _unusable_reason(url)
        if reason is not None:
            _logger.debug("ChainList: left out %r: %s", url, reason)
            continue
        if _normalize_url(url) in existing_normalized:
            continue
        candidates.append(url)
        if len(candidates) >= MAX_CHAINLIST_CANDIDATES:
            break
    return candidates


def _probe_candidates(
    candidates: List[str], chain_id: int
) -> List[Tuple[str, float, int]]:
    """Probe candidates in parallel, return those that pass in time."""
    futures = [_run_in_daemon(probe_rpc, url, chain_id) for url in candidates]
    done, _ = wait(futures, timeout=PROBE_ALL_TIMEOUT)
    results: List[Tuple[str, float, int]] = []
    for url, future in zip(candidates, futures):
        if future not in done:
            _logger.debug("ChainList: left out %s: its probe did not finish", url)
            continue
        error = future.exception()
        if error is not None:
            _logger.warning("ChainList: could not probe %s: %r", url, error)
            continue
        result = future.result()
        if result is not None:
            results.append(result)
    return results


def _rank_and_select(
    results: List[Tuple[str, float, int]],
    candidates: List[str],
    chain_id: int,
    max_results: int,
) -> List[str]:
    """Rank by latency, filter stale RPCs (>MAX_BLOCK_LAG behind median)."""
    blocks = sorted(r[2] for r in results)
    median_block = blocks[len(blocks) // 2]

    valid: List[Tuple[str, float]] = []
    for url, latency, block in results:
        if median_block - block > MAX_BLOCK_LAG:
            _logger.debug(
                "ChainList: left out %s: its block %d is behind the median %d",
                url,
                block,
                median_block,
            )
            continue
        valid.append((url, latency))
    valid.sort(key=lambda x: x[1])

    selected = [url for url, _ in valid[:max_results]]
    if selected:
        _logger.info(
            "ChainList: validated %d/%d candidates for chain %d (median block: %d)",
            len(selected),
            len(candidates),
            chain_id,
            median_block,
        )
    return selected


# -- In-memory list ------------------------------------------------------------


def _is_chain(entry: Any) -> bool:
    """Return True if *entry* has a chain ID, and no RPCs or one that is an object."""
    if not isinstance(entry, dict) or not isinstance(entry.get("chainId"), int):
        return False
    rpcs = entry.get("rpc", [])
    return rpcs == [] or (
        isinstance(rpcs, list) and any(isinstance(rpc, dict) for rpc in rpcs)
    )


def _has_usable_rpc(chain: Dict[str, Any]) -> bool:
    """Return True if *chain* lists an RPC that can be a backup RPC."""
    rpcs = [rpc for rpc in chain.get("rpc", []) if isinstance(rpc, dict)]
    return any(_unusable_reason(rpc.get("url")) is None for rpc in rpcs)


def _download_list() -> List[Dict[str, Any]]:
    """Download the list of chains, leaving out malformed entries."""
    # Chainlist refuses Python's default user agent.
    # Compressed, so that slow links finish within DOWNLOAD_TIMEOUT.
    req = urllib.request.Request(
        CHAINLIST_URL,
        headers={"User-Agent": "open-aea", "Accept-Encoding": "gzip"},
    )
    with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT) as resp:  # nosec B310
        is_gzip = resp.headers.get("Content-Encoding") == "gzip"
        reader = gzip.GzipFile(fileobj=resp) if is_gzip else resp
        body = _read_up_to(reader, MAX_CHAINLIST_BYTES, "the list")
    data = json.loads(body)
    entries = data if isinstance(data, list) else []
    chains = [entry for entry in entries if _is_chain(entry)]
    if not any(_has_usable_rpc(chain) for chain in chains):
        raise ValueError(f"no usable RPCs in {str(data)[:MAX_LOGGED_REPLY]}")
    malformed = [entry for entry in entries if not _is_chain(entry)]
    if malformed:
        _logger.warning(
            "ChainList: left out %d malformed entries: %s",
            len(malformed),
            str(malformed)[:MAX_LOGGED_REPLY],
        )
    return chains


class _SharedList:
    """The downloaded list, shared by every thread of this process."""

    def __init__(self) -> None:
        """Initialise with nothing downloaded."""
        self._lock = threading.Lock()
        self._data: List[Dict[str, Any]] = []
        self._refresh_at = float("-inf")

    def get(self, force_refresh: bool = False) -> List[Dict[str, Any]]:
        """Return the list, downloading it when due or forced."""
        with self._lock:
            if force_refresh or time.monotonic() >= self._refresh_at:
                self._refresh()
            return self._data

    def _refresh(self) -> None:
        """Replace the list; on failure keep the one in memory."""
        try:
            # The socket timeout is per read; this one bounds the whole download.
            self._data = _run_in_daemon(_download_list).result(timeout=DOWNLOAD_TIMEOUT)
            self._refresh_at = time.monotonic() + CACHE_TTL
        except Exception as exc:  # noqa: BLE001
            self._refresh_at = time.monotonic() + DOWNLOAD_RETRY_DELAY
            _logger.warning(
                "Chainlist download failed, %s: %r",
                "keeping the older list" if self._data else "no backup RPCs",
                exc,
            )


_shared_list = _SharedList()


# -- Main class ----------------------------------------------------------------


class ChainlistRPC:
    """Fetcher and parser for Chainlist RPC data."""

    def __init__(self) -> None:
        """Initialise with empty RPC data."""
        self._data: List[Dict[str, Any]] = []

    def fetch_data(self, force_refresh: bool = False) -> None:
        """Load the RPC data, reusing the in-memory list until it expires."""
        self._data = _shared_list.get(force_refresh=force_refresh)

    def get_rpcs(self, chain_id: int) -> List[RPCNode]:
        """Return parsed RPC nodes for *chain_id*."""
        if not self._data:
            self.fetch_data()
        for entry in self._data:
            if entry.get("chainId") == chain_id:
                nodes: List[RPCNode] = []
                for rpc in entry.get("rpc", []):
                    if not isinstance(rpc, dict):
                        _logger.debug(
                            "ChainList: left out %s: not an RPC object",
                            repr(rpc)[:MAX_LOGGED_REPLY],
                        )
                        continue
                    nodes.append(
                        RPCNode(
                            url=rpc.get("url", ""),
                            is_working=True,
                            tracking=rpc.get("tracking"),
                        )
                    )
                return nodes
        return []

    def get_validated_rpcs(
        self,
        chain_id: int,
        existing_rpcs: List[str],
        max_results: int = 5,
    ) -> List[str]:
        """Return Chainlist RPCs filtered, probed, and sorted by quality.

        Pipeline:
        1. Fetch HTTPS RPCs from Chainlist for *chain_id*.
        2. Filter out template URLs, duplicates, and non-HTTPS.
        3. Probe top candidates in parallel for their chain ID and latest block.
        4. Discard stale RPCs (block number lagging behind median).
        5. Return up to *max_results* URLs sorted by latency.

        :param chain_id: numeric EVM chain identifier.
        :param existing_rpcs: URLs already known, used for deduplication.
        :param max_results: maximum number of validated RPCs to return.
        :return: list of validated RPC URLs sorted by latency.
        """
        nodes = self.get_rpcs(chain_id)
        if not nodes:
            _logger.warning(
                "ChainList: %s for chain %d",
                "no RPCs listed" if self._data else "no list available",
                chain_id,
            )
            return []

        existing_normalized = {_normalize_url(u) for u in existing_rpcs}
        candidates = _filter_candidates(nodes, existing_normalized)
        if not candidates:
            _logger.warning(
                "ChainList: each of the %d RPCs listed for chain %d is unusable"
                " or already configured",
                len(nodes),
                chain_id,
            )
            return []

        results = _probe_candidates(candidates, chain_id)
        if not results:
            _logger.warning(
                "ChainList: none of %d candidates passed the probe for chain %d",
                len(candidates),
                chain_id,
            )
            return []

        return _rank_and_select(results, candidates, chain_id, max_results)


def enrich_rpc_urls(
    rpc_urls: List[str],
    chain_id: Optional[int] = None,
    max_rpcs: int = MAX_RPCS,
) -> List[str]:
    """Enrich *rpc_urls* with validated public RPCs from Chainlist.

    This is the main entry point for the RPC rotation system.
    Returns the original URLs followed by any Chainlist fallbacks.

    If *chain_id* is ``None`` or enrichment fails, returns *rpc_urls*
    unchanged.

    :param rpc_urls: existing RPC URLs to enrich.
    :param chain_id: numeric EVM chain identifier, or None to skip enrichment.
    :param max_rpcs: upper bound on total RPC URLs to return.
    :return: original URLs followed by any validated Chainlist fallbacks.
    """
    if chain_id is None or len(rpc_urls) >= max_rpcs:
        return rpc_urls

    try:
        cl = ChainlistRPC()
        extra = cl.get_validated_rpcs(
            chain_id,
            existing_rpcs=rpc_urls,
            max_results=max_rpcs - len(rpc_urls),
        )
        if extra:
            _logger.info(
                "Enriched with %d Chainlist RPCs (total: %d)",
                len(extra),
                len(rpc_urls) + len(extra),
            )
            return rpc_urls + extra
    except Exception as exc:  # pylint: disable=broad-exception-caught  # noqa: BLE001
        _logger.debug("Chainlist enrichment failed: %s", exc)

    return rpc_urls
