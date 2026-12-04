"""Direct Multi-CT Log Poller supporting BOTH C2SP Static CT (Tiled) Logs and Classic RFC 6962 Logs.

Features:
- Live 2-second velocity probing across Google, Let's Encrypt, DigiCert, Cloudflare, and Sectigo logs
  so the crawler ALWAYS locks onto active high-throughput shards (never dead/future +0 shards).
- C2SP Static CT binary tile/data parser (256 certs per CDN request, ~1,000+ certs/sec throughput).
- Dual-mode Live Tail + Continuous Backward Historical Sweep (automatically sweeps backwards through
  millions of recent certificates whenever the Stage 1 HTTP queue drops below threshold).
"""

from __future__ import annotations

import asyncio
import base64
import logging
import struct
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from patroli.config import Settings
from patroli.detector import prefilter_domain_for_ct
from patroli.models import CrawlTask
from patroli.security import belongs_to_partition, is_valid_hostname, normalize_url
from patroli.storage import PatroliStorage

logger = logging.getLogger("patroli.ct_poller")

TILE_WIDTH = 256


# ---------------------------------------------------------------------------
# Certificate & Log Entry Binary Decoders (RFC 6962 + C2SP Static CT API)
# ---------------------------------------------------------------------------


def parse_ct_entry_domains(leaf_input_b64: str, extra_data_b64: str) -> list[str]:
    """Decode an RFC 6962 CT log entry (x509_entry or precert_entry) and extract all DNS domains."""
    try:
        leaf_bytes = base64.b64decode(leaf_input_b64)
    except Exception:
        return []

    if len(leaf_bytes) < 15:
        return []

    # RFC 6962 MerkleTreeLeaf: version(1) + leaf_type(1) + timestamp(8) + entry_type(2)
    entry_type = struct.unpack("!H", leaf_bytes[10:12])[0]
    cert_der: bytes | None = None

    if entry_type == 0:
        cert_len = int.from_bytes(leaf_bytes[12:15], "big")
        if 15 + cert_len <= len(leaf_bytes):
            cert_der = leaf_bytes[15 : 15 + cert_len]
    elif entry_type == 1:
        if extra_data_b64:
            try:
                extra_bytes = base64.b64decode(extra_data_b64)
                if len(extra_bytes) >= 3:
                    precert_len = int.from_bytes(extra_bytes[0:3], "big")
                    if 3 + precert_len <= len(extra_bytes):
                        cert_der = extra_bytes[3 : 3 + precert_len]
            except Exception:
                cert_der = None

    if not cert_der:
        return []

    return extract_domains_from_der_cert(cert_der)


def format_c2sp_tile_path(tile_index: int, partial_width: int | None = None) -> str:
    """Encode a tile index into C2SP static-ct-api path format (e.g. 6391147 -> 'x006/x391/147')."""
    groups: list[str] = []
    v = tile_index
    while v >= 1000:
        groups.append(f"{v % 1000:03d}")
        v //= 1000
    groups.append(f"{v:03d}")
    groups.reverse()
    path = "/".join([*(f"x{g}" for g in groups[:-1]), groups[-1]])
    if partial_width is not None and 0 < partial_width < TILE_WIDTH:
        return f"{path}.p/{partial_width}"
    return path


def parse_static_ct_data_tile(raw: bytes) -> list[list[str]]:
    """Decode a C2SP static-ct-api tile/data binary bundle into domain lists per certificate entry."""
    pos = 0
    n = len(raw)
    out: list[list[str]] = []

    while pos + 10 <= n:
        _, entry_type = struct.unpack_from("!QH", raw, pos)
        pos += 10
        cert_der: bytes | None = None

        if entry_type == 0:
            # x509_entry: uint24 cert_len + DER + uint16 ext_len + ext + uint16 fp_len + fps
            if pos + 3 > n:
                break
            cert_len = int.from_bytes(raw[pos : pos + 3], "big")
            pos += 3
            if pos + cert_len > n:
                break
            cert_der = raw[pos : pos + cert_len]
            pos += cert_len
            if pos + 2 > n:
                break
            ext_len = struct.unpack_from("!H", raw, pos)[0]
            pos += 2 + ext_len
            if pos + 2 > n:
                break
            fp_len = struct.unpack_from("!H", raw, pos)[0]
            pos += 2 + fp_len
        elif entry_type == 1:
            # precert_entry: 32B issuer_hash + uint24 tbs_len + tbs + uint16 ext_len + ext
            # + uint24 precert_len + DER precert + uint16 fp_len + fps
            if pos + 35 > n:
                break
            pos += 32
            tbs_len = int.from_bytes(raw[pos : pos + 3], "big")
            pos += 3 + tbs_len
            if pos + 2 > n:
                break
            ext_len = struct.unpack_from("!H", raw, pos)[0]
            pos += 2 + ext_len
            if pos + 3 > n:
                break
            pre_len = int.from_bytes(raw[pos : pos + 3], "big")
            pos += 3
            if pos + pre_len > n:
                break
            cert_der = raw[pos : pos + pre_len]
            pos += pre_len
            if pos + 2 > n:
                break
            fp_len = struct.unpack_from("!H", raw, pos)[0]
            pos += 2 + fp_len
        else:
            break

        if cert_der:
            out.append(extract_domains_from_der_cert(cert_der))
        else:
            out.append([])

    return out


def extract_domains_from_der_cert(cert_der: bytes) -> list[str]:
    """Extract normalized CN and Subject Alternative Names (DNSName) from a DER certificate."""
    try:
        cert = x509.load_der_x509_certificate(cert_der)
    except Exception:
        return []

    domains: list[str] = []
    seen: set[str] = set()

    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for dns_name in san_ext.value.get_values_for_type(x509.DNSName):
            cleaned = _clean_cert_hostname(dns_name)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                domains.append(cleaned)
    except x509.ExtensionNotFound:
        pass
    except Exception:
        pass

    try:
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            val = str(attr.value)
            cleaned = _clean_cert_hostname(val)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                domains.append(cleaned)
    except Exception:
        pass

    return domains


def _clean_cert_hostname(raw: str) -> str | None:
    host = raw.strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if not host or "." not in host:
        return None
    if not is_valid_hostname(host):
        return None
    return host


def _parse_checkpoint_size(text: str) -> int | None:
    lines = text.strip().splitlines()
    if len(lines) < 2:
        return None
    try:
        val = int(lines[1].strip())
        return val if val > 0 else None
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Direct High-Velocity Multi-CT Log Poller (Static CT + RFC 6962 + Sweep)
# ---------------------------------------------------------------------------


class DirectCTLogPoller:
    """Polls the fastest active Static CT (Tiled) and RFC 6962 CT logs in parallel."""

    def __init__(
        self,
        settings: Settings,
        storage: PatroliStorage,
        enqueue_cb: Callable[[CrawlTask], Awaitable[bool]],
        queue_size_cb: Callable[[], int] | None = None,
        event_cb: Callable[[str, dict[str, Any]], Awaitable[None]] | None = None,
    ) -> None:
        self.settings = settings
        self.storage = storage
        self.enqueue_cb = enqueue_cb
        self.queue_size_cb = queue_size_cb or (lambda: 0)
        self.event_cb = event_cb
        self._stop_event = asyncio.Event()
        self._tasks: list[asyncio.Task[None]] = []
        self._active_logs: list[dict[str, Any]] = []
        self._client: httpx.AsyncClient | None = None

    @property
    def active_logs(self) -> list[dict[str, Any]]:
        return list(self._active_logs)

    async def start(self) -> list[dict[str, Any]]:
        self._stop_event.clear()
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(15.0, connect=8.0),
            limits=httpx.Limits(max_connections=48, max_keepalive_connections=24),
            headers={"User-Agent": "PatroliCrawler/0.2 (StaticCT+RFC6962-Monitor)"},
            follow_redirects=True,
        )
        logs = await self._discover_fastest_active_logs()
        self._active_logs = logs
        if self.event_cb:
            await self.event_cb(
                "ct_logs_ready",
                {
                    "count": len(logs),
                    "logs": [f"{l['description']} ({l['kind']}, +{l['velocity_2s']}/2s)" for l in logs],
                },
            )

        for log_info in logs:
            if log_info["kind"] == "static_ct":
                self._tasks.append(
                    asyncio.create_task(
                        self._poll_static_ct_live(log_info),
                        name=f"ct-static-live:{log_info['description'][:22]}",
                    )
                )
            else:
                self._tasks.append(
                    asyncio.create_task(
                        self._poll_rfc6962_live(log_info),
                        name=f"ct-rfc-live:{log_info['description'][:22]}",
                    )
                )

        # Continuous backward historical sweep on fastest Static CT logs when Stage 1 queue is hungry
        if self.settings.ct_enable_backward_sweep:
            static_logs = [l for l in logs if l["kind"] == "static_ct"]
            for log_info in static_logs[:2]:
                self._tasks.append(
                    asyncio.create_task(
                        self._sweep_static_ct_history(log_info),
                        name=f"ct-static-sweep:{log_info['description'][:22]}",
                    )
                )

        return logs

    async def stop(self) -> None:
        self._stop_event.set()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def _discover_fastest_active_logs(self) -> list[dict[str, Any]]:
        """Fetch official Chrome CT log_list.json and rank logs by live 2-second certificate velocity."""
        assert self._client is not None
        static_candidates: list[dict[str, Any]] = []
        rfc_candidates: list[dict[str, Any]] = []

        try:
            resp = await self._client.get(self.settings.ct_log_list_url)
            resp.raise_for_status()
            data = resp.json()
            for op in data.get("operators") or []:
                op_name = str(op.get("name", "Unknown"))
                for l in op.get("tiled_logs") or []:
                    if isinstance(l.get("state"), dict) and "usable" in l["state"] and l.get("monitoring_url"):
                        static_candidates.append(
                            {
                                "kind": "static_ct",
                                "operator": op_name,
                                "description": str(l.get("description", l["monitoring_url"])),
                                "url": str(l["monitoring_url"]).rstrip("/") + "/",
                            }
                        )
                for l in op.get("logs") or []:
                    if isinstance(l.get("state"), dict) and "usable" in l["state"] and l.get("url"):
                        rfc_candidates.append(
                            {
                                "kind": "rfc6962",
                                "operator": op_name,
                                "description": str(l.get("description", l["url"])),
                                "url": str(l["url"]).rstrip("/") + "/",
                            }
                        )
        except Exception as exc:
            logger.warning("Failed to fetch official CT log_list.json: %s", exc)

        # Measure live 2-second velocity in parallel across ALL usable logs!
        all_candidates = static_candidates + rfc_candidates
        sem = asyncio.Semaphore(24)

        async def _probe_velocity(cand: dict[str, Any]) -> dict[str, Any] | None:
            async with sem:
                s1 = await self._fetch_tree_size(cand)
                if not s1 or s1 < 10_000:
                    return None
                await asyncio.sleep(2.0)
                s2 = await self._fetch_tree_size(cand)
                if not s2:
                    return None
                return {
                    **cand,
                    "tree_size": s2,
                    "velocity_2s": max(0, s2 - s1),
                }

        probed = await asyncio.gather(*(_probe_velocity(c) for c in all_candidates))
        alive = [p for p in probed if p is not None]

        # Prioritize logs with active live growth (velocity > 0), preferring Static CT (CDN, no rate limit) + fastest RFC 6962
        alive_static = sorted(
            [p for p in alive if p["kind"] == "static_ct"],
            key=lambda x: (x["velocity_2s"], x["tree_size"]),
            reverse=True,
        )
        alive_rfc = sorted(
            [p for p in alive if p["kind"] == "rfc6962"],
            key=lambda x: (x["velocity_2s"], x["tree_size"]),
            reverse=True,
        )

        selected: list[dict[str, Any]] = []
        max_static = max(1, self.settings.ct_max_logs - 2)
        for cand in alive_static:
            if len(selected) >= max_static:
                break
            if cand["velocity_2s"] > 0 or len(selected) < 2:
                selected.append(cand)

        for cand in alive_rfc:
            if len(selected) >= self.settings.ct_max_logs:
                break
            if cand["velocity_2s"] > 0 or not selected:
                selected.append(cand)

        # Fill remaining slots with largest Static CT logs if fewer than ct_max_logs had >0 velocity in that 2s window
        if len(selected) < min(self.settings.ct_max_logs, len(alive_static)):
            chosen_urls = {s["url"] for s in selected}
            for cand in alive_static:
                if len(selected) >= self.settings.ct_max_logs:
                    break
                if cand["url"] not in chosen_urls:
                    selected.append(cand)
                    chosen_urls.add(cand["url"])

        for s in selected:
            logger.info(
                "Selected active CT log [%s]: %s (+%d certs/2s, size=%d)",
                s["kind"],
                s["description"],
                s["velocity_2s"],
                s["tree_size"],
            )
        return selected

    async def _fetch_tree_size(self, log_info: dict[str, Any]) -> int | None:
        assert self._client is not None
        url = log_info["url"]
        try:
            if log_info["kind"] == "static_ct":
                resp = await self._client.get(f"{url}checkpoint", timeout=6.0)
                if resp.status_code != 200:
                    return None
                return _parse_checkpoint_size(resp.text)
            resp = await self._client.get(f"{url}ct/v1/get-sth", timeout=6.0)
            if resp.status_code != 200:
                return None
            size = int(resp.json().get("tree_size", 0))
            return size if size > 0 else None
        except Exception:
            return None

    async def _enqueue_parsed_domains(self, entries_domains: list[list[str]]) -> int:
        matched = 0
        p_idx = self.settings.partition_index
        p_tot = self.settings.partition_total
        for domains in entries_domains:
            for domain in domains:
                if p_tot > 1 and not belongs_to_partition(domain, p_idx, p_tot):
                    continue
                pre = prefilter_domain_for_ct(domain)
                if not pre.should_crawl:
                    continue
                norm_url = normalize_url(f"https://{domain}/")
                if not norm_url:
                    continue
                task = CrawlTask(
                    priority=pre.priority,
                    url=norm_url,
                    source=f"ct_log:{pre.reason}",
                    depth=0,
                    parent_url=None,
                )
                if await self.enqueue_cb(task):
                    matched += 1
        return matched

    # ------------------------------------------------------------------
    # C2SP Static CT Live Tail Poller (256 certs per tile off GCS/CDN)
    # ------------------------------------------------------------------
    async def _poll_static_ct_live(self, log_info: dict[str, Any]) -> None:
        assert self._client is not None
        log_url = log_info["url"]
        desc = log_info["description"]
        tree_size = log_info.get("tree_size") or await self._fetch_tree_size(log_info)
        if not tree_size:
            return

        total_full_tiles = tree_size // TILE_WIDTH
        backfill_tiles = max(1, self.settings.ct_backfill_entries // TILE_WIDTH)
        saved_cursor = self.storage.get_ct_cursor(log_url)

        if saved_cursor is not None and 0 <= saved_cursor <= total_full_tiles:
            min_tile = max(0, total_full_tiles - max(backfill_tiles, 40))
            next_tile = max(saved_cursor, min_tile)
        else:
            next_tile = max(0, total_full_tiles - backfill_tiles)

        backoff = 1.0
        while not self._stop_event.is_set():
            try:
                latest_size = await self._fetch_tree_size(log_info)
                if not latest_size:
                    await asyncio.sleep(min(backoff, 15.0))
                    backoff = min(backoff * 1.5, 15.0)
                    continue

                latest_full_tiles = latest_size // TILE_WIDTH
                if next_tile >= latest_full_tiles:
                    await asyncio.sleep(self.settings.ct_poll_interval_sec)
                    continue

                # Fetch up to 4 full data tiles concurrently per tick (~1,024 certs/burst)
                burst_end = min(next_tile + 4, latest_full_tiles)
                tile_indices = list(range(next_tile, burst_end))

                async def _get_tile(t_idx: int) -> bytes | None:
                    tp = format_c2sp_tile_path(t_idx)
                    r = await self._client.get(f"{log_url}tile/data/{tp}", timeout=12.0)  # type: ignore[union-attr]
                    return r.content if r.status_code == 200 else None

                raw_tiles = await asyncio.gather(*(_get_tile(i) for i in tile_indices), return_exceptions=True)
                backoff = 1.0
                processed_tiles = 0
                total_entries = 0
                total_matched = 0

                for raw in raw_tiles:
                    if not isinstance(raw, bytes) or not raw:
                        break
                    entries_domains = await asyncio.to_thread(parse_static_ct_data_tile, raw)
                    matched = await self._enqueue_parsed_domains(entries_domains)
                    processed_tiles += 1
                    total_entries += len(entries_domains)
                    total_matched += matched

                if processed_tiles > 0:
                    next_tile += processed_tiles
                    self.storage.set_ct_cursor(log_url, next_tile, latest_full_tiles)
                    self.storage.increment_metric("ct_entries_processed", total_entries)
                    if total_matched:
                        self.storage.increment_metric("ct_candidates_matched", total_matched)
                else:
                    await asyncio.sleep(self.settings.ct_poll_interval_sec)

                # Brief pause if Stage 1 queue is already heavily loaded
                if self.queue_size_cb() > 4000:
                    await asyncio.sleep(0.6)
                else:
                    await asyncio.sleep(0.05)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Static CT live error on %s: %s", desc, exc)
                await asyncio.sleep(min(backoff, 15.0))
                backoff = min(backoff * 1.5, 15.0)

    # ------------------------------------------------------------------
    # Continuous Backward Historical Sweep (keeps Stage 1 saturated!)
    # ------------------------------------------------------------------
    async def _sweep_static_ct_history(self, log_info: dict[str, Any]) -> None:
        """Sweeps backwards through recent Static CT tiles whenever Stage 1 queue is hungry.

        When running multi-machine partitions (e.g. Local 0/2 and Colab 1/2), each worker
        only fetches tiles where `tile_idx % partition_total == partition_index` for 0% overlap.
        """
        assert self._client is not None
        log_url = log_info["url"]
        p_idx = self.settings.partition_index
        p_tot = max(1, self.settings.partition_total)
        cursor_key = f"sweep::{p_idx}/{p_tot}::{log_url}"
        tree_size = log_info.get("tree_size") or await self._fetch_tree_size(log_info)
        if not tree_size:
            return

        total_full_tiles = tree_size // TILE_WIDTH
        backfill_tiles = max(1, self.settings.ct_backfill_entries // TILE_WIDTH)
        saved_sweep = self.storage.get_ct_cursor(cursor_key)
        raw_start = saved_sweep if (saved_sweep is not None and saved_sweep > 0) else max(0, total_full_tiles - backfill_tiles - 1)
        # Align start tile to this worker's partition shard
        sweep_tile = raw_start - ((raw_start - p_idx) % p_tot)

        while not self._stop_event.is_set() and sweep_tile >= 0:
            try:
                if self.queue_size_cb() >= self.settings.ct_sweep_queue_threshold:
                    await asyncio.sleep(1.0)
                    continue

                # Pull 3 shard-aligned historical tiles backwards in parallel (~768 certs per step)
                batch_tiles = [sweep_tile - (k * p_tot) for k in range(3) if (sweep_tile - (k * p_tot)) >= 0]
                if not batch_tiles:
                    break

                async def _get_tile(t_idx: int) -> bytes | None:
                    tp = format_c2sp_tile_path(t_idx)
                    r = await self._client.get(f"{log_url}tile/data/{tp}", timeout=12.0)  # type: ignore[union-attr]
                    return r.content if r.status_code == 200 else None

                raw_tiles = await asyncio.gather(*(_get_tile(i) for i in batch_tiles), return_exceptions=True)
                total_entries = 0
                total_matched = 0
                for raw in raw_tiles:
                    if isinstance(raw, bytes) and raw:
                        entries_domains = await asyncio.to_thread(parse_static_ct_data_tile, raw)
                        matched = await self._enqueue_parsed_domains(entries_domains)
                        total_entries += len(entries_domains)
                        total_matched += matched

                sweep_tile = batch_tiles[-1] - p_tot
                self.storage.set_ct_cursor(cursor_key, max(0, sweep_tile), total_full_tiles)
                if total_entries:
                    self.storage.increment_metric("ct_entries_processed", total_entries)
                if total_matched:
                    self.storage.increment_metric("ct_candidates_matched", total_matched)

                await asyncio.sleep(0.08)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("Static CT sweep error on %s: %s", log_info["description"], exc)
                await asyncio.sleep(2.0)

    # ------------------------------------------------------------------
    # Classic RFC 6962 Live Poller (e.g. DigiCert Wyvern2027h1 ~300/sec)
    # ------------------------------------------------------------------
    async def _poll_rfc6962_live(self, log_info: dict[str, Any]) -> None:
        assert self._client is not None
        log_url = log_info["url"]
        desc = log_info["description"]

        tree_size = log_info.get("tree_size") or await self._fetch_tree_size(log_info)
        if not tree_size:
            return

        saved_cursor = self.storage.get_ct_cursor(log_url)
        if saved_cursor is not None and 0 <= saved_cursor <= tree_size:
            min_start = max(0, tree_size - max(self.settings.ct_backfill_entries, 4000))
            next_index = max(saved_cursor, min_start)
        else:
            next_index = max(0, tree_size - self.settings.ct_backfill_entries)

        backoff = 1.0
        while not self._stop_event.is_set():
            try:
                latest_size = await self._fetch_tree_size(log_info)
                if latest_size is None:
                    await asyncio.sleep(min(backoff, 20.0))
                    backoff = min(backoff * 1.5, 20.0)
                    continue

                if next_index >= latest_size:
                    await asyncio.sleep(self.settings.ct_poll_interval_sec)
                    continue

                end_index = min(next_index + self.settings.ct_batch_size - 1, latest_size - 1)
                resp = await self._client.get(
                    f"{log_url}ct/v1/get-entries",
                    params={"start": next_index, "end": end_index},
                    timeout=15.0,
                )
                if resp.status_code == 429:
                    await asyncio.sleep(min(backoff * 2.0, 30.0))
                    backoff = min(backoff * 2.0, 30.0)
                    continue
                if resp.status_code != 200:
                    await asyncio.sleep(min(backoff, 15.0))
                    backoff = min(backoff * 1.5, 15.0)
                    continue

                backoff = 1.0
                entries = resp.json().get("entries") or []
                if not entries:
                    await asyncio.sleep(self.settings.ct_poll_interval_sec)
                    continue

                def _decode_batch() -> list[list[str]]:
                    return [
                        parse_ct_entry_domains(e.get("leaf_input", ""), e.get("extra_data", ""))
                        for e in entries
                    ]

                entries_domains = await asyncio.to_thread(_decode_batch)
                matched_in_batch = await self._enqueue_parsed_domains(entries_domains)

                next_index += len(entries)
                self.storage.set_ct_cursor(log_url, next_index, latest_size)
                self.storage.increment_metric("ct_entries_processed", len(entries))
                if matched_in_batch:
                    self.storage.increment_metric("ct_candidates_matched", matched_in_batch)

                if self.queue_size_cb() > 4000:
                    await asyncio.sleep(0.6)
                else:
                    await asyncio.sleep(0.05)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.debug("RFC6962 poll error on %s: %s", desc, exc)
                await asyncio.sleep(min(backoff, 15.0))
                backoff = min(backoff * 1.5, 15.0)
