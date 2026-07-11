"""
Shared helpers: saving uploaded captures to disk, running an analysis module
safely (catching exceptions so one broken module never crashes the app),
and caching results so re-visiting a tab doesn't re-parse the pcap.

Performance note (packet preloading)
-------------------------------------
Every pcapper analyze_*() function reads packets via pcapper.pcap_cache.
get_reader(path, ...). If nothing else is in play, get_reader() re-opens the
file and re-dissects every packet with Scapy from scratch - and it does this
independently for *every* analyzer that touches the file. The Overview tab
alone fans out into ~25-30 analyzer calls, so without sharing one parse, a
single Overview render can re-read the whole capture ~25-30 times, and a
DNS/HTTP/FTP tab click each re-reads it again on top of that.

pcapper already has the fix for this built in: pcap_cache.set_forced_packet_view()
registers a packet list for a given path, and get_reader() always checks that
registry *first*, before doing anything else - so every analyzer, including
ones buried in nested calls (analyze_files -> analyze_nfs/analyze_aim, the
~28 Overview sub-analyzers, etc.), transparently reuses it with no per-module
code changes required. The CLI already does this for chained steps; this app
previously did not, which was the main cause of slow uploads and slow tab
switches. preload_packets() below wires the same pattern into the Dash app.
"""
from __future__ import annotations

import base64
import traceback
import uuid
from pathlib import Path
from typing import Any

import diskcache

from pcapper.coloring import set_color_override
from pcapper.pcap_cache import (
    PcapMeta,
    clear_forced_packet_view,
    load_packets,
    set_forced_packet_view,
)

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "data" / "uploads"
CACHE_DIR = BASE_DIR / "data" / "cache"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)

# Cap how large an uploaded capture can be (MB). Adjust freely.
MAX_UPLOAD_MB = 500

# Cap how large a capture can be (MB) before we skip whole-file packet
# preloading and fall back to pcapper's normal per-analyzer disk reads.
# Below this size we hold the fully-parsed packet list in memory for the
# session, which is what lets every tab switch be instant after the first
# load. Above it, each module still works correctly, just without the
# shared-parse speedup (very large files trade upload-time RAM for safety).
PRELOAD_MAX_MB = 500

# diskcache survives app restarts and works correctly even if you later run
# the app under multiple Gunicorn workers (unlike a plain in-memory dict).
_cache = diskcache.Cache(str(CACHE_DIR))

# Paths that currently have a forced packet view registered, so a new
# upload can release the previous file's parsed packets instead of letting
# them pile up in memory for the lifetime of the server process.
_forced_view_paths: set[Path] = set()


def save_upload(filename: str, contents: str) -> tuple[Path, int]:
    """Decode a dcc.Upload base64 payload and write it to disk under a
    random, collision-free name. Returns (path, size_bytes)."""
    header, b64data = contents.split(",", 1)
    raw = base64.b64decode(b64data)
    size_mb = len(raw) / (1024 * 1024)
    if size_mb > MAX_UPLOAD_MB:
        raise ValueError(
            f"File is {size_mb:.1f} MB, which is over the {MAX_UPLOAD_MB} MB "
            "limit configured in utils.py (MAX_UPLOAD_MB)."
        )
    safe_name = Path(filename).name  # strip any path components
    unique_name = f"{uuid.uuid4().hex}__{safe_name}"
    dest = UPLOAD_DIR / unique_name
    dest.write_bytes(raw)
    return dest, len(raw)


def release_preloaded(path: Path | str) -> None:
    """Drop the forced packet view for `path`, if one is registered.

    Call this when a path is no longer the active capture (e.g. right
    before registering a new upload's view) so the previous file's parsed
    packets - which can be tens of thousands of Scapy Packet objects - are
    freed instead of accumulating in memory for every file a person has
    ever uploaded in this server process's lifetime.
    """
    p = Path(path)
    if p in _forced_view_paths:
        clear_forced_packet_view(p)
        _forced_view_paths.discard(p)


def preload_packets(
    path: Path, *, show_status: bool = False
) -> tuple[list[object] | None, "PcapMeta | None"]:
    """Parse `path` with Scapy exactly once and make the result available
    to every analyzer for the rest of this file's lifetime in the app.

    Returns (packets, meta) on success - the same pair every analyze_*()
    call would otherwise have re-derived on its own - or (None, None) if
    the file is over PRELOAD_MAX_MB or fails to parse (callers should treat
    that as "fall back to normal per-analyzer reads", not as an error: each
    module still works without preloading, just slower).
    """
    try:
        size_mb = path.stat().st_size / (1024 * 1024)
    except Exception:
        size_mb = 0

    if size_mb > PRELOAD_MAX_MB:
        return None, None

    try:
        packets, meta = load_packets(path, show_status=show_status)
    except Exception:
        return None, None

    set_forced_packet_view(path, packets, meta)
    _forced_view_paths.add(Path(path))
    return packets, meta


def cache_key(file_path: str, step: str, extra: tuple = ()) -> str:
    return f"{file_path}::{step}::{extra}"


def run_module(
    analyze_fn,
    render_fn,
    path: Path,
    *,
    args: tuple = (),
    kwargs: dict | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Run one analyze_*()/render_*_summary() pair safely.

    Returns a dict: {"ok": True, "text": "..."} on success, or
    {"ok": False, "error": "..."} on failure. Never raises.
    """
    kwargs = kwargs or {}
    key = cache_key(str(path), analyze_fn.__name__, (args, tuple(sorted(kwargs.items()))))

    if use_cache and key in _cache:
        return _cache[key]

    try:
        set_color_override(True)  # force pcapper's ANSI colors for our HTML renderer
        summary = analyze_fn(path, *args, show_status=False, **kwargs)
        text = render_fn(summary)
        result = {"ok": True, "text": text}
    except Exception as exc:  # noqa: BLE001 - we want to catch *everything* here
        result = {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "traceback": traceback.format_exc(),
        }
    finally:
        set_color_override(None)  # restore default auto-detection

    if use_cache:
        _cache.set(key, result, expire=3600)  # 1 hour TTL is plenty for a UI session
    return result


def clear_cache_for(path: str) -> None:
    for key in list(_cache.iterkeys()):
        if isinstance(key, str) and key.startswith(f"{path}::"):
            del _cache[key]


def human_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} {unit}"
        size /= 1024
    return f"{size:.1f} PB"
