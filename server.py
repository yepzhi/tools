#!/usr/bin/env python3
"""
Maigret OSINT API Server for Yepzhi Tools (Hugging Face Space).

Exposes paginated Maigret username search under /api/maigret/*
(public profiles only, strict concurrency, timeouts, and rate limits).
"""

import asyncio
import io
import logging
import os
import re
import time
from collections import defaultdict, deque
from contextlib import redirect_stdout
from typing import Any, Dict, List, Tuple

from aiohttp import web

import maigret
from maigret.checking import maigret as maigret_search
from maigret.result import MaigretCheckStatus
from maigret.sites import MaigretDatabase, MaigretSite

# ---------------------------------------------------------------------------
# Configuration & Responsible-Use Limits
# ---------------------------------------------------------------------------
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "7860"))

MIN_LIMIT = 10
MAX_LIMIT = int(os.environ.get("MAIGRET_MAX_LIMIT", "500"))
MAX_TOTAL_SITES = int(os.environ.get("MAIGRET_MAX_TOTAL_SITES", "3000"))
DEFAULT_TOP_SITES = 100

SITE_TIMEOUT_SEC = int(os.environ.get("MAIGRET_SITE_TIMEOUT", "6"))
GLOBAL_TIMEOUT_SEC = int(os.environ.get("MAIGRET_GLOBAL_TIMEOUT", "55"))
MAX_CONNECTIONS_PER_SCAN = int(os.environ.get("MAIGRET_MAX_CONNECTIONS", "50"))
MAX_CONCURRENT_SCANS = int(os.environ.get("MAIGRET_MAX_CONCURRENT", "2"))

# Rate limit tuned so multi-username full scans (up to 5 usernames × 7 passes /
# 3000 sites = 35 requests / 15000 sites) never self-block, while still capping
# sustained abuse per IP within the rolling window.
RATE_LIMIT_MAX_REQUESTS = int(os.environ.get("MAIGRET_RATE_LIMIT_MAX", "45"))
RATE_LIMIT_MAX_SITES = int(os.environ.get("MAIGRET_RATE_LIMIT_MAX_SITES", "16000"))
RATE_LIMIT_WINDOW_SEC = int(os.environ.get("MAIGRET_RATE_LIMIT_WINDOW", "300"))

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")
EMAIL_RE = re.compile(
    r"(?:mailto:)?([a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24})",
    re.IGNORECASE,
)
EMAIL_IGNORED_TLDS = frozenset(
    {
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "svg",
        "ico",
        "bmp",
        "css",
        "js",
        "mjs",
        "map",
        "woff",
        "woff2",
        "ttf",
        "eot",
        "mp4",
        "mp3",
        "wav",
        "pdf",
    }
)

# Fields safe to surface from Maigret public profile parsing
SAFE_METADATA_KEYS = (
    "fullname",
    "name",
    "email",
    "bio",
    "location",
    "country",
    "company",
    "created_at",
    "followers_count",
    "following_count",
    "website",
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("yepzhi-maigret-api")
maigret_logger = logging.getLogger("maigret-worker")
maigret_logger.setLevel(logging.ERROR)

# ---------------------------------------------------------------------------
# Global State
# ---------------------------------------------------------------------------
db: MaigretDatabase | None = None
ranked_sites_ordered: List[Tuple[str, MaigretSite]] = []
scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
# Per-IP rolling history of (timestamp, sites_requested)
ip_requests: Dict[str, deque] = defaultdict(deque)


def load_maigret_db() -> Tuple[MaigretDatabase, List[Tuple[str, MaigretSite]]]:
    """Load Maigret's built-in site database once and precompute ranked order."""
    data_path = os.path.join(maigret.__path__[0], "resources", "data.json")
    database = MaigretDatabase()
    # Silence verbose stdout messages about engine field overrides during load
    with redirect_stdout(io.StringIO()):
        database.load_from_path(data_path)

    # Precompute enabled username sites ordered by Alexa rank ascending
    ordered = list(database.ranked_sites_dict(disabled=False).items())
    logger.info(
        "Loaded Maigret database (%d total entries, %d enabled ranked sites) from %s",
        len(database.sites),
        len(ordered),
        data_path,
    )
    return database, ordered


def get_client_ip(request: web.Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote or "unknown"


def check_rate_limit(client_ip: str, requested_sites: int) -> Tuple[bool, str]:
    """Return (allowed, reason) using both request-count and site-budget caps."""
    now = time.monotonic()
    bucket = ip_requests[client_ip]
    while bucket and (now - bucket[0][0]) > RATE_LIMIT_WINDOW_SEC:
        bucket.popleft()

    if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
        return (
            False,
            "Rate limit exceeded (too many requests). Please wait a few minutes.",
        )

    sites_used = sum(entry[1] for entry in bucket)
    if (sites_used + requested_sites) > RATE_LIMIT_MAX_SITES:
        return (
            False,
            "Rate limit exceeded (site scan budget reached). Please wait a few minutes.",
        )

    bucket.append((now, requested_sites))
    return True, ""


def extract_public_emails(ids_data: Any) -> List[str]:
    """
    Recursively extract public email addresses present in Maigret metadata
    values (email fields, bios, descriptions, mailto: links, etc.).
    Never invents or guesses addresses; only returns emails explicitly present.
    """
    found: List[str] = []
    seen: set[str] = set()

    def _walk(value: Any, depth: int = 0) -> None:
        if value is None or depth > 6:
            return
        if isinstance(value, str):
            for match in EMAIL_RE.finditer(value):
                candidate = match.group(1).strip().strip(".,;:!?)>\"'")
                if not candidate or ".." in candidate:
                    continue
                local, _, domain = candidate.partition("@")
                if (
                    not local
                    or not domain
                    or local.startswith(".")
                    or local.endswith(".")
                    or domain.startswith(".")
                    or domain.endswith(".")
                    or domain.startswith("-")
                ):
                    continue
                tld = domain.rsplit(".", 1)[-1].lower()
                if tld in EMAIL_IGNORED_TLDS:
                    continue
                normalized = candidate.lower()
                if normalized not in seen:
                    seen.add(normalized)
                    found.append(normalized)
        elif isinstance(value, dict):
            for v in value.values():
                _walk(v, depth + 1)
        elif isinstance(value, (list, tuple, set)):
            for item in value:
                _walk(item, depth + 1)

    _walk(ids_data)
    return found


def extract_safe_metadata(ids_data: Any) -> Dict[str, str]:
    """Extract a concise, sanitized subset of public profile metadata."""
    if not isinstance(ids_data, dict):
        return {}
    cleaned: Dict[str, str] = {}
    for key in SAFE_METADATA_KEYS:
        val = ids_data.get(key)
        if val is None:
            continue
        if isinstance(val, (list, dict)):
            continue
        text = str(val).strip()
        if not text:
            continue
        if len(text) > 160:
            text = text[:157] + "..."
        cleaned[key] = text
    return cleaned


def cors_headers() -> Dict[str, str]:
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
    }


@web.middleware
async def cors_middleware(request: web.Request, handler):
    if request.method == "OPTIONS":
        return web.Response(status=204, headers=cors_headers())
    response = await handler(request)
    for k, v in cors_headers().items():
        response.headers[k] = v
    return response


# ---------------------------------------------------------------------------
# Health & Root Endpoints
# ---------------------------------------------------------------------------
def build_health_payload() -> Dict[str, Any]:
    total_available = min(len(ranked_sites_ordered), MAX_TOTAL_SITES)
    return {
        "status": "ok",
        "engine": "maigret",
        "version": getattr(maigret, "__version__", "unknown"),
        "sites_loaded": len(db.sites) if db else 0,
        "sites_enabled": len(ranked_sites_ordered),
        "max_scannable_sites": total_available,
        "limits": {
            "min_limit": MIN_LIMIT,
            "max_limit": MAX_LIMIT,
            "max_total_sites": MAX_TOTAL_SITES,
            "default_top_sites": DEFAULT_TOP_SITES,
            "site_timeout_sec": SITE_TIMEOUT_SEC,
            "global_timeout_sec": GLOBAL_TIMEOUT_SEC,
            "max_concurrent_scans": MAX_CONCURRENT_SCANS,
            "rate_limit_max_requests": RATE_LIMIT_MAX_REQUESTS,
            "rate_limit_max_sites": RATE_LIMIT_MAX_SITES,
            "rate_limit_window_sec": RATE_LIMIT_WINDOW_SEC,
        },
    }


async def handle_root(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "service": "yepzhi-osint-maigret",
            "status": "ok",
            "engine": "maigret",
            "version": getattr(maigret, "__version__", "unknown"),
            "endpoints": [
                "GET /health",
                "GET /api/maigret/health",
                "POST /api/maigret/search",
            ],
        }
    )


async def handle_maigret_health(request: web.Request) -> web.Response:
    return web.json_response(build_health_payload())


# ---------------------------------------------------------------------------
# Maigret Paginated Search Endpoint
# ---------------------------------------------------------------------------
def parse_slice_params(payload: Dict[str, Any], total_available: int) -> Tuple[int, int]:
    """
    Parse pagination parameters with backward compatibility for `top_sites`.
    - Supports `{offset, limit}` (0-based offset, clamped to MAX_TOTAL_SITES).
    - Falls back to `{top_sites}` when `offset` and `limit` are omitted.
    """
    has_offset = "offset" in payload and payload.get("offset") is not None
    has_limit = "limit" in payload and payload.get("limit") is not None

    if has_offset or has_limit:
        try:
            offset = int(payload.get("offset", 0))
        except (TypeError, ValueError):
            offset = 0
        try:
            limit = int(payload.get("limit", payload.get("top_sites", DEFAULT_TOP_SITES)))
        except (TypeError, ValueError):
            limit = DEFAULT_TOP_SITES
    else:
        offset = 0
        try:
            limit = int(payload.get("top_sites", DEFAULT_TOP_SITES))
        except (TypeError, ValueError):
            limit = DEFAULT_TOP_SITES

    max_offset = max(0, total_available - 1) if total_available > 0 else 0
    offset = max(0, min(max_offset, offset))
    limit = max(MIN_LIMIT, min(MAX_LIMIT, limit))
    return offset, limit


async def handle_maigret_search(request: web.Request) -> web.Response:
    if db is None or not ranked_sites_ordered:
        return web.json_response(
            {"error": "Maigret database not initialized"}, status=503
        )

    try:
        payload = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    if not isinstance(payload, dict):
        return web.json_response({"error": "JSON body must be an object"}, status=400)

    username = str(payload.get("username", "")).strip()
    if not username or not USERNAME_RE.match(username):
        return web.json_response(
            {
                "error": "Invalid username. Use 2-64 characters: letters, numbers, '.', '_' or '-'.",
            },
            status=400,
        )

    total_available = min(len(ranked_sites_ordered), MAX_TOTAL_SITES)
    offset, limit = parse_slice_params(payload, total_available)
    slice_end = min(offset + limit, total_available)
    batch_items = ranked_sites_ordered[offset:slice_end]
    sites_dict = dict(batch_items)
    sites_checked = len(sites_dict)

    client_ip = get_client_ip(request)
    allowed, rate_msg = check_rate_limit(client_ip, sites_checked)
    if not allowed:
        return web.json_response({"error": rate_msg}, status=429)

    parse_metadata = bool(payload.get("parse_metadata", True))

    # Acquire concurrency slot with short wait so we fail fast under load
    try:
        await asyncio.wait_for(scan_semaphore.acquire(), timeout=10.0)
    except asyncio.TimeoutError:
        return web.json_response(
            {
                "error": "Maigret engine is busy with other scans. Please retry in a few seconds.",
                "retryable": True,
            },
            status=503,
        )

    started = time.monotonic()
    truncated = False
    output_container: Dict[str, Any] = {}

    try:
        try:
            raw_results = await asyncio.wait_for(
                maigret_search(
                    username=username,
                    site_dict=sites_dict,
                    logger=maigret_logger,
                    timeout=SITE_TIMEOUT_SEC,
                    is_parsing_enabled=parse_metadata,
                    is_enrich_enabled=False,
                    max_connections=MAX_CONNECTIONS_PER_SCAN,
                    no_progressbar=True,
                    retries=0,
                    output_container=output_container,
                ),
                timeout=GLOBAL_TIMEOUT_SEC,
            )
        except asyncio.TimeoutError:
            truncated = True
            raw_results = output_container

        matches: List[Dict[str, Any]] = []
        for site_name, data in (raw_results or {}).items():
            status_obj = data.get("status") if isinstance(data, dict) else None
            if status_obj is None:
                continue
            status_val = getattr(status_obj, "status", None)
            if status_val != MaigretCheckStatus.CLAIMED:
                continue

            url = data.get("url_user") or getattr(status_obj, "site_url_user", "") or ""
            if not url:
                continue

            site_obj = data.get("site")
            tags = list(getattr(status_obj, "tags", []) or [])
            rank = getattr(site_obj, "alexa_rank", None)
            ids_data = getattr(status_obj, "ids_data", None)

            matches.append(
                {
                    "site": site_name,
                    "url": url,
                    "status": "CLAIMED",
                    "tags": tags[:5],
                    "rank": rank if isinstance(rank, int) else 9999999,
                    "metadata": extract_safe_metadata(ids_data),
                    "emails": extract_public_emails(ids_data),
                }
            )

        matches.sort(key=lambda item: (item["rank"], item["site"].lower()))
        elapsed = round(time.monotonic() - started, 2)
        has_more = slice_end < total_available

        return web.json_response(
            {
                "engine": "maigret",
                "version": getattr(maigret, "__version__", "unknown"),
                "username": username,
                "offset": offset,
                "limit": limit,
                "range_start": offset + 1 if sites_checked > 0 else 0,
                "range_end": slice_end,
                "total_available": total_available,
                "has_more": has_more,
                "next_offset": slice_end if has_more else None,
                "sites_checked": sites_checked,
                "found_count": len(matches),
                "elapsed_seconds": elapsed,
                "truncated": truncated,
                "results": matches,
            }
        )
    except Exception as exc:
        logger.exception(
            "Maigret scan error for username=%s offset=%d limit=%d",
            username,
            offset,
            limit,
        )
        return web.json_response(
            {"error": f"Maigret scan failed: {exc.__class__.__name__}"},
            status=500,
        )
    finally:
        scan_semaphore.release()


async def on_startup(app: web.Application) -> None:
    global db, ranked_sites_ordered
    db, ranked_sites_ordered = load_maigret_db()


def create_app() -> web.Application:
    app = web.Application(
        middlewares=[cors_middleware], client_max_size=2 * 1024 * 1024
    )
    app.on_startup.append(on_startup)

    app.router.add_get("/", handle_root)
    app.router.add_get("/health", handle_maigret_health)
    app.router.add_get("/api/maigret/health", handle_maigret_health)
    app.router.add_post("/api/maigret/search", handle_maigret_search)
    return app


if __name__ == "__main__":
    logger.info("Starting Yepzhi Maigret OSINT API on %s:%s", HOST, PORT)
    web.run_app(create_app(), host=HOST, port=PORT)
