#!/usr/bin/env python3
"""
Unified OSINT Gateway for Yepzhi Tools (Hugging Face Space).

- Exposes Maigret username search API under /api/maigret/*
  (public profiles only, strict concurrency, timeouts, and rate limits).
- Transparently proxies all other routes (/get_settings, /save_settings,
  /analyze_string, etc.) to the local qeeqbox/social-analyzer server so the
  existing Social Analyzer flow remains 100% intact.
"""

import asyncio
import io
import logging
import os
import re
import time
from collections import defaultdict, deque
from contextlib import redirect_stdout
from typing import Any, Dict, List

import aiohttp
from aiohttp import web

import maigret
from maigret.checking import maigret as maigret_search
from maigret.result import MaigretCheckStatus
from maigret.sites import MaigretDatabase

# ---------------------------------------------------------------------------
# Configuration & Responsible-Use Limits
# ---------------------------------------------------------------------------
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "7860"))
SOCIAL_ANALYZER_URL = os.environ.get("SOCIAL_ANALYZER_URL", "http://127.0.0.1:7861").rstrip("/")

MAX_TOP_SITES = int(os.environ.get("MAIGRET_MAX_TOP_SITES", "250"))
MIN_TOP_SITES = 10
DEFAULT_TOP_SITES = 100
SITE_TIMEOUT_SEC = int(os.environ.get("MAIGRET_SITE_TIMEOUT", "8"))
GLOBAL_TIMEOUT_SEC = int(os.environ.get("MAIGRET_GLOBAL_TIMEOUT", "55"))
MAX_CONNECTIONS_PER_SCAN = int(os.environ.get("MAIGRET_MAX_CONNECTIONS", "30"))
MAX_CONCURRENT_SCANS = int(os.environ.get("MAIGRET_MAX_CONCURRENT", "2"))

RATE_LIMIT_MAX_REQUESTS = int(os.environ.get("MAIGRET_RATE_LIMIT_MAX", "10"))
RATE_LIMIT_WINDOW_SEC = int(os.environ.get("MAIGRET_RATE_LIMIT_WINDOW", "300"))

USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{2,64}$")

# Fields safe to surface from Maigret public profile parsing
SAFE_METADATA_KEYS = (
    "fullname",
    "name",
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
logger = logging.getLogger("yepzhi-osint-gateway")
maigret_logger = logging.getLogger("maigret-worker")
maigret_logger.setLevel(logging.ERROR)

# ---------------------------------------------------------------------------
# Global State
# ---------------------------------------------------------------------------
db: MaigretDatabase | None = None
scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)
ip_requests: Dict[str, deque] = defaultdict(deque)


def load_maigret_db() -> MaigretDatabase:
    """Load Maigret's built-in public site database once at startup."""
    data_path = os.path.join(maigret.__path__[0], "resources", "data.json")
    database = MaigretDatabase()
    # Silence verbose stdout messages about engine field overrides during load
    with redirect_stdout(io.StringIO()):
        database.load_from_path(data_path)
    logger.info("Loaded Maigret database (%d total entries) from %s", len(database.sites), data_path)
    return database


def get_client_ip(request: web.Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote or "unknown"


def check_rate_limit(client_ip: str) -> bool:
    """Return True if request is allowed, False if rate-limited."""
    now = time.monotonic()
    bucket = ip_requests[client_ip]
    while bucket and (now - bucket[0]) > RATE_LIMIT_WINDOW_SEC:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
        return False
    bucket.append(now)
    return True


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
    if request.method == "OPTIONS" and request.path.startswith("/api/maigret"):
        return web.Response(status=204, headers=cors_headers())
    response = await handler(request)
    if request.path.startswith("/api/maigret"):
        for k, v in cors_headers().items():
            response.headers[k] = v
    return response


# ---------------------------------------------------------------------------
# Maigret Endpoints
# ---------------------------------------------------------------------------
async def handle_maigret_health(request: web.Request) -> web.Response:
    return web.json_response(
        {
            "status": "ok",
            "engine": "maigret",
            "version": getattr(maigret, "__version__", "unknown"),
            "sites_loaded": len(db.sites) if db else 0,
            "limits": {
                "min_top_sites": MIN_TOP_SITES,
                "max_top_sites": MAX_TOP_SITES,
                "default_top_sites": DEFAULT_TOP_SITES,
                "site_timeout_sec": SITE_TIMEOUT_SEC,
                "global_timeout_sec": GLOBAL_TIMEOUT_SEC,
                "max_concurrent_scans": MAX_CONCURRENT_SCANS,
            },
        }
    )


async def handle_maigret_search(request: web.Request) -> web.Response:
    if db is None:
        return web.json_response({"error": "Maigret database not initialized"}, status=503)

    client_ip = get_client_ip(request)
    if not check_rate_limit(client_ip):
        return web.json_response(
            {
                "error": "Rate limit exceeded. Please wait a few minutes before running another scan.",
            },
            status=429,
        )

    try:
        payload = await request.json()
    except Exception:
        return web.json_response({"error": "Invalid JSON body"}, status=400)

    username = str(payload.get("username", "")).strip()
    if not username or not USERNAME_RE.match(username):
        return web.json_response(
            {
                "error": "Invalid username. Use 2-64 characters: letters, numbers, '.', '_' or '-'.",
            },
            status=400,
        )

    try:
        top_sites = int(payload.get("top_sites", DEFAULT_TOP_SITES))
    except (TypeError, ValueError):
        top_sites = DEFAULT_TOP_SITES
    top_sites = max(MIN_TOP_SITES, min(MAX_TOP_SITES, top_sites))

    parse_metadata = bool(payload.get("parse_metadata", True))

    # Acquire concurrency slot with short wait so we fail fast under load
    try:
        await asyncio.wait_for(scan_semaphore.acquire(), timeout=5.0)
    except asyncio.TimeoutError:
        return web.json_response(
            {"error": "Maigret engine is busy with other scans. Please retry in a few seconds."},
            status=429,
        )

    started = time.monotonic()
    truncated = False
    output_container: Dict[str, Any] = {}

    try:
        sites = db.ranked_sites_dict(top=top_sites)
        sites_checked = len(sites)

        try:
            raw_results = await asyncio.wait_for(
                maigret_search(
                    username=username,
                    site_dict=sites,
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
                }
            )

        matches.sort(key=lambda item: (item["rank"], item["site"].lower()))
        elapsed = round(time.monotonic() - started, 2)

        return web.json_response(
            {
                "engine": "maigret",
                "version": getattr(maigret, "__version__", "unknown"),
                "username": username,
                "sites_checked": sites_checked,
                "found_count": len(matches),
                "elapsed_seconds": elapsed,
                "truncated": truncated,
                "results": matches,
            }
        )
    except Exception as exc:
        logger.exception("Maigret scan error for username=%s", username)
        return web.json_response(
            {"error": f"Maigret scan failed: {exc.__class__.__name__}"},
            status=500,
        )
    finally:
        scan_semaphore.release()


# ---------------------------------------------------------------------------
# Transparent Reverse Proxy to Social Analyzer
# ---------------------------------------------------------------------------
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
}


async def handle_proxy(request: web.Request) -> web.StreamResponse:
    if not SOCIAL_ANALYZER_URL:
        return web.json_response(
            {"error": "Social Analyzer upstream is not configured"},
            status=502,
        )

    target_url = f"{SOCIAL_ANALYZER_URL}{request.rel_url}"
    req_headers = {
        k: v for k, v in request.headers.items() if k.lower() not in HOP_BY_HOP_HEADERS
    }
    body = await request.read()

    session: aiohttp.ClientSession = request.app["proxy_session"]
    try:
        async with session.request(
            method=request.method,
            url=target_url,
            headers=req_headers,
            data=body if body else None,
            allow_redirects=False,
        ) as upstream_resp:
            resp_headers = {
                k: v
                for k, v in upstream_resp.headers.items()
                if k.lower() not in HOP_BY_HOP_HEADERS
            }
            payload = await upstream_resp.read()
            return web.Response(
                status=upstream_resp.status,
                headers=resp_headers,
                body=payload,
            )
    except aiohttp.ClientError as exc:
        logger.warning("Proxy error forwarding %s %s: %s", request.method, request.rel_url, exc)
        return web.json_response(
            {"error": "Social Analyzer backend is starting up or unavailable"},
            status=502,
            headers=cors_headers(),
        )


async def on_startup(app: web.Application) -> None:
    global db
    db = load_maigret_db()
    timeout = aiohttp.ClientTimeout(total=180, connect=10)
    app["proxy_session"] = aiohttp.ClientSession(timeout=timeout)


async def on_cleanup(app: web.Application) -> None:
    session = app.get("proxy_session")
    if session:
        await session.close()


def create_app() -> web.Application:
    app = web.Application(middlewares=[cors_middleware], client_max_size=2 * 1024 * 1024)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)

    app.router.add_get("/api/maigret/health", handle_maigret_health)
    app.router.add_post("/api/maigret/search", handle_maigret_search)
    app.router.add_route("*", "/{tail:.*}", handle_proxy)
    return app


if __name__ == "__main__":
    logger.info(
        "Starting Yepzhi OSINT Gateway on %s:%s (upstream Social Analyzer: %s)",
        HOST,
        PORT,
        SOCIAL_ANALYZER_URL or "disabled",
    )
    web.run_app(create_app(), host=HOST, port=PORT)
