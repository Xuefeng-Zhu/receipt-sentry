"""Stdlib http.server hosting static fictional recall portals on 127.0.0.1:8766."""

from __future__ import annotations

import hashlib
import html
import http.server
import threading
import urllib.parse
from pathlib import Path
from typing import Any

PORTAL_ROOT = Path(__file__).resolve().parent / "portal"

ROUTE_MAP: dict[str, str] = {
    "/": "index.html",
    "/northwind/recall": "northwind/recall.html",
    "/northwind/confirmation": "northwind/confirmation.html",
    "/acme/recall": "acme/recall.html",
    "/acme/confirmation": "acme/confirmation.html",
    "/brightside/product/BS-SM200": "brightside/product.html",
    "/brightside/price-adjust": "brightside/price-adjust.html",
    "/brightside/confirmation": "brightside/confirmation.html",
}

# Sandbox retailer's own order records: the store computes refunds itself; the agent never enters amounts.
BRIGHTSIDE_ORDERS = {("BSH-20261120-4471", "BS-SM200"): 89.99}
BRIGHTSIDE_CURRENT = {"BS-SM200": 74.99}


class _PortalRequestHandler(http.server.SimpleHTTPRequestHandler):
    portal_root: Path = PORTAL_ROOT
    submissions: list[dict[str, Any]] = []

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(self.portal_root), **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        # Silence noisy per-request stderr logging during CLI runs and tests
        return

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        clean_path = parsed.path.rstrip("/") or "/"
        if clean_path in ROUTE_MAP:
            rel = ROUTE_MAP[clean_path]
            query = f"?{parsed.query}" if parsed.query else ""
            self.path = f"/{rel}{query}"
        super().do_GET()

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        clean_path = parsed.path.rstrip("/")
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
        fields = {
            k: v[0] if len(v) == 1 else v
            for k, v in urllib.parse.parse_qs(raw_body, keep_blank_values=True).items()
        }

        if clean_path in ("/northwind/submit", "/acme/submit"):
            prefix = "NW-CLM" if "northwind" in clean_path else "ACME-CLM"
            portal_dir = "northwind" if "northwind" in clean_path else "acme"
            digest = hashlib.sha256(
                f"{prefix}:{fields.get('email', '')}:{fields.get('model', '')}:{len(self.submissions) + 1}".encode(
                    "utf-8"
                )
            ).hexdigest()[:8].upper()
            claim_number = f"{prefix}-2026-{digest}"
            record = {
                "portal": portal_dir,
                "claim_number": claim_number,
                "fields": fields,
            }
            self.submissions.append(record)

            qs = urllib.parse.urlencode(
                {
                    "claim": claim_number,
                    "model": str(fields.get("model", "")),
                    "remedy": str(fields.get("remedy_choice", "refund")),
                    "name": str(fields.get("full_name", "")),
                }
            )
            location = f"/{portal_dir}/confirmation.html?{qs}"
            self.send_response(303)
            self.send_header("Location", location)
            self.end_headers()
            return

        if clean_path == "/brightside/price-adjust/submit":
            order_id = str(fields.get("order_id", "")).strip()
            product = str(fields.get("product", ""))
            sku = "BS-SM200" if "SM-200" in product or "Lull" in product else ""
            paid = BRIGHTSIDE_ORDERS.get((order_id, sku))
            refund = round(paid - BRIGHTSIDE_CURRENT.get(sku, paid), 2) if paid is not None else 0.0
            digest = hashlib.sha256(f"BS-PA:{order_id}:{len(self.submissions) + 1}".encode("utf-8")).hexdigest()[:8].upper()
            claim_number = f"CLM-BS-PA-2026-{digest}"
            self.submissions.append(
                {"portal": "brightside", "claim_number": claim_number, "fields": fields, "refund": refund}
            )
            qs = urllib.parse.urlencode({"claim": claim_number, "refund": f"{refund:.2f}"})
            self.send_response(303)
            self.send_header("Location", f"/brightside/confirmation.html?{qs}")
            self.end_headers()
            return

        self.send_error(404, f"Unknown POST endpoint: {html.escape(clean_path)}")


class SandboxPortalServer:
    """Background ThreadingHTTPServer for local fictional recall portals."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8766,
        portal_root: Path | None = None,
    ) -> None:
        self.host = host
        self.requested_port = port
        self.portal_root = (portal_root or PORTAL_ROOT).resolve()
        self.submissions: list[dict[str, Any]] = []
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self.requested_port

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "SandboxPortalServer":
        if self._httpd is not None:
            return self
        root = self.portal_root
        subs = self.submissions

        class BoundHandler(_PortalRequestHandler):
            portal_root = root
            submissions = subs

        class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
            allow_reuse_address = True

        try:
            self._httpd = ReusableThreadingHTTPServer((self.host, self.requested_port), BoundHandler)
        except OSError:
            # Fallback to an ephemeral port only if requested port is already bound
            self._httpd = ReusableThreadingHTTPServer((self.host, 0), BoundHandler)

        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="recall-sentry-sandbox-portal",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "SandboxPortalServer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()
