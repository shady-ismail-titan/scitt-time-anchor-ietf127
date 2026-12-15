#!/usr/bin/env python3
"""Zero-dependency local HTTP server for the Offline SCITT Time-Anchor WASM Lab.

Serves strictly an explicit static asset allowlist from `web/` with:
- Zero source-code disclosure (`server.py`, `__pycache__`, dotfiles, and direct symlinks blocked)
- Canonical realpath containment inside `WEB_ROOT`
- Strict OWASP security response headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy`, `Permissions-Policy`, `COOP`, `COEP`, `CORP`, `Cache-Control: no-store`)
- Non-leaky `Server` header, explicit `405` + `Allow: GET, HEAD`, RFC 9110 `204`/empty `HEAD` semantics, and per-socket timeout
"""

from __future__ import annotations

import argparse
import http.server
import socketserver
from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

WEB_ROOT = Path(__file__).resolve().parent

ALLOWED_FILES: Dict[str, str] = {
    "index.html": "text/html; charset=utf-8",
    "styles.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "theme.js": "application/javascript; charset=utf-8",
    "presets.js": "application/javascript; charset=utf-8",
    "wasm_bundle.js": "application/javascript; charset=utf-8",
    "scitt_time_anchor.wasm": "application/wasm",
    "assets/favicon.svg": "image/svg+xml",
    "assets/scitt-time-anchor-v3-og.png": "image/png",
    "fonts/Geist-Regular.woff2": "font/woff2",
    "fonts/Geist-Medium.woff2": "font/woff2",
    "fonts/Geist-SemiBold.woff2": "font/woff2",
    "fonts/IBMPlexMono-Regular.woff2": "font/woff2",
    "fonts/IBMPlexMono-Medium.woff2": "font/woff2",
}

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'none'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'"
)


class HardenedStaticHandler(http.server.BaseHTTPRequestHandler):
    """Allowlist-only offline static asset handler with OWASP ASVS 5.0 headers."""

    server_version = "scitt-time-anchor-local"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(15.0)

    def version_string(self) -> str:
        return "scitt-time-anchor-local"

    def _send_security_headers(self) -> None:
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")

    def _send_plain_error(
        self,
        status: int,
        message: str,
        *,
        head_only: bool,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        body = b"" if head_only else (message + "\n").encode("utf-8")
        self.send_response(status)
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def send_error(
        self,
        code: int,
        message: Optional[str] = None,
        explain: Optional[str] = None,
    ) -> None:
        """Override default HTML error page to enforce plain-text OWASP headers and 405 on unsupported methods."""
        head_only = getattr(self, "command", "") == "HEAD"
        if code == 501:
            self._send_plain_error(
                405,
                "Method Not Allowed",
                head_only=head_only,
                extra_headers={"Allow": "GET, HEAD"},
            )
            return
        safe_msg = message if (message and "\r" not in message and "\n" not in message) else "Request Error"
        self._send_plain_error(code, safe_msg, head_only=head_only)

    def _resolve_allowed(self) -> Tuple[int, Optional[Path], Optional[str]]:
        # Inspect raw request-target before BaseHTTPRequestHandler (gh-87389) collapses leading '//'
        raw_parts = getattr(self, "requestline", "").split()
        raw_target = raw_parts[1] if len(raw_parts) >= 2 else self.path
        if not raw_target.startswith("/") or raw_target.startswith("//"):
            return 400, None, None
        if not self.path.startswith("/") or self.path.startswith("//"):
            return 400, None, None
        try:
            raw_path = urlsplit(self.path).path
            decoded = unquote(raw_path, errors="strict")
        except (ValueError, UnicodeDecodeError):
            return 400, None, None

        if "\x00" in decoded or "\\" in decoded or not decoded.startswith("/") or decoded.startswith("//"):
            return 400, None, None

        prefix = getattr(self.server, "mount_prefix", "")
        if prefix:
            if decoded == prefix or decoded == prefix + "/":
                decoded = "/index.html"
            elif decoded.startswith(prefix + "/"):
                decoded = decoded[len(prefix) :]
            else:
                return 404, None, None

        if decoded in ("", "/"):
            rel = "index.html"
        elif decoded == "/favicon.ico":
            return 204, None, None
        else:
            rel = decoded[1:]

        segments = rel.split("/")
        if any(seg in ("", ".", "..") or seg.startswith(".") for seg in segments):
            return 400, None, None

        mime = ALLOWED_FILES.get(rel)
        if mime is None:
            return 404, None, None

        candidate = WEB_ROOT / rel
        if candidate.is_symlink():
            return 404, None, None
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            return 404, None, None
        if not resolved.is_relative_to(WEB_ROOT) or not resolved.is_file():
            return 404, None, None

        return 200, resolved, mime

    def _serve(self, *, head_only: bool) -> None:
        status, file_path, mime = self._resolve_allowed()
        if status == 204:
            self.send_response(204)
            self._send_security_headers()
            self.end_headers()
            return
        if status == 400:
            self._send_plain_error(400, "Bad Request", head_only=head_only)
            return
        if status != 200 or file_path is None or mime is None:
            self._send_plain_error(404, "Not Found", head_only=head_only)
            return

        try:
            data = file_path.read_bytes()
        except OSError:
            self._send_plain_error(404, "Not Found", head_only=head_only)
            return

        self.send_response(200)
        self._send_security_headers()
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if not head_only:
            self.wfile.write(data)

    def do_GET(self) -> None:
        self._serve(head_only=False)

    def do_HEAD(self) -> None:
        self._serve(head_only=True)

    def log_message(self, fmt: str, *args: object) -> None:
        if getattr(self.server, "quiet", False):
            return
        super().log_message(fmt, *args)


class ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Serve the hardened Offline SCITT Time-Anchor WASM Lab locally."
    )
    ap.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    ap.add_argument(
        "--prefix",
        default="",
        help="Optional GitHub Pages mount prefix to test (e.g. /scitt-time-anchor-ietf127)",
    )
    ap.add_argument("--quiet", action="store_true", help="Suppress access log lines")
    args = ap.parse_args()

    prefix = args.prefix.rstrip("/")
    if prefix and not prefix.startswith("/"):
        prefix = "/" + prefix

    with ReusableTCPServer((args.host, args.port), HardenedStaticHandler) as httpd:
        httpd.mount_prefix = prefix  # type: ignore[attr-defined]
        httpd.quiet = args.quiet  # type: ignore[attr-defined]
        url = urlunsplit(("http", f"{args.host}:{args.port}", f"{prefix}/", "", ""))
        print(f"Serving SCITT Time-Anchor Offline Lab from {WEB_ROOT} at {url}")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
