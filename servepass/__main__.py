"""
servepass -- serve files on the LAN with token auth.

Nothing fancy. No required dependencies. Just stdlib and a link.
"""

import argparse
import html
import io
import os
import re
import secrets
import signal
import socket
import ssl
import sys
from http.cookies import CookieError, SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, quote, unquote, unquote_to_bytes, urlencode, urlparse

from servepass import __version__, tls
from servepass.multipart import (  # noqa: F401  (sanitize_filename re-exported)
    UploadError,
    UploadTooLarge,
    parse_multipart,
    sanitize_filename,
)

DEFAULT_PORT = 8080
DEFAULT_MAX_UPLOAD = 4 * 1024 ** 3  # 4 GiB
MULTIPART_OVERHEAD = 64 * 1024      # slack for multipart headers and boundaries
REQUEST_TIMEOUT = 60                # seconds a client may stay silent
TEMP_PREFIX = ".servepass-"
TOKEN_CHARS = re.compile(r"[A-Za-z0-9._~-]+")
MIN_TOKEN_LENGTH = 16


# ---------------------------------------------------------------------------
# QR code -- optional, needs the 'qrcode' package
# ---------------------------------------------------------------------------

def _qr_terminal(url):
    """
    Print a QR code for the given URL using Unicode block characters.
    Requires the 'qrcode' package. If not installed, silently skips.
    This is intentionally optional -- the URL is always printed anyway.
    """
    try:
        import qrcode
    except ImportError:
        return
    qr = qrcode.QRCode(border=1)
    qr.add_data(url)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    for i in range(0, len(matrix), 2):
        row = "  "
        for j in range(len(matrix[i])):
            top = matrix[i][j]
            bot = matrix[i + 1][j] if i + 1 < len(matrix) else False
            if top and bot:
                row += "█"  # full block
            elif top:
                row += "▀"  # upper half
            elif bot:
                row += "▄"  # lower half
            else:
                row += " "
        print(row)
    print()


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------

def get_lan_ip():
    """Best-effort local IP detection. Falls back to 127.0.0.1 if it fails."""
    try:
        # connect to an external address but don't actually send anything
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


# ---------------------------------------------------------------------------
# Tokens and sizes
# ---------------------------------------------------------------------------

def generate_token():
    """128 random bits, URL-safe. Nobody types it: use the link or QR code."""
    return secrets.token_urlsafe(16)


def parse_size(text):
    """Parse sizes like '500M', '4G', '1.5GiB' or '0' (unlimited) into bytes."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmgt]?)(?:i?b)?\s*", text, re.I)
    if not m:
        raise argparse.ArgumentTypeError(f"invalid size: {text!r} (try 500M or 4G)")
    number, unit = float(m.group(1)), m.group(2).lower()
    return int(number * 1024 ** " kmgt".index(unit or " "))


def parse_port(text):
    try:
        port = int(text)
    except ValueError:
        port = 0
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"invalid port: {text!r} (must be 1-65535)")
    return port


def format_size(n):
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:g} {unit}" if unit == "bytes" else f"{n:.3g} {unit}"
        n /= 1024


def _redact(text):
    return re.sub(r"token=[^&\s\"]*", "token=***", text)


def _printable(text):
    """Escape control characters, so clients can't send codes to the terminal."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", lambda m: f"\\x{ord(m.group()):02x}", text)


# ---------------------------------------------------------------------------
# Upload helpers
# ---------------------------------------------------------------------------

def _create_temp_file(directory):
    """Create a hidden temp file with normal (umask) permissions."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    while True:
        path = os.path.join(directory, f"{TEMP_PREFIX}{secrets.token_hex(8)}.part")
        try:
            return os.open(path, flags, 0o666), path
        except FileExistsError:
            continue


def _claim_name(tmp_path, directory, filename):
    """
    Move a finished upload into place without overwriting anything:
    report.pdf, then report (1).pdf, report (2).pdf, ...
    Returns the name that was used.
    """
    stem, ext = os.path.splitext(filename)
    for n in range(10000):
        candidate = filename if n == 0 else f"{stem} ({n}){ext}"
        dest = os.path.join(directory, candidate)
        try:
            os.link(tmp_path, dest)  # atomic, fails if dest exists
        except FileExistsError:
            continue
        except (OSError, AttributeError, NotImplementedError):
            # file systems without hard links (FAT, some network shares)
            if os.path.lexists(dest):
                continue
            os.replace(tmp_path, dest)
            return candidate
        os.remove(tmp_path)
        return candidate
    raise OSError("too many files with the same name")


# ---------------------------------------------------------------------------
# Upload form HTML
# ---------------------------------------------------------------------------

UPLOAD_FORM = """
<form class="servepass-upload" method="POST" action="{action}" enctype="multipart/form-data">
  <input type="file" name="file" required>
  <button type="submit">Upload</button>
</form>
"""

PAGE_STYLE = """
<style>
  body { max-width: 860px; margin: 0 auto; padding: 0 1em; font-family: system-ui, sans-serif; }
  .servepass-upload {
    margin: 1em 0 1.5em 0;
    display: flex;
    gap: 0.5em;
    align-items: center;
    flex-wrap: wrap;
  }
  .servepass-upload input[type=file] { flex: 1; min-width: 0; font-size: 1em; }
  .servepass-upload button { padding: 0.4em 1.2em; font-size: 1em; cursor: pointer; }
  li { margin: 0.2em 0; }
</style>
"""

LISTING_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class ServepassHandler(SimpleHTTPRequestHandler):
    """
    Serves `served_dir`. If `token` is set, every request must carry it, as
    one of: a session cookie (browsers), ?token=... in the URL, or an
    'Authorization: Bearer ...' header (scripts).

    Browsers that open the ?token= link get the cookie and are redirected to
    the same URL without the token, so it doesn't linger in history, logs or
    links.
    """

    served_dir = "."
    token = None
    _body_touched = False
    max_upload = DEFAULT_MAX_UPLOAD

    server_version = "servepass/" + __version__
    sys_version = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=self.served_dir, **kwargs)

    # -- helpers -----------------------------------------------------------

    def _url_path(self):
        """The raw (still %-encoded) path of the request, one leading slash."""
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        return "/" + path.lstrip("/")

    def _fs_path(self):
        """
        The decoded request path as the OS spells it. File names that aren't
        valid UTF-8 survive the round trip through a link in the listing.
        """
        raw = self._url_path()
        try:
            return os.fsdecode(unquote_to_bytes(raw))
        except UnicodeDecodeError:  # Windows, where names are always Unicode
            return unquote(raw)

    def _query_token(self):
        query = urlparse(self.path).query
        return parse_qs(query).get("token", [None])[0]

    def _strip_token(self, path):
        """Remove ?token=... from a request target, keep everything else."""
        query = urlparse(path).query
        params = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if k != "token"]
        new_query = urlencode(params)
        return self._url_path() + (f"?{new_query}" if new_query else "")

    def _is_tls(self):
        return isinstance(self.connection, ssl.SSLSocket)

    def _cookie_name(self):
        # cookies are shared across ports on the same host, so include the port
        return f"servepass_{self.server.server_address[1]}"

    def _cookie_token(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        try:
            cookie = SimpleCookie(raw)
        except CookieError:
            return None
        morsel = cookie.get(self._cookie_name())
        return morsel.value if morsel else None

    def _bearer_token(self):
        auth = self.headers.get("Authorization", "")
        if auth[:7].lower() == "bearer ":
            return auth[7:].strip()
        return None

    def _token_matches(self, supplied):
        if supplied is None:
            return False
        return secrets.compare_digest(supplied.encode("utf-8"), self.token.encode("utf-8"))

    def _wants_html(self):
        return "text/html" in self.headers.get("Accept", "")

    def _drain_body(self, limit=1024 * 1024):
        """
        Read and discard a small unread request body, so the browser gets to
        see the error response instead of a connection reset.
        """
        if self.command != "POST" or self._body_touched:
            return
        self._body_touched = True
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if 0 < length <= limit:
            try:
                self.rfile.read(length)
            except OSError:
                pass
        elif length > limit:
            self.close_connection = True

    def _respond(self, code, message, extra_headers=()):
        self._drain_body()
        body = message.encode("utf-8") if isinstance(message, str) else message
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in extra_headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def check_token(self):
        if self.token is None:
            return True
        if any(
            self._token_matches(t)
            for t in (self._cookie_token(), self._query_token(), self._bearer_token())
        ):
            return True
        self._respond(
            403,
            "Access denied. Missing or invalid token.\n"
            "Open the link printed in the servepass terminal.\n",
        )
        return False

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        super().end_headers()

    # -- GET / HEAD ----------------------------------------------------------

    def do_GET(self):
        if not self.check_token():
            return
        if self.token and self._query_token() is not None and self._wants_html():
            # swap the URL token for a cookie and drop it from the address bar
            cookie = f"{self._cookie_name()}={self.token}; Path=/; HttpOnly; SameSite=Lax"
            if self._is_tls():
                cookie += "; Secure"
            self.send_response(303)
            self.send_header("Set-Cookie", cookie)
            self.send_header("Location", self._strip_token(self.path))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.path = self._strip_token(self.path)
        super().do_GET()

    def do_HEAD(self):
        if not self.check_token():
            return
        self.path = self._strip_token(self.path)
        super().do_HEAD()

    def translate_path(self, path):
        # the base class can't decode names that aren't valid UTF-8, so hand it
        # an encoding it understands; it still does all the path sanitizing
        return super().translate_path(quote(self._fs_path(), errors="surrogatepass"))

    def send_head(self):
        # always show the listing, even if the folder has an index.html
        # (without the trailing slash, the base class redirects to add it)
        path = self.translate_path(self.path)
        if os.path.isdir(path) and self._url_path().endswith("/"):
            return self.list_directory(path)
        return super().send_head()

    # -- POST (upload) -------------------------------------------------------

    def do_POST(self):
        if not self.check_token():
            return
        if not self._same_origin():
            self._respond(403, "Cross-origin upload refused.\n")
            return
        self._handle_upload()

    def _same_origin(self):
        """Refuse uploads that a different website makes the browser send."""
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None:  # all current browsers send this
            return site in ("same-origin", "none")
        origin = self.headers.get("Origin")
        if origin is None:
            return True  # not a browser (curl, scripts), or a very old one
        host = self.headers.get("Host", "").lower()
        return origin != "null" and urlparse(origin).netloc.lower() == host

    def _upload_dir(self):
        """Directory the request path points to, if it is inside the served dir."""
        root = os.path.realpath(self.served_dir)
        rel = self._fs_path().lstrip("/")
        target = os.path.realpath(os.path.join(root, rel))
        try:
            inside = os.path.commonpath([root, target]) == root
        except ValueError:  # different drives on Windows
            inside = False
        if not inside or not os.path.isdir(target):
            return None
        return target

    def _handle_upload(self):
        target = self._upload_dir()
        if target is None:
            self._respond(403, "Invalid path\n")
            return

        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._respond(411, "Content-Length required\n")
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.close_connection = True
            self._respond(411, "Content-Length required\n")
            return
        if length <= 0:
            self._respond(400, "Empty request\n")
            return
        if self.max_upload and length > self.max_upload + MULTIPART_OVERHEAD:
            self.close_connection = True
            self._respond(413, f"File is larger than the upload limit ({format_size(self.max_upload)})\n")
            return

        fd, tmp_path = _create_temp_file(target)
        self._body_touched = True
        try:
            with os.fdopen(fd, "wb") as sink:
                filename, size = parse_multipart(
                    self.headers.get("Content-Type", ""), self.rfile, length, sink, self.max_upload
                )
            saved_as = _claim_name(tmp_path, target, filename)
        except UploadError as e:
            self.close_connection = True  # part of the body may still be unread
            self._respond(e.status, f"{e}\n")
            return
        except OSError as e:
            self.log_error("upload failed: %s", e)
            self._respond(500, "Could not save the file\n")
            return
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        print(f"  upload  {self.address_string()}  {_printable(saved_as)}  ({size} bytes)")

        if self._wants_html():
            self.send_response(303)
            self.send_header("Location", self._url_path())
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._respond(201, f"Saved as {saved_as} ({size} bytes)\n")

    # -- directory listing ---------------------------------------------------

    def list_directory(self, path):
        """Generate directory listing with upload form injected."""
        try:
            entries = os.listdir(path)
        except OSError:
            self.send_error(403, "No permission to list directory")
            return None

        entries = [e for e in entries if not (e.startswith(TEMP_PREFIX) and e.endswith(".part"))]
        entries.sort(key=lambda a: a.lower())

        url_path = self._url_path()
        title = html.escape(unquote(url_path))
        form = UPLOAD_FORM.format(action=html.escape(url_path, quote=True))

        rows = []
        for name in entries:
            is_dir = os.path.isdir(os.path.join(path, name))
            suffix = "/" if is_dir else ""
            raw_name = os.fsencode(name)  # may not be valid UTF-8
            label = raw_name.decode("utf-8", "replace")
            href = html.escape(quote(raw_name) + suffix, quote=True)
            rows.append(f'<li><a href="{href}">{html.escape(label + suffix)}</a></li>')

        page = f"""<!DOCTYPE HTML>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Directory listing for {title}</title>
{PAGE_STYLE}
</head>
<body>
<h1>Directory listing for {title}</h1>
{form}
<hr>
<ul>
{''.join(rows)}
</ul>
<hr>
</body>
</html>
"""
        encoded = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Content-Security-Policy", LISTING_CSP)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        return io.BytesIO(encoded)

    # -- logging -------------------------------------------------------------

    def log_error(self, format, *args):
        # suppress noise from clients speaking the wrong protocol
        msg = (format % args) if args else format
        if any(x in msg for x in ("Bad request", "Bad HTTP")):
            return
        super().log_error(format, *args)

    def log_message(self, format, *args):
        if len(args) < 2:  # a plain message, not a request line and status
            message = _printable(_redact((format % args) if args else format))
            print(f"  {self.address_string()}  {message}")
            return
        if args[1] == "400":
            return
        print(f"  {self.address_string()}  {_printable(_redact(str(args[0])))}  {_printable(str(args[1]))}")


def make_handler(directory, token=None, max_upload=DEFAULT_MAX_UPLOAD):
    """Build a handler class bound to a directory, token and upload limit."""
    return type(
        "ServepassBoundHandler",
        (ServepassHandler,),
        {"served_dir": directory, "token": token, "max_upload": max_upload},
    )


def make_token_handler(token, directory, max_upload=DEFAULT_MAX_UPLOAD):
    """Handler that requires the token on every request."""
    return make_handler(directory, token=token, max_upload=max_upload)


def make_open_handler(directory, max_upload=DEFAULT_MAX_UPLOAD):
    """Handler with no auth, for --no-auth mode."""
    return make_handler(directory, token=None, max_upload=max_upload)


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

_HOST_RE = re.compile(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?")
_TARGET_RE = re.compile(r"/[\x21-\x7e]*")


def _reply_to_plain_http(sock):
    """Someone spoke plain HTTP to the HTTPS port: point them to https://."""
    try:
        data = sock.recv(8192)
        lines = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        target = parts[1] if len(parts) >= 2 else "/"
        host = ""
        for line in lines[1:]:
            key, _, value = line.partition(":")
            if key.strip().lower() == "host":
                host = value.strip()
        if _HOST_RE.fullmatch(host) and _TARGET_RE.fullmatch(target):
            body = f"This server uses HTTPS: https://{host}{target}\n".encode()
            head = (
                "HTTP/1.0 307 Temporary Redirect\r\n"
                f"Location: https://{host}{target}\r\n"
            )
        else:
            body = b"This server uses HTTPS.\n"
            head = "HTTP/1.0 400 Bad Request\r\n"
        head += (
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        )
        sock.sendall(head.encode("latin-1") + body)
    except (OSError, UnicodeError):
        pass


class ServepassServer(ThreadingHTTPServer):
    """
    Threaded server (one slow upload doesn't block everyone else) with
    optional TLS. The TLS handshake runs in the connection's own thread,
    so a client that connects and stalls can't freeze the server.
    """

    daemon_threads = True
    request_timeout = REQUEST_TIMEOUT

    def __init__(self, address, handler, ssl_context=None):
        self.ssl_context = ssl_context
        super().__init__(address, handler)

    def finish_request(self, request, client_address):
        request.settimeout(self.request_timeout)
        if self.ssl_context is None:
            return super().finish_request(request, client_address)

        try:
            first = request.recv(1, socket.MSG_PEEK)
        except OSError:
            return
        if not first:
            return
        if first != b"\x16":  # not a TLS handshake
            _reply_to_plain_http(request)
            return
        try:
            tls_sock = self.ssl_context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return  # e.g. the browser rejected the self-signed cert
        try:
            self.RequestHandlerClass(tls_sock, client_address, self)
        finally:
            tls_sock.close()

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, ssl.SSLError, socket.timeout)):
            return
        super().handle_error(request, client_address)


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

def print_banner(directory, ip, port, token, scheme="https", fingerprint=None,
                 self_signed=True, warnings=(), max_upload=DEFAULT_MAX_UPLOAD):
    url = f"{scheme}://{ip}:{port}"
    full_url = f"{url}/?token={token}" if token else url

    print()
    print(f"  Serving:  {os.path.abspath(directory)}")
    print(f"  Network:  {full_url}")
    if token:
        print(f"  Token:    {token}")
    else:
        print("  Auth:     disabled (--no-auth), anyone on the network can read and upload")
    if fingerprint:
        pairs = fingerprint.split(":")
        half = len(pairs) // 2
        print(f"  SHA-256:  {':'.join(pairs[:half])}")
        print(f"            {':'.join(pairs[half:])}")
        if self_signed:
            print("            Your browser will warn about the self-signed certificate.")
            print("            It's safe to continue if it shows this same fingerprint.")
    print(f"  Uploads:  {'up to ' + format_size(max_upload) if max_upload else 'no size limit'}")
    for w in warnings:
        print()
        for i, line in enumerate(w.splitlines()):
            print(("  WARNING:  " if i == 0 else "            ") + line)
    print()
    if token:
        _qr_terminal(full_url)

    print("  Ctrl+C to stop")
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="servepass",
        description="Serve files on the LAN over HTTPS with token auth.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  servepass                          serve current directory
  servepass ./downloads              serve a specific directory
  servepass --port 9090              use a custom port
  servepass --cert c.pem --key k.pem use your own certificate (e.g. from mkcert)
  servepass --max-upload 500M        limit upload size
  servepass --http                   plain HTTP, no encryption
  servepass --no-auth                serve without authentication
        """,
    )
    parser.add_argument("dir", nargs="?", default=".", metavar="DIR",
                        help="directory to serve (default: current directory)")
    parser.add_argument("--port", type=parse_port, default=DEFAULT_PORT,
                        help=f"port to listen on (default: {DEFAULT_PORT})")
    parser.add_argument("--no-auth", action="store_true", help="disable authentication")
    parser.add_argument("--token", type=str, default=None, metavar="TOKEN",
                        help="use a fixed token instead of a random one")
    parser.add_argument("--http", action="store_true",
                        help="serve plain HTTP instead of HTTPS (not encrypted)")
    parser.add_argument("--cert", metavar="FILE",
                        help="TLS certificate (PEM) to use instead of a self-signed one")
    parser.add_argument("--key", metavar="FILE",
                        help="private key for --cert (if not in the same file)")
    parser.add_argument("--max-upload", type=parse_size, default=DEFAULT_MAX_UPLOAD,
                        metavar="SIZE",
                        help="largest accepted upload, e.g. 500M or 10G; 0 = no limit (default: 4G)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def setup_tls(args, ip):
    """
    Returns (ssl_context, fingerprint, self_signed, warning).
    Exits with an error if a user-supplied certificate can't be loaded.
    """
    if args.http:
        return None, None, False, (
            "Plain HTTP (--http): the token and files are not encrypted\n"
            "and can be read by anyone on this network."
        )

    if args.cert:
        cert, key = args.cert, args.key or args.cert
        try:
            return tls.make_context(cert, key), tls.fingerprint(cert), False, None
        except (OSError, ssl.SSLError, ValueError) as e:
            sys.exit(f"servepass: could not load certificate: {e}")

    try:
        cert, key = tls.ensure_cert(ip)
        return tls.make_context(cert, key), tls.fingerprint(cert), True, None
    except tls.TLSUnavailable:
        return None, None, False, (
            "HTTPS is not available: install it with  pip install \"servepass[tls]\"\n"
            "Falling back to plain HTTP: the token and files are not encrypted\n"
            "and can be read by anyone on this network."
        )
    except (OSError, ssl.SSLError, ValueError) as e:
        sys.exit(
            f"servepass: could not set up HTTPS: {e}\n"
            "Use --cert/--key to supply a certificate, or --http to serve without encryption."
        )


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    directory = args.dir
    if not os.path.isdir(directory):
        print(f"servepass: '{directory}' is not a directory", file=sys.stderr)
        sys.exit(1)
    if args.key and not args.cert:
        parser.error("--key requires --cert")
    if args.http and args.cert:
        parser.error("--http and --cert can't be used together")
    if args.token is not None and not TOKEN_CHARS.fullmatch(args.token):
        parser.error("--token may only contain letters, digits and . _ ~ -")

    warnings = []
    token = None
    if not args.no_auth:
        token = args.token or generate_token()
        if args.token and len(args.token) < MIN_TOKEN_LENGTH:
            warnings.append(
                f"--token is shorter than {MIN_TOKEN_LENGTH} characters and could be guessed."
            )

    ip = get_lan_ip()
    ssl_context, fingerprint, self_signed, tls_warning = setup_tls(args, ip)
    if tls_warning:
        warnings.insert(0, tls_warning)

    handler = make_handler(directory, token=token, max_upload=args.max_upload)
    try:
        server = ServepassServer(("0.0.0.0", args.port), handler, ssl_context=ssl_context)
    except OSError as e:
        sys.exit(f"servepass: can't listen on port {args.port}: {e.strerror or e}")

    def handle_exit(sig, frame):
        print("\n\n  Stopped.\n")
        server.server_close()
        sys.exit(0)

    signal.signal(signal.SIGINT, handle_exit)
    signal.signal(signal.SIGTERM, handle_exit)

    print_banner(
        directory, ip, args.port, token,
        scheme="https" if ssl_context else "http",
        fingerprint=fingerprint, self_signed=self_signed,
        warnings=warnings, max_upload=args.max_upload,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
