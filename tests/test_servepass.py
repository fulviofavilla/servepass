"""Tests for servepass: auth, HTTPS, upload safety, listing escaping.

Plain test functions, no pytest-specific features, so the file runs under
pytest in CI and directly via `python tests/test_servepass.py` anywhere.
Tests that need an optional tool raise unittest.SkipTest, which both
pytest and the plain runner below report as a skip.
"""

import hashlib
import http.client
import io
import os
import random
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager, redirect_stdout

from servepass import tls
from servepass.__main__ import (
    ServepassServer,
    TEMP_PREFIX,
    generate_token,
    main,
    make_open_handler,
    make_token_handler,
    parse_size,
    sanitize_filename,
)
from servepass.multipart import UploadError, UploadTooLarge, parse_multipart

TOKEN = "tok-for-tests-0123456789"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

@contextmanager
def temp_dir():
    path = tempfile.mkdtemp()
    try:
        yield os.path.realpath(path)
    finally:
        shutil.rmtree(path, ignore_errors=True)


@contextmanager
def running_server(token=TOKEN, max_upload=0, use_tls=False):
    """
    Spin up a real servepass server on a random port, serving a tmp dir.
    Yields a Client for it and the served directory.
    """
    with temp_dir() as base:
        root = os.path.join(base, "share")
        os.mkdir(root)
        with open(os.path.join(root, "hello.txt"), "w") as f:
            f.write("hi")

        ctx = cafile = None
        if use_tls:
            cert, key = tls.ensure_cert("127.0.0.1", directory=os.path.join(base, "cfg"))
            ctx, cafile = tls.make_context(cert, key), cert

        if token:
            handler = make_token_handler(token=token, directory=root, max_upload=max_upload)
        else:
            handler = make_open_handler(directory=root, max_upload=max_upload)
        httpd = ServepassServer(("127.0.0.1", 0), handler, ssl_context=ctx)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield Client(httpd.server_address[1], cafile), root
        finally:
            httpd.shutdown()
            httpd.server_close()


class Response:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body

    def header(self, name):
        return self.headers.get(name.lower())


class Client:
    """Tiny HTTP(S) client that never follows redirects."""

    def __init__(self, port, cafile=None):
        self.port, self.cafile = port, cafile

    def request(self, method, path, headers=None, body=None):
        if self.cafile:
            ctx = ssl.create_default_context(cafile=self.cafile)
            conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=10)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return Response(resp.status, hdrs, data)
        finally:
            conn.close()

    def get(self, path, **headers):
        return self.request("GET", path, headers=headers)

    def upload(self, path, filename, payload, headers=None):
        content_type, body = multipart_body(filename, payload)
        h = {"Content-Type": content_type}
        h.update(headers or {})
        return self.request("POST", path, headers=h, body=body)


def multipart_body(filename, payload, boundary="testboundary", extra_fields=()):
    parts = b""
    for name, value in extra_fields:
        parts += (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
        ).encode() + value + b"\r\n"
    body = parts + (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: application/octet-stream\r\n"
        f"\r\n"
    ).encode("utf-8") + payload + f"\r\n--{boundary}--\r\n".encode()
    content_type = f"multipart/form-data; boundary={boundary}"
    return content_type, body


def parse(content_type, body, max_bytes=0):
    sink = io.BytesIO()
    filename, size = parse_multipart(content_type, io.BytesIO(body), len(body), sink, max_bytes)
    assert size == len(sink.getvalue())
    return filename, sink.getvalue()


def raises(exc_type, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc_type as e:
        return e
    raise AssertionError(f"{exc_type.__name__} not raised")


def has_cryptography():
    return tls.cryptography_available()


# ---------------------------------------------------------------------------
# sanitize_filename
# ---------------------------------------------------------------------------

def test_sanitize_strips_path_traversal():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("/etc/shadow") == "shadow"


def test_sanitize_strips_windows_separators():
    assert sanitize_filename("..\\..\\evil.txt") == "evil.txt"
    assert sanitize_filename("C:\\Users\\victim\\evil.exe") == "evil.exe"


def test_sanitize_strips_null_bytes_and_control_chars():
    assert sanitize_filename("safe\x00.txt") == "safe.txt"
    assert sanitize_filename("a\r\nb\x1b.txt") == "ab.txt"


def test_sanitize_empty_and_dot_names_fall_back():
    assert sanitize_filename("") == "upload"
    assert sanitize_filename(".") == "upload"
    assert sanitize_filename("..") == "upload"
    assert sanitize_filename("/") == "upload"


def test_sanitize_keeps_normal_names():
    assert sanitize_filename("report-final (2).pdf") == "report-final (2).pdf"
    assert sanitize_filename("foto_città.jpg") == "foto_città.jpg"


# ---------------------------------------------------------------------------
# generate_token / parse_size
# ---------------------------------------------------------------------------

def test_token_has_128_bits_and_is_url_safe():
    token = generate_token()
    assert len(token) == 22  # 16 random bytes, base64url without padding
    assert all(c.isalnum() or c in "-_" for c in token)


def test_tokens_are_not_repeated():
    assert len({generate_token() for _ in range(50)}) == 50


def test_parse_size():
    assert parse_size("0") == 0
    assert parse_size("1024") == 1024
    assert parse_size("500M") == 500 * 1024 ** 2
    assert parse_size("4G") == 4 * 1024 ** 3
    assert parse_size("1.5GiB") == int(1.5 * 1024 ** 3)
    assert parse_size("10kb") == 10 * 1024


# ---------------------------------------------------------------------------
# parse_multipart (streaming)
# ---------------------------------------------------------------------------

def test_parse_multipart_roundtrip():
    filename, data = parse(*multipart_body("notes.txt", b"payload-bytes"))
    assert filename == "notes.txt"
    assert data == b"payload-bytes"


def test_parse_multipart_sanitizes_filename():
    filename, _ = parse(*multipart_body("../../sneaky.txt", b"x"))
    assert filename == "sneaky.txt"


def test_parse_multipart_utf8_filename():
    filename, _ = parse(*multipart_body("città €.txt", b"x"))
    assert filename == "città €.txt"


def test_parse_multipart_skips_other_fields():
    ct, body = multipart_body("a.bin", b"DATA", extra_fields=[("note", b"hello\r\n--nope")])
    assert parse(ct, body) == ("a.bin", b"DATA")


def test_parse_multipart_large_payload_with_boundary_lookalikes():
    # data that almost contains the boundary, spread over many read chunks
    rng = random.Random(1234)
    pieces = []
    for _ in range(3000):
        pieces.append(bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 200))))
        pieces.append(rng.choice([b"\r\n--testbounda", b"\r\n--", b"\r\n", b"--testboundary"]))
    payload = b"".join(pieces)
    filename, data = parse(*multipart_body("big.bin", payload))
    assert data == payload


def test_parse_multipart_empty_file():
    assert parse(*multipart_body("empty.txt", b"")) == ("empty.txt", b"")


def test_parse_multipart_enforces_max_bytes():
    ct, body = multipart_body("big.bin", b"x" * 1000)
    raises(UploadTooLarge, parse, ct, body, max_bytes=999)
    assert parse(ct, body, max_bytes=1000)[1] == b"x" * 1000


def test_parse_multipart_rejects_truncated_body():
    ct, body = multipart_body("a.txt", b"hello world")
    raises(UploadError, parse, ct, body[:-20])


def test_parse_multipart_rejects_missing_file_part():
    body = b'--b\r\nContent-Disposition: form-data; name="x"\r\n\r\n1\r\n--b--\r\n'
    raises(UploadError, parse, "multipart/form-data; boundary=b", body)


def test_parse_multipart_rejects_wrong_content_type():
    raises(UploadError, parse, "application/json", b"{}")
    raises(UploadError, parse, "multipart/form-data", b"--x--")


# ---------------------------------------------------------------------------
# Token auth
# ---------------------------------------------------------------------------

def test_valid_token_is_accepted():
    with running_server() as (client, _root):
        assert client.get(f"/?token={TOKEN}").status == 200
        assert client.get(f"/hello.txt?token={TOKEN}").body == b"hi"


def test_missing_token_is_denied():
    with running_server() as (client, _root):
        assert client.get("/").status == 403
        assert client.get("/hello.txt").status == 403


def test_wrong_token_is_denied():
    with running_server() as (client, _root):
        assert client.get("/?token=wrong").status == 403
        assert client.get(f"/?token={TOKEN[:-1]}").status == 403


def test_non_ascii_token_is_denied_not_crashing():
    with running_server() as (client, _root):
        assert client.get("/?token=%C3%A9%C3%A9").status == 403


def test_bearer_header_is_accepted():
    with running_server() as (client, _root):
        assert client.get("/hello.txt", Authorization=f"Bearer {TOKEN}").status == 200
        assert client.get("/hello.txt", Authorization="Bearer nope").status == 403


def test_browser_gets_cookie_and_token_is_removed_from_url():
    with running_server() as (client, _root):
        r = client.get(f"/?token={TOKEN}&sort=name", Accept="text/html,*/*")
        assert r.status == 303
        assert r.header("Location") == "/?sort=name"
        cookie = r.header("Set-Cookie")
        assert cookie.startswith(f"servepass_{client.port}={TOKEN};")
        assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
        assert "Secure" not in cookie  # plain HTTP here

        cookie_pair = cookie.split(";", 1)[0]
        r = client.get("/", Accept="text/html", Cookie=cookie_pair)
        assert r.status == 200
        assert TOKEN.encode() not in r.body  # links carry no token any more
        assert client.get("/hello.txt", Cookie=cookie_pair).body == b"hi"
        assert client.get("/", Cookie=f"servepass_{client.port}=wrong").status == 403


def test_redirect_cannot_point_to_another_host():
    with running_server() as (client, _root):
        r = client.get(f"//evil.example/?token={TOKEN}", Accept="text/html")
        assert r.status == 303
        assert r.header("Location") == "/evil.example/"


def test_security_headers_present():
    with running_server() as (client, _root):
        r = client.get(f"/?token={TOKEN}")
        assert r.header("X-Content-Type-Options") == "nosniff"
        assert r.header("Referrer-Policy") == "same-origin"
        assert "frame-ancestors 'none'" in r.header("Content-Security-Policy")
        assert "Python" not in r.header("Server")


def test_no_auth_mode_serves_without_token():
    with running_server(token=None) as (client, _root):
        assert client.get("/hello.txt").body == b"hi"


def test_log_escapes_terminal_control_characters():
    out = io.StringIO()
    with redirect_stdout(out), running_server() as (client, _root):
        with socket.create_connection(("127.0.0.1", client.port), timeout=10) as s:
            s.sendall(b"GET /\x1b[2J\x9b2J HTTP/1.0\r\n\r\n")
            assert b" 403 " in s.recv(4096)
        client.upload(f"/?token={TOKEN}", "a\u009b2J.txt", b"x")
    log = out.getvalue()
    assert "\x1b" not in log and "\x9b" not in log
    assert "/\\x1b[2J\\x9b2J" in log
    assert "a\\x9b2J.txt" in log


# ---------------------------------------------------------------------------
# Directory listing
# ---------------------------------------------------------------------------

def test_listing_escapes_file_names():
    with running_server() as (client, root):
        evil = '<img src=x onerror=alert(1)>"'
        if sys.platform == "win32":
            raise unittest.SkipTest("name not allowed on Windows")
        open(os.path.join(root, evil), "w").close()
        body = client.get(f"/?token={TOKEN}").body.decode()
        assert "<img" not in body
        assert "&lt;img src=x onerror=alert(1)&gt;&quot;" in body


def test_listing_links_are_url_encoded():
    with running_server() as (client, root):
        open(os.path.join(root, "a #1%.txt"), "w").close()
        os.mkdir(os.path.join(root, "my photos"))
        body = client.get(f"/?token={TOKEN}").body.decode()
        assert 'href="a%20%231%25.txt"' in body
        assert 'href="my%20photos/"' in body
        r = client.get("/a%20%231%25.txt", Authorization=f"Bearer {TOKEN}")
        assert r.status == 200


def test_listing_hides_partial_uploads():
    with running_server() as (client, root):
        open(os.path.join(root, TEMP_PREFIX + "abc.part"), "w").close()
        body = client.get(f"/?token={TOKEN}").body.decode()
        assert "abc.part" not in body


def test_listing_does_not_reveal_server_filesystem_path():
    with running_server() as (client, root):
        body = client.get(f"/?token={TOKEN}").body.decode()
        assert root not in body


def test_non_utf8_file_names_can_be_listed_and_used():
    with running_server() as (client, root):
        raw_root = os.fsencode(root)
        try:
            with open(os.path.join(raw_root, b"caf\xe9.txt"), "wb") as f:
                f.write(b"latin")
            os.mkdir(os.path.join(raw_root, b"d\xe9"))
        except (OSError, UnicodeError):
            raise unittest.SkipTest("file system only allows Unicode names")
        body = client.get(f"/?token={TOKEN}").body.decode("utf-8")
        assert 'href="caf%E9.txt"' in body
        assert 'href="hello.txt"' in body
        assert client.get(f"/caf%E9.txt?token={TOKEN}").body == b"latin"
        assert client.get(f"/d%E9/?token={TOKEN}").status == 200
        assert client.upload(f"/d%E9/?token={TOKEN}", "a.txt", b"x").status == 201
        assert os.path.exists(os.path.join(raw_root, b"d\xe9", b"a.txt"))


def test_utf8_and_special_file_names_download():
    with running_server() as (client, root):
        with open(os.path.join(root, "città #1%3F.txt"), "wb") as f:
            f.write(b"ok")
        r = client.get(f"/citt%C3%A0%20%231%253F.txt?token={TOKEN}")
        assert r.body == b"ok"


def test_download_cannot_escape_served_dir():
    with running_server() as (client, root):
        with open(os.path.join(os.path.dirname(root), "secret.txt"), "w") as f:
            f.write("secret")
        for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/%2e%2e%2fsecret.txt"):
            assert client.get(f"{path}?token={TOKEN}").status == 404


def test_index_html_does_not_replace_listing():
    with running_server() as (client, root):
        with open(os.path.join(root, "index.html"), "w") as f:
            f.write("my page")
        body = client.get(f"/?token={TOKEN}").body
        assert b"servepass-upload" in body and b'href="index.html"' in body
        assert client.get(f"/index.html?token={TOKEN}").body == b"my page"


def test_directory_without_slash_is_redirected():
    with running_server() as (client, root):
        os.mkdir(os.path.join(root, "sub"))
        r = client.get("/sub", Authorization=f"Bearer {TOKEN}")
        assert r.status == 301
        assert r.header("Location") == "/sub/"


# ---------------------------------------------------------------------------
# Upload safety
# ---------------------------------------------------------------------------

def test_upload_with_traversal_name_stays_inside_root():
    with running_server() as (client, root):
        r = client.upload(f"/?token={TOKEN}", "../../escape.txt", b"contained")
        assert r.status == 201

        inside = os.path.join(root, "escape.txt")
        outside = os.path.normpath(os.path.join(root, "..", "escape.txt"))
        assert open(inside, "rb").read() == b"contained"
        assert not os.path.exists(outside)


def test_upload_cannot_escape_into_sibling_directory():
    # served dir .../share, sibling .../share2 shares the name prefix
    with running_server() as (client, root):
        sibling = root + "2"
        os.mkdir(sibling)
        r = client.upload(f"/../share2/?token={TOKEN}", "pwn.txt", b"x")
        assert r.status == 403
        assert os.listdir(sibling) == []
        r = client.upload(f"/%2e%2e/share2/?token={TOKEN}", "pwn.txt", b"x")
        assert r.status == 403
        assert os.listdir(sibling) == []


def test_upload_into_subdirectory_with_space():
    with running_server() as (client, root):
        os.mkdir(os.path.join(root, "my photos"))
        r = client.upload(f"/my%20photos/?token={TOKEN}", "a.jpg", b"img")
        assert r.status == 201
        assert os.path.exists(os.path.join(root, "my photos", "a.jpg"))


def test_upload_does_not_overwrite_existing_files():
    with running_server() as (client, root):
        client.upload(f"/?token={TOKEN}", "hello.txt", b"second")
        client.upload(f"/?token={TOKEN}", "hello.txt", b"third")
        assert open(os.path.join(root, "hello.txt")).read() == "hi"
        assert open(os.path.join(root, "hello (1).txt")).read() == "second"
        assert open(os.path.join(root, "hello (2).txt")).read() == "third"


def test_browser_upload_redirects_back_to_listing():
    with running_server() as (client, root):
        r = client.upload(f"/?token={TOKEN}", "b.txt", b"x", headers={"Accept": "text/html"})
        assert r.status == 303
        assert r.header("Location") == "/"


def test_upload_over_limit_is_rejected_and_cleaned_up():
    with running_server(max_upload=100) as (client, root):
        # passes the Content-Length pre-check, caught while streaming
        r = client.upload(f"/?token={TOKEN}", "big.bin", b"x" * 1000)
        assert r.status == 413
        # rejected up front from Content-Length alone
        r = client.upload(f"/?token={TOKEN}", "huge.bin", b"x" * 200000)
        assert r.status == 413
        assert sorted(os.listdir(root)) == ["hello.txt"]  # no partial files left


def test_failed_save_gets_an_error_response():
    with running_server() as (client, root):
        r = client.upload(f"/?token={TOKEN}", "a" * 300 + ".txt", b"x")
        assert r.status == 500
        assert r.body == b"Could not save the file\n"
        assert os.listdir(root) == ["hello.txt"]  # temp file is gone


def test_upload_requires_token():
    with running_server() as (client, root):
        assert client.upload("/", "x.txt", b"x").status == 403
        assert not os.path.exists(os.path.join(root, "x.txt"))


def test_cross_origin_upload_is_refused():
    with running_server() as (client, root):
        cookie = {"Cookie": f"servepass_{client.port}={TOKEN}"}
        r = client.upload("/", "csrf.txt", b"x", headers=dict(cookie, Origin="https://evil.example"))
        assert r.status == 403
        r = client.upload("/", "csrf.txt", b"x", headers=dict(cookie, Origin="null"))
        assert r.status == 403
        assert not os.path.exists(os.path.join(root, "csrf.txt"))

        r = client.upload("/", "csrf.txt", b"x", headers=dict(cookie, **{"Sec-Fetch-Site": "cross-site"}))
        assert r.status == 403
        r = client.upload("/", "csrf.txt", b"x", headers=dict(cookie, **{"Sec-Fetch-Site": "same-site"}))
        assert r.status == 403
        assert not os.path.exists(os.path.join(root, "csrf.txt"))

        same = f"http://127.0.0.1:{client.port}"
        r = client.upload("/", "ok.txt", b"x", headers=dict(cookie, Origin=same))
        assert r.status == 201
        # what Chromium actually sends for the page's own form
        r = client.upload("/", "ok2.txt", b"x", headers=dict(cookie, Origin="null", **{"Sec-Fetch-Site": "same-origin"}))
        assert r.status == 201


def test_cross_origin_upload_is_refused_without_auth_too():
    with running_server(token=None) as (client, root):
        r = client.upload("/", "drive-by.txt", b"x", headers={"Origin": "https://evil.example"})
        assert r.status == 403
        assert not os.path.exists(os.path.join(root, "drive-by.txt"))


# ---------------------------------------------------------------------------
# HTTPS
# ---------------------------------------------------------------------------

def test_https_serves_and_fingerprint_matches_live_cert():
    with running_server(use_tls=True) as (client, _root):
        assert client.get(f"/hello.txt?token={TOKEN}").body == b"hi"

        ctx = ssl.create_default_context(cafile=client.cafile)
        with socket.create_connection(("127.0.0.1", client.port)) as raw:
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as s:
                der = s.getpeercert(binary_form=True)
                assert s.version() in ("TLSv1.2", "TLSv1.3")
        live = hashlib.sha256(der).hexdigest().upper()
        assert tls.fingerprint(client.cafile).replace(":", "") == live


def test_https_cookie_is_secure():
    with running_server(use_tls=True) as (client, _root):
        r = client.get(f"/?token={TOKEN}", Accept="text/html")
        assert "Secure" in r.header("Set-Cookie")


def test_plain_http_on_https_port_is_redirected():
    with running_server(use_tls=True) as (client, _root):
        plain = Client(client.port)
        r = plain.get("/some/path?x=1")
        assert r.status == 307
        assert r.header("Location") == f"https://127.0.0.1:{client.port}/some/path?x=1"


def test_stalled_client_does_not_block_https_server():
    with running_server(use_tls=True) as (client, _root):
        idle = socket.create_connection(("127.0.0.1", client.port))
        try:
            assert client.get(f"/hello.txt?token={TOKEN}").status == 200
        finally:
            idle.close()


def test_cert_is_cached_and_key_is_private():
    with temp_dir() as cfg:
        cert1, key1 = tls.ensure_cert("10.1.2.3", directory=cfg)
        fp1 = tls.fingerprint(cert1)
        cert2, _ = tls.ensure_cert("10.1.2.3", directory=cfg)
        assert tls.fingerprint(cert2) == fp1
        cert3, _ = tls.ensure_cert("10.9.9.9", directory=cfg)
        assert tls.fingerprint(cert3) != fp1
        if os.name == "posix":
            assert os.stat(key1).st_mode & 0o077 == 0


def _check_generated_cert(backend):
    with temp_dir() as d:
        cert, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        try:
            used = tls.generate_cert("10.1.2.3", cert, key, backend=backend)
        except tls.TLSUnavailable as e:
            raise unittest.SkipTest(str(e))
        assert used == backend
        tls.make_context(cert, key)  # cert and key belong together

        if not has_cryptography():
            return
        from cryptography import x509
        from cryptography.x509.oid import ExtendedKeyUsageOID
        import ipaddress
        c = x509.load_pem_x509_certificate(open(cert, "rb").read())
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert ipaddress.ip_address("10.1.2.3") in san.get_values_for_type(x509.IPAddress)
        assert "localhost" in san.get_values_for_type(x509.DNSName)
        eku = c.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        assert ExtendedKeyUsageOID.SERVER_AUTH in eku
        assert c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False


def test_cert_generation_with_cryptography():
    if not has_cryptography():
        raise unittest.SkipTest("cryptography not installed")
    _check_generated_cert("cryptography")


def test_cert_generation_with_openssl():
    if not shutil.which("openssl"):
        raise unittest.SkipTest("openssl not installed")
    _check_generated_cert("openssl")


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------

def test_cli_rejects_bad_option_combinations():
    with temp_dir() as d:
        for argv in (
            [d, "--key", "k.pem"],
            [d, "--http", "--cert", "c.pem"],
            [d, "--token", "has space"],
            [d, "--max-upload", "lots"],
            [d, "--port", "70000"],
            [d, "--port", "0"],
            [d, "--port", "abc"],
        ):
            raises(SystemExit, main, argv)


# ---------------------------------------------------------------------------
# Plain runner (no pytest required)
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    failures = 0
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        try:
            test()
            print(f"PASS  {test.__name__}")
        except unittest.SkipTest as exc:
            print(f"SKIP  {test.__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL  {test.__name__}: {type(exc).__name__}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    raise SystemExit(failures)
