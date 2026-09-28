"""
TLS support for servepass.

A self-signed certificate is created on first run for the LAN IP and cached
in the user's config directory, so the browser warning only has to be
accepted once per network address. The SHA-256 fingerprint is printed in the
banner so the user can check it against what the browser shows.

Certificates are generated with the `cryptography` package when it is
installed (`pip install "servepass[tls]"`), otherwise with the `openssl`
command line tool. If neither is available, TLSUnavailable is raised.
"""

import datetime
import hashlib
import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

CERT_VALID_DAYS = 365
# regenerate a cached certificate once it is this old, well before it expires
CERT_REUSE_DAYS = 330


class TLSUnavailable(Exception):
    """No way to generate a certificate on this machine."""


def config_dir():
    """Per-user directory where servepass keeps its certificate."""
    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    elif sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "servepass")


def _hostnames():
    """DNS names to put in the certificate besides the IP."""
    names = ["localhost"]
    try:
        host = socket.gethostname().split(".")[0]
    except OSError:
        host = ""
    if host and host != "localhost" and re.fullmatch(r"[A-Za-z0-9-]{1,63}", host):
        names += [host, host + ".local"]
    return names


def _san_ips(ip):
    ips = ["127.0.0.1"]
    if ip and ip not in ips:
        ips.insert(0, ip)
    return ips


def _generate_with_cryptography(ips, names, cert_path, key_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "servepass")])
    now = datetime.datetime.now(datetime.timezone.utc)
    san = [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    san += [x509.DNSName(n) for n in names]
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=CERT_VALID_DAYS))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key_pem)
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


_OPENSSL_CONFIG = """\
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no

[dn]
CN = servepass

[v3]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = {san}
"""


def _generate_with_openssl(ips, names, cert_path, key_path):
    openssl = shutil.which("openssl")
    if not openssl:
        raise TLSUnavailable("openssl not found")
    san = ",".join([f"IP:{i}" for i in ips] + [f"DNS:{n}" for n in names])
    with tempfile.TemporaryDirectory() as tmp:
        cfg = os.path.join(tmp, "openssl.cnf")
        with open(cfg, "w") as f:
            f.write(_OPENSSL_CONFIG.format(san=san))
        cmd = [
            # RSA rather than EC: works with every OpenSSL and LibreSSL (macOS)
            openssl, "req", "-x509", "-newkey", "rsa:2048",
            "-nodes", "-sha256", "-days", str(CERT_VALID_DAYS),
            "-keyout", key_path, "-out", cert_path, "-config", cfg,
        ]
        result = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True
        )
        if result.returncode != 0:
            raise TLSUnavailable("openssl failed: " + result.stderr.strip()[-300:])
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass


def cryptography_available():
    """True if the `cryptography` package is installed and actually loads."""
    try:
        from cryptography import x509  # noqa: F401
        from cryptography.hazmat.primitives.asymmetric import ec  # noqa: F401
        return True
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException:
        # ImportError, or a broken binary install (pyo3 raises PanicException,
        # which derives from BaseException)
        return False


def generate_cert(ip, cert_path, key_path, backend=None):
    """
    Write a self-signed certificate and key for `ip`.
    backend: None (auto), "cryptography" or "openssl".
    Returns the backend name that was used.
    """
    ips, names = _san_ips(ip), _hostnames()
    if backend in (None, "cryptography"):
        if cryptography_available():
            _generate_with_cryptography(ips, names, cert_path, key_path)
            return "cryptography"
        if backend == "cryptography":
            raise TLSUnavailable("the cryptography package is not installed or broken")
    _generate_with_openssl(ips, names, cert_path, key_path)
    return "openssl"


def ensure_cert(ip, directory=None):
    """
    Return (cert_path, key_path) of a cached self-signed certificate for `ip`,
    creating it if it is missing or getting old.
    """
    directory = os.path.join(directory or config_dir(), "tls")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    stem = re.sub(r"[^0-9A-Za-z.]", "_", ip or "localhost")
    cert_path = os.path.join(directory, stem + "-cert.pem")
    key_path = os.path.join(directory, stem + "-key.pem")

    if os.path.exists(cert_path) and os.path.exists(key_path):
        age_days = (time.time() - os.path.getmtime(cert_path)) / 86400
        if age_days < CERT_REUSE_DAYS:
            return cert_path, key_path

    # generate into temporary names and swap in, so a crash never leaves
    # a mismatched cert/key pair behind
    tmp_cert, tmp_key = cert_path + ".new", key_path + ".new"
    try:
        generate_cert(ip, tmp_cert, tmp_key)
        os.replace(tmp_key, key_path)
        os.replace(tmp_cert, cert_path)
    finally:
        for p in (tmp_cert, tmp_key):
            if os.path.exists(p):
                os.remove(p)
    return cert_path, key_path


def fingerprint(cert_path):
    """SHA-256 fingerprint of the first certificate in a PEM file, as AA:BB:..."""
    with open(cert_path) as f:
        pem = f.read()
    match = re.search(
        r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S
    )
    if not match:
        raise ValueError(f"no certificate found in {cert_path}")
    der = ssl.PEM_cert_to_DER_cert(match.group(0))
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def make_context(cert_path, key_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_path, key_path)
    return ctx
