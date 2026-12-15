"""Self-signed X.509 TLS certificate generation and inspection for HTTPS port 8443."""

from __future__ import annotations

import ipaddress
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _parse_san_entry(host: str) -> x509.GeneralName | None:
    cleaned = host.strip()
    if not cleaned:
        return None
    try:
        return x509.IPAddress(ipaddress.ip_address(cleaned))
    except ValueError:
        return x509.DNSName(cleaned)


def ensure_tls_certificate(
    cert_dir: Path,
    *,
    public_host: str = "",
    force_regenerate: bool = False,
) -> tuple[Path, Path]:
    """Ensure a valid TLS certificate and private key exist in `cert_dir`."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "cert.pem"
    key_path = cert_dir / "key.pem"

    if not force_regenerate and cert_path.is_file() and key_path.is_file():
        return cert_path, key_path

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(tz=UTC)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "XSenseMon"),
            x509.NameAttribute(NameOID.COMMON_NAME, public_host.strip() or "xsensemon.local"),
        ]
    )

    sans: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.DNSName("xsensemon.local"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    extra_san = _parse_san_entry(public_host)
    if extra_san is not None and extra_san not in sans:
        sans.append(extra_san)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )

    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    tmp_key = key_path.with_name(f".key.pem.tmp.{os.getpid()}")
    fd = os.open(tmp_key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(key_pem)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_key, key_path)
        os.chmod(key_path, 0o600)
    except OSError:
        tmp_key.unlink(missing_ok=True)
        raise

    tmp_cert = cert_path.with_name(f".cert.pem.tmp.{os.getpid()}")
    try:
        with tmp_cert.open("wb") as handle:
            handle.write(cert_pem)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_cert, cert_path)
        os.chmod(cert_path, 0o644)
    except OSError:
        tmp_cert.unlink(missing_ok=True)
        raise

    return cert_path, key_path


def inspect_tls_certificate(cert_path: Path) -> dict[str, Any]:
    """Return human-readable metadata for the active TLS certificate."""
    if not cert_path.is_file():
        return {"exists": False}
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        fingerprint = cert.fingerprint(hashes.SHA256()).hex(":").upper()
        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            sans = [str(name.value) for name in san_ext]
        except x509.ExtensionNotFound:
            sans = []
        return {
            "exists": True,
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "fingerprint_sha256": fingerprint,
            "sans": sans,
            "is_self_signed": cert.subject == cert.issuer,
        }
    except Exception as exc:  # noqa: BLE001
        return {"exists": True, "error": str(exc)}
