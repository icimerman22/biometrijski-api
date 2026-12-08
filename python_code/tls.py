import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


HOST = "127.0.0.1"


@dataclass(frozen=True)
class LocalTLS:
    server: ssl.SSLContext
    client: ssl.SSLContext
    client_without_certificate: ssl.SSLContext
    ca_certificate: str


def _context(protocol, authority):
    context = ssl.SSLContext(protocol)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    context.load_verify_locations(cadata=authority)
    return context


def _certificate(subject, key, issuer, now):
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
    )


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _load_identity(context, directory, label, builder, key, authority_key):
    certificate_path = directory / f"{label}.pem"
    key_path = directory / f"{label}.key"
    certificate_path.write_bytes(builder.sign(authority_key, hashes.SHA256()).public_bytes(
        serialization.Encoding.PEM,
    ))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    context.load_cert_chain(certificate_path, key_path)


def create_local_tls() -> LocalTLS:
    now = datetime.now(timezone.utc)
    ca_name = _name("Biometrijski API Local CA")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    authority = (
        _certificate(ca_name, ca_key, ca_name, now)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("ascii")
    )
    server = _context(ssl.PROTOCOL_TLS_SERVER, authority)
    server.verify_mode = ssl.CERT_REQUIRED
    client = _context(ssl.PROTOCOL_TLS_CLIENT, authority)
    with TemporaryDirectory(prefix="biometrijski-tls-") as directory:
        for context, label, subject, usage in (
            (server, "server", HOST, ExtendedKeyUsageOID.SERVER_AUTH),
            (client, "client", "Biometrijski API Client", ExtendedKeyUsageOID.CLIENT_AUTH),
        ):
            key = ec.generate_private_key(ec.SECP256R1())
            certificate = (
                _certificate(_name(subject), key, ca_name, now)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            )
            if label == "server":
                certificate = certificate.add_extension(
                    x509.SubjectAlternativeName([x509.IPAddress(ip_address(HOST))]), critical=False,
                )
            _load_identity(context, Path(directory), label, certificate, key, ca_key)
    return LocalTLS(server, client, _context(ssl.PROTOCOL_TLS_CLIENT, authority), authority)
