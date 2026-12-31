"""Web APIs that ask for a certificate: a real TLS server that accepts only one of them."""

import http.server
import json
import ssl
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.siem.inputs.base import InputError, Setup
from app.siem.inputs.web import HttpInput

NOW = datetime.now(UTC)


def certificate(
    name: str, issuer: tuple[x509.Certificate, Any] | None = None, days: int = 60
) -> tuple[x509.Certificate, Any]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    made = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer[0].subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=90))
        .not_valid_after(NOW + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(issuer[1] if issuer else key, hashes.SHA256())
    )
    return made, key


def pem(made: tuple[x509.Certificate, Any]) -> tuple[str, str]:
    key = made[1].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())  # fmt: skip
    return made[0].public_bytes(serialization.Encoding.PEM).decode(), key.decode()


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[int, dict[str, str]]]:
    folder: Path = tmp_path_factory.mktemp("mtls")
    authority = certificate("Test authority")
    other = certificate("Other authority")
    names = {
        "ca": pem(authority)[0], "other-ca": pem(other)[0],
        **{f"{n}.{part}": pem(made)[i] for n, made in {
            "good": certificate("orisoc", authority), "over": certificate("orisoc", authority, -1),
            "stranger": certificate("orisoc", other),
        }.items() for i, part in enumerate(("crt", "key"))},
    }  # fmt: skip
    crt, key = pem(certificate("localhost", authority))
    (folder / "server.pem").write_text(crt + key)
    (folder / "ca.pem").write_text(names["ca"])

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            who = dict(x[0] for x in self.connection.getpeercert()["subject"])  # type: ignore[attr-defined]
            body = json.dumps([{"message": f"hello {who['commonName']}"}]).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: Any) -> None:
            pass

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "server.pem")
    context.load_verify_locations(folder / "ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    web.socket = context.wrap_socket(web.socket, server_side=True)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    yield web.server_address[1], names
    web.shutdown()


def ask(server: tuple[int, dict[str, str]], **values: Any) -> list[Any]:
    port, secrets = server
    host = values.pop("host", "localhost")
    settings = HttpInput.Settings(url=f"https://{host}:{port}/", **values)
    setup = Setup(Path("/none"), Path("/none"), "default", httpx.Client(), secrets.get)
    reader = HttpInput(settings, setup)
    try:
        return reader.fetch({}).records
    finally:
        reader.close()


def test_a_client_certificate_opens_the_door(server: tuple[int, dict[str, str]]) -> None:
    found = ask(server, ca_file="ca", client_cert_file="good.crt", client_key_file="good.key")
    assert "hello orisoc" in str(found)


@pytest.mark.parametrize(("values", "why"), [
    ({"ca_file": "ca"}, "No answer"),
    ({"ca_file": "ca", "client_cert_file": "stranger.crt", "client_key_file": "stranger.key"},
     "No answer"),
    ({"ca_file": "ca", "client_cert_file": "over.crt", "client_key_file": "over.key"}, "ended on"),
    ({"ca_file": "ca", "client_cert_file": "good.crt", "client_key_file": "over.key"},
     "does not belong"),
    ({"ca_file": "other-ca", "client_cert_file": "good.crt", "client_key_file": "good.key"},
     "No answer"),
    ({"ca_file": "ca", "client_cert_file": "good.crt", "client_key_file": "good.key",
      "host": "127.0.0.1"}, "No answer"),
    ({"client_cert_file": "good.key", "client_key_file": "good.key"}, "no certificate"),
])  # fmt: skip
def test_everything_else_fails_and_says_no_key(
    server: tuple[int, dict[str, str]], values: dict[str, Any], why: str
) -> None:
    with pytest.raises(InputError, match=why) as refused:
        ask(server, **values)
    assert "PRIVATE" not in str(refused.value)


def test_certificate_and_key_belong_together() -> None:
    with pytest.raises(ValueError, match="belong together"):
        HttpInput.Settings(url="https://x.example/", client_cert_file="a")
