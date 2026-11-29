"""The CA worker. Listens on ca.requests, signs, publishes certificates to LDAP, answers over direct reply-to.

Run with:  python -m securediscord.ca_service
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path

import pika
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pika.exceptions import AMQPConnectionError, AMQPError

from . import broker, pki
from .common import b64d
from .config import CaSettings
from .directory import Directory, DirectoryUnavailable

log = logging.getLogger("securediscord.ca")


class CaService:
    def __init__(
        self, ca: pki.CertificateAuthority, directory: Directory, *, cert_days: int = 7, audit_dir: Path | None = None
    ):
        self.ca = ca
        self.directory = directory
        self.cert_days = cert_days
        self.audit_dir = audit_dir

    def handle(self, request: dict) -> dict:
        action = request.get("action")
        try:
            if action == "ca_cert":
                return {"ok": True, "cert_pem": self.ca.cert_pem, "fingerprint": pki.fingerprint(self.ca.cert)}
            if action == "enroll":
                return self._enroll(request)
            if action == "cert_by_serial":
                return self._by_serial(str(request.get("serial", "")))
            if action == "verify":
                cert = x509.load_pem_x509_certificate(str(request.get("cert_pem", "")).encode())
                result = self.ca.verify(cert)
                return {"ok": True, "valid": result.valid, "reason": result.reason}
            return {"ok": False, "error": f"unknown action {action!r}"}
        except pki.EnrollmentError as exc:
            return {"ok": False, "error": str(exc)}
        except (ValueError, TypeError) as exc:
            log.info("bad request: %s", exc)
            return {"ok": False, "error": "malformed request"}
        except DirectoryUnavailable as exc:
            log.error("directory error: %s", exc)
            return {"ok": False, "error": "directory unavailable"}

    def _enroll(self, request: dict) -> dict:
        username = request.get("username")
        cert = self.ca.issue(
            username=username,
            sign_spki=b64d(request.get("sign_spki", ""), max_len=512),
            enc_spki=b64d(request.get("enc_spki", ""), max_len=1024),
            nonce=request.get("nonce"),
            pop_signature=b64d(request.get("pop", ""), expected_len=64),
            days=self.cert_days,
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        self.directory.publish_certificate(username, der)
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        self._audit(username, cert, pem)
        log.info("issued certificate serial=%s for %s", pki.serial_hex(cert), username)
        return {"ok": True, "cert_pem": pem, "serial": pki.serial_hex(cert)}

    def _by_serial(self, serial: str) -> dict:
        """Old certificates stay retrievable so signatures made before a key rotation still verify."""
        if self.audit_dir is None or not re.fullmatch(r"[0-9a-f]{1,40}", serial):
            return {"ok": False, "error": "unknown serial"}
        path = self.audit_dir / "issued" / f"{serial}.pem"
        if not path.is_file():
            return {"ok": False, "error": "unknown serial"}
        return {"ok": True, "cert_pem": path.read_text()}

    def _audit(self, username: str, cert: x509.Certificate, pem: str) -> None:
        if self.audit_dir is None:
            return
        issued = self.audit_dir / "issued"
        issued.mkdir(parents=True, exist_ok=True)
        (issued / f"{pki.serial_hex(cert)}.pem").write_text(pem)
        line = {
            "serial": pki.serial_hex(cert),
            "username": username,
            "not_after": cert.not_valid_after_utc.isoformat(),
            "fingerprint": pki.fingerprint(cert),
        }
        with (self.audit_dir / "issued.jsonl").open("a") as fh:
            fh.write(json.dumps(line) + "\n")


def serve(settings: CaSettings) -> None:
    ca = pki.CertificateAuthority.load_or_create(settings.ca_dir, settings.key_passphrase)
    log.info("CA ready, fingerprint %s", pki.fingerprint(ca.cert))
    service = CaService(ca, Directory(settings.ldap), cert_days=settings.cert_days, audit_dir=Path(settings.ca_dir))

    def on_request(ch, method, props: pika.BasicProperties, body: bytes):
        if settings.registration_authority and props.user_id != settings.registration_authority:
            # RabbitMQ guarantees user_id matches the publisher's login, so this is a real check.
            log.warning("dropping request from unexpected publisher %r", props.user_id)
            ch.basic_ack(method.delivery_tag)
            return
        try:
            request = json.loads(body)
            response = service.handle(request) if isinstance(request, dict) else {"ok": False, "error": "bad json"}
        except ValueError:
            response = {"ok": False, "error": "bad json"}
        if props.reply_to:
            ch.basic_publish(
                "",
                props.reply_to,
                json.dumps(response).encode(),
                pika.BasicProperties(correlation_id=props.correlation_id, content_type="application/json"),
            )
        ch.basic_ack(method.delivery_tag)

    delay = 1
    while True:
        try:
            conn = broker.connect(settings.rabbitmq_url)
            ch = conn.channel()
            ch.queue_declare(broker.CA_QUEUE, durable=True)
            ch.basic_qos(prefetch_count=4)
            ch.basic_consume(broker.CA_QUEUE, on_request)
            log.info("listening on %s", broker.CA_QUEUE)
            delay = 1
            ch.start_consuming()
        except AMQPConnectionError as exc:
            log.warning("broker not reachable (%s), retrying in %ss", exc.__class__.__name__, delay)
        except AMQPError as exc:
            log.warning("broker connection lost (%s), reconnecting", exc.__class__.__name__)
        time.sleep(delay)
        delay = min(delay * 2, 30)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("pika").setLevel(logging.WARNING)
    serve(CaSettings.from_env())


if __name__ == "__main__":
    main()
