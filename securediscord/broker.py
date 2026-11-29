"""RabbitMQ topology and helpers.

    browser --POST--> web --publish--> [chat] topic exchange
                                         |-- room.devops --> inbox.alice, inbox.bob
                                         '-- user.bob    --> inbox.bob
    browser <--SSE--- web <--consume--- inbox.<user>

    web --RPC (direct reply-to)--> ca.requests --> CA worker

Every user gets one durable inbox queue so messages sent while they are offline
wait for them (up to a TTL). The web tier publishes with the AMQP user_id
property set; RabbitMQ rejects the message if that doesn't match the
authenticated connection user, so the CA can trust who is asking.
"""

from __future__ import annotations

import contextlib
import json
import logging
import threading
import time
import uuid
from collections.abc import Iterator

import pika
from pika.exceptions import AMQPError

log = logging.getLogger(__name__)

CHAT_EXCHANGE = "chat"
CA_QUEUE = "ca.requests"
REPLY_TO = "amq.rabbitmq.reply-to"
INBOX_TTL_MS = 24 * 3600 * 1000
INBOX_MAX_LEN = 2000


def inbox_name(username: str) -> str:
    return f"inbox.{username}"


def connect(url: str) -> pika.BlockingConnection:
    params = pika.URLParameters(url)
    params.heartbeat = 30
    params.blocked_connection_timeout = 30
    params.connection_attempts = 3
    params.retry_delay = 2
    return pika.BlockingConnection(params)


def _connection_user(url: str) -> str:
    return pika.URLParameters(url).credentials.username


def declare_chat(channel) -> None:
    channel.exchange_declare(CHAT_EXCHANGE, exchange_type="topic", durable=True)


def ensure_inbox(channel, username: str, rooms: list[str]) -> str:
    declare_chat(channel)
    queue = inbox_name(username)
    channel.queue_declare(
        queue,
        durable=True,
        arguments={"x-message-ttl": INBOX_TTL_MS, "x-max-length": INBOX_MAX_LEN, "x-queue-type": "classic"},
    )
    channel.queue_bind(queue, CHAT_EXCHANGE, routing_key=f"user.{username}")
    for room in rooms:
        channel.queue_bind(queue, CHAT_EXCHANGE, routing_key=f"room.{room}")
    return queue


class RpcError(RuntimeError):
    pass


class Broker:
    """What the web tier needs from RabbitMQ. One connection per thread, because pika isn't thread safe."""

    def __init__(self, url: str):
        self.url = url
        self.user = _connection_user(url)
        self._local = threading.local()

    def _channel(self):
        conn = getattr(self._local, "conn", None)
        if conn is None or conn.is_closed:
            conn = self._local.conn = connect(self.url)
            self._local.channel = conn.channel()
            self._local.channel.confirm_delivery()
        return self._local.channel

    def _reset(self) -> None:
        conn = getattr(self._local, "conn", None)
        self._local.conn = None
        if conn is not None and conn.is_open:
            with contextlib.suppress(AMQPError):
                conn.close()

    def _with_retry(self, fn):
        try:
            return fn(self._channel())
        except AMQPError:
            # Idle connections get dropped by heartbeats; one reconnect is enough.
            self._reset()
            return fn(self._channel())

    def ensure_inbox(self, username: str, rooms: list[str]) -> None:
        self._with_retry(lambda ch: ensure_inbox(ch, username, rooms))

    def publish(self, routing_key: str, envelope: dict) -> None:
        body = json.dumps(envelope, separators=(",", ":")).encode()
        props = pika.BasicProperties(
            content_type="application/json",
            delivery_mode=pika.DeliveryMode.Persistent,
            message_id=envelope["id"],
            user_id=self.user,
            type="securediscord.envelope.v1",
        )

        def go(ch):
            declare_chat(ch)
            ch.basic_publish(CHAT_EXCHANGE, routing_key, body, props, mandatory=False)

        self._with_retry(go)

    def rpc(self, action: str, payload: dict, timeout: float = 10.0) -> dict:
        """Call the CA over RabbitMQ using direct reply-to (no reply queue to manage)."""
        conn = connect(self.url)
        try:
            ch = conn.channel()
            result: dict = {}
            corr = str(uuid.uuid4())

            def on_reply(_ch, _method, props, body):
                if props.correlation_id == corr:
                    result["body"] = body

            ch.basic_consume(REPLY_TO, on_reply, auto_ack=True)
            ch.basic_publish(
                "",
                CA_QUEUE,
                json.dumps({"action": action, **payload}).encode(),
                pika.BasicProperties(
                    content_type="application/json",
                    correlation_id=corr,
                    reply_to=REPLY_TO,
                    user_id=self.user,
                    expiration=str(int(timeout * 1000)),
                ),
            )
            deadline = time.monotonic() + timeout
            while "body" not in result:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RpcError("the CA did not answer in time")
                conn.process_data_events(time_limit=min(remaining, 0.5))
            return json.loads(result["body"])
        finally:
            if conn.is_open:
                conn.close()

    def stream(self, username: str, rooms: list[str], keepalive: float = 15.0) -> Iterator[dict | None]:
        """Yield envelopes from the user's inbox, or None every `keepalive` seconds of silence.

        Messages are acked only after the caller has taken them, so a dropped SSE
        connection puts unsent messages back in the queue.
        """
        conn = connect(self.url)
        try:
            ch = conn.channel()
            ch.basic_qos(prefetch_count=50)
            queue = ensure_inbox(ch, username, rooms)
            for method, _props, body in ch.consume(queue, inactivity_timeout=keepalive):
                if method is None:
                    yield None
                    continue
                try:
                    envelope = json.loads(body)
                except ValueError:
                    ch.basic_ack(method.delivery_tag)
                    continue
                yield envelope
                ch.basic_ack(method.delivery_tag)
        finally:
            try:
                if conn.is_open:
                    conn.close()
            except AMQPError:
                pass
