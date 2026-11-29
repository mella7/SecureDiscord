# Protocol

Everything here is implemented twice, in `securediscord/e2e.py` + `securediscord/protocol.py` and in `securediscord/web/static/js/e2e.js` + `x509.js`. `tests/test_js_interop.py` keeps the two in sync.

## Keys

Each device has two key pairs, generated with WebCrypto (or `cryptography` in the CLI):

| Key | Algorithm | Used for |
|---|---|---|
| signing | ECDSA P-256, SHA-256 | signing envelopes and the enrollment proof |
| encryption | RSA-OAEP 3072, SHA-256, e = 65537 | unwrapping per-message AES keys |

Using two keys keeps signing and encryption apart, which is the usual rule (and WebCrypto enforces it anyway: an RSA-OAEP key can't sign).

## Enrollment

```mermaid
sequenceDiagram
    participant B as Browser
    participant W as web (RA)
    participant Q as RabbitMQ
    participant C as CA worker
    participant L as LDAP

    B->>W: GET /api/enroll/nonce
    W-->>B: nonce (stored in session, single use)
    Note over B: generate both key pairs<br/>pop = ECDSA(sign_priv, msg)
    B->>W: POST /api/enroll {sign_spki, enc_spki, pop}
    W->>Q: publish ca.requests {action: enroll, username from session, nonce, ...}<br/>user_id=web, reply_to=amq.rabbitmq.reply-to
    Q->>C: deliver (RabbitMQ has checked user_id == login)
    Note over C: check user_id == web<br/>check key types and sizes<br/>verify pop
    C->>L: replace userCertificate;binary (as cn=ca)
    C->>Q: reply {cert_pem, serial}
    Q->>W: direct reply-to
    W-->>B: cert_pem
    Note over B: verify CA signature,<br/>CN == me, SPKI == my key
```

The proof of possession is an ECDSA signature over these lines joined with `\n`:

```
securediscord/enroll/v1
<username>
<nonce>
<base64 DER SubjectPublicKeyInfo of the signing key>
<base64 DER SubjectPublicKeyInfo of the encryption key>
```

Binding the username and nonce stops replays and stops anyone from getting their key certified under someone else's name.

## Certificate profile

| Field | Value |
|---|---|
| Issuer | `O=SecureDiscord, CN=SecureDiscord Root CA` (ECDSA P-256, self-signed, 10 years, `pathLen=0`) |
| Subject | `O=SecureDiscord, OU=users, CN=<username>` |
| Subject public key | the user's ECDSA P-256 signing key |
| Validity | 7 days (`SD_CERT_DAYS`) |
| Basic constraints | `CA:FALSE`, critical |
| Key usage | `digitalSignature`, critical |
| SKI / AKI | yes |
| `2.25.147609745125000604768546114434425051921` | non-critical, `extnValue` is the DER SubjectPublicKeyInfo of the user's RSA-OAEP encryption key |

The extension OID uses the `2.25` arc (ITU-T X.667), which lets anyone mint an OID from a UUID without registering a number.

You can inspect any issued certificate with OpenSSL:

```bash
docker compose exec ca sh -c 'ls /var/lib/securediscord/ca/issued'
docker compose exec ca cat /var/lib/securediscord/ca/issued/<serial>.pem | openssl x509 -noout -text
```

## Envelope

```json
{
  "v": 1,
  "id": "1b7e1f5c-3f3a-4c51-9a55-5d1c0f2f7a10",
  "from": "alice",
  "to": { "type": "room", "name": "devops" },
  "ts": "2026-11-28T21:04:05.123Z",
  "cert_serial": "3cb39d8d8dc23cfb097a9d214f654d5647557c75",
  "iv": "<base64, 12 bytes>",
  "ct": "<base64, AES-256-GCM of {\"text\": \"...\"}>",
  "keys": { "alice": "<base64, 384 bytes>", "bob": "<base64, 384 bytes>" },
  "sig": "<base64, 64 bytes r||s>"
}
```

- `to.type` is `room` (an LDAP group) or `user` (a direct message).
- `keys` holds the message's AES key wrapped with RSA-OAEP for each recipient, the sender included.
- `cert_serial` says which of the sender's certificates to verify with, so signatures survive key rotation.

### Signing input

The signature covers a compact JSON array. Every element is an ASCII string, so Python's `json.dumps(..., separators=(",", ":"))` and the browser's `JSON.stringify` produce identical bytes:

```
["securediscord/msg/v1", id, from, to.type, to.name, ts, cert_serial, iv, ct, [[user, wrapped], ...sorted by user]]
```

### What the server checks

`protocol.validate()` rejects an envelope unless:

- it has exactly the fields above and `v == 1`
- `id` is a lowercase UUIDv4
- `from` equals the logged-in user
- names match `^[a-z][a-z0-9_-]{1,31}$`
- `ts` is within 5 minutes of server time
- `iv` is 12 bytes, `sig` is 64 bytes, every wrapped key is 384 bytes, `ct` is between 16 bytes and 64 KiB
- there are between 1 and 64 recipients

and the API additionally requires room membership (from LDAP) for room messages and an existing user for DMs. It cannot check the signature meaningfully, and it doesn't try: that is the receiver's job.

## Routing

| Routing key | Published for | Bound queues |
|---|---|---|
| `room.<group>` | room messages | `inbox.<member>` for every member of the LDAP group |
| `user.<name>` | direct messages, plus a copy to `user.<sender>` | `inbox.<name>` |

Inboxes are durable with a 24h message TTL and a 2000 message cap. The web tier acks a message only after it has been written to the browser's event stream, so a dropped connection puts it back in the queue.
