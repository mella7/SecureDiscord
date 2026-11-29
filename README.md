# SecureDiscord

[![ci](https://github.com/mella7/SecureDiscord/actions/workflows/ci.yml/badge.svg)](https://github.com/mella7/SecureDiscord/actions/workflows/ci.yml)

A team chat where the server never sees a single message in clear text.

People sign in with their LDAP account, their browser generates its own keys, a small internal CA certifies those keys over RabbitMQ, and every message is encrypted and signed in the browser before it leaves. The web server and the broker only ever handle ciphertext. Rooms are LDAP groups, so access is managed where it already is: in the directory.

![A room with the inspector open](docs/screenshots/room.png)

<p>
  <img src="docs/screenshots/dm.png" width="49%" alt="A direct message sent from the terminal client">
  <img src="docs/screenshots/login.png" width="49%" alt="Sign in with an LDAP account">
</p>

The panel on the right is the point of the demo. Click any message and you see every check your browser ran on it (CA signature, validity, name, ECDSA signature, decryption) next to the exact envelope that went through RabbitMQ.

## How it fits together

```mermaid
flowchart LR
    subgraph browser["Browser (WebCrypto)"]
        keys["ECDSA P-256 signing key<br/>RSA-OAEP 3072 encryption key<br/>non-extractable, in IndexedDB"]
    end

    subgraph app["app machine"]
        web["web<br/>Flask + gunicorn<br/>auth, routing, RA"]
        ca["ca worker<br/>issues X.509 certs"]
    end

    subgraph broker["broker machine"]
        mq[("RabbitMQ<br/>chat topic exchange<br/>inbox.* queues<br/>ca.requests")]
    end

    subgraph directory["directory machine"]
        ldap[("OpenLDAP<br/>people, groups = rooms<br/>userCertificate")]
    end

    browser -- "HTTPS: JSON + Server-Sent Events" --> web
    web -- "bind + search" --> ldap
    web -- "publish / consume envelopes" --> mq
    web -- "RPC: enroll" --> mq
    mq -- "ca.requests" --> ca
    ca -- "publish userCertificate" --> ldap
```

| Piece | What it does |
|---|---|
| **web** (`securediscord/web`) | Logs people in against LDAP (search, then bind as the user), keeps a signed session cookie, acts as the CA's registration authority, validates envelopes and routes them. Streams each user's inbox to the browser over Server-Sent Events. |
| **ca** (`securediscord/ca_service.py`) | Consumes `ca.requests`, checks proof of possession, issues 7-day certificates, writes them to the user's `userCertificate` attribute in LDAP and keeps an audit log. Answers through RabbitMQ direct reply-to. |
| **RabbitMQ** | One topic exchange `chat`. Every user has a durable `inbox.<user>` queue bound to `user.<user>` and to `room.<group>` for each LDAP group they're in, so messages wait while they're offline. |
| **OpenLDAP** | `ou=people`, `ou=groups` (each group is a room), `ou=services` for the two service accounts. ACLs let only the CA account write certificates. |
| **browser** (`web/static/js`) | Plain ES modules, no build step, no crypto libraries. A small DER reader is enough to verify the CA's X.509 signatures with WebCrypto. |
| **CLI** (`securediscord/cli.py`) | Same protocol from a terminal, handy for bots and for the smoke test. |

## What happens to a message

**Signing in for the first time** the browser creates two key pairs: ECDSA P-256 for signing and RSA-OAEP 3072 for receiving. The private halves are created non-extractable, so even code running on the page can use them but can't read them out. It asks the server for a nonce, signs `username + nonce + both public keys`, and sends that to `/api/enroll`. The web tier adds the username from the session (never from the request) and forwards it to the CA over RabbitMQ. The CA verifies the proof of possession and issues a certificate whose subject key is the signing key, with the encryption key in a private extension (OID `2.25.<uuid>`), so one CA signature covers the whole identity. The browser checks the certificate it got back really contains its own keys before using it.

**Sending** to a room: fetch the members' certificates, verify each against the pinned CA, pull out their encryption keys. Then one fresh AES-256-GCM key per message, wrapped with RSA-OAEP for every member (and for yourself, so you can read your own history), and an ECDSA signature over a canonical form of the whole envelope.

**Receiving**: unwrap your copy of the AES key, decrypt, then look up the sender's certificate by the serial in the envelope, check it chains to the CA, was valid when the message was sent and carries the sender's name, and verify the signature. Old messages still verify after someone rotates keys because the CA keeps every certificate it issued.

**The server** checks the envelope's shape and sizes, that `from` matches the session, that you're in the room you post to, and routes it. That's all it can do with it.

The full wire format and certificate profile are in [docs/protocol.md](docs/protocol.md), and the RabbitMQ permissions and LDAP ACLs are in [docs/architecture.md](docs/architecture.md).

## Run it

You need Docker with Compose.

```bash
git clone https://github.com/mella7/SecureDiscord.git && cd SecureDiscord
make up            # = python3 scripts/bootstrap.py && docker compose up -d --build --wait
grep DEMO_PASSWORD .env
```

Open http://localhost:8080 and sign in as `alice`, `bob`, `carol` or `dave` (different browsers or private windows if you want several at once). `alice` is in every room, `carol` isn't in `#devops`, so it's a good one to try access control with.

There are no default passwords anywhere. `scripts/bootstrap.py` generates every secret into `.env` (mode 600) and renders the LDAP seed and RabbitMQ definitions with salted hashes, all of it git-ignored.

**Watch the wire:** the RabbitMQ management UI is on http://localhost:15672 (user `admin`, password `RABBITMQ_ADMIN_PASSWORD` in `.env`). Open `inbox.carol`, use *Get messages* without acking, and you'll see exactly what the inspector shows: base64, nothing else.

**Talk from a terminal:**

```bash
pip install -e .
export SD_PASSWORD=$(grep DEMO_PASSWORD .env | cut -d= -f2)
securediscord --user dave listen
securediscord --user dave send --room devops "deploy is green"
```

### Across three machines

The original version of this project ran each server on its own Linux VM, and that's still the most honest way to show it. The `Vagrantfile` brings up three Ubuntu VMs on a private network:

| VM | IP | Runs |
|---|---|---|
| `sd-directory` | 192.168.56.10 | OpenLDAP, port 389 reachable only from the app VM |
| `sd-broker` | 192.168.56.11 | RabbitMQ, port 5672 reachable only from the app VM |
| `sd-app` | 192.168.56.12 | CA worker, web, Caddy with TLS on 443 |

```bash
make vagrant       # bootstrap with --public-host 192.168.56.12, then vagrant up
```

Then open https://192.168.56.12 and accept Caddy's internal certificate. HTTPS isn't optional there: browsers only expose WebCrypto on secure origins, and `localhost` is the only plain-HTTP exception. The firewall rules go in Docker's `DOCKER-USER` chain because published container ports bypass the normal `INPUT` chain, which is easy to get wrong.

## Tests

```bash
pip install -e ".[dev]"
pytest             # 60 tests: PKI, protocol, LDAP (mocked), Flask API, and JS <-> Python interop
make smoke         # against a running stack
```

The interop test runs the browser modules under Node and the Python implementation against each other: Python seals, JS opens and verifies; JS seals, Python opens and verifies; the CA accepts a proof of possession made by WebCrypto; and the canonical signing input is compared byte for byte.

CI (`.github/workflows/ci.yml`) lints, runs the tests, audits dependencies with `pip-audit`, then builds and starts the whole compose stack, runs the end-to-end smoke test against it and scans the image with Trivy.

## Security notes

What it defends against:

- A curious or compromised web server, broker or LDAP admin reading messages. They only have ciphertext.
- Someone forging a message from another user. Signatures are checked against CA-issued certificates in the receiving browser.
- Someone getting a certificate for a key they don't hold, or under someone else's name. Proof of possession plus the username coming from the authenticated session.
- Anything other than the web tier asking the CA for certificates. The web tier publishes with the AMQP `user_id` property, RabbitMQ rejects it if it doesn't match the connection's login, and the CA drops requests from anyone else.
- LDAP filter injection and the empty-password "unauthenticated bind" trick. Usernames are validated against a strict pattern, filters are escaped, and empty passwords never reach the server.
- CSRF and XSS. `SameSite=Strict` cookies, a required custom header on every POST, a strict Content-Security-Policy with no inline script, and messages are only ever rendered with `textContent`.

What it doesn't, and you should know:

- **The CA is the trust anchor.** Whoever runs the CA could issue a certificate for a key they control. The browser pins the CA fingerprint on first use and stops if it ever changes, but there's no key transparency log or safety-number comparison between users yet.
- **The server serves the JavaScript.** Same caveat as every web-based E2E app: a malicious server could ship code that leaks keys. Subresource integrity or a packaged client would be the fix.
- **One device per user.** Signing in on a second browser rotates the user's keys, and the first browser can no longer read new messages. Proper multi-device needs per-device certificates.
- **No forward secrecy.** Messages are wrapped to long-lived RSA keys (7-day certificates limit the window). A ratchet would fix that.
- **Metadata is visible** to the server and broker: who talks to whom, when, and message sizes.
- **Internal traffic is plain LDAP and AMQP** between machines. It's firewalled to the app VM, but LDAPS and AMQPS are the next step, ideally with certificates from the same CA.

## Project layout

```
securediscord/
  pki.py            CA: key handling, issuing, verifying, proof of possession
  protocol.py       envelope format, canonical signing input, server-side validation
  e2e.py            client crypto in Python (mirrors static/js/e2e.js)
  directory.py      LDAP: search-then-bind, groups, certificates
  broker.py         RabbitMQ topology, publishing, RPC, inbox streaming
  ca_service.py     the CA worker
  cli.py            terminal client
  web/              Flask app, templates, and the browser client (der.js, x509.js, e2e.js, store.js, app.js)
deploy/
  ldap/             ACLs (+ generated seed)
  rabbitmq/         broker config (+ generated definitions)
  multi-host/       one compose file per machine, Caddyfile, Vagrant provisioner
scripts/            bootstrap.py (secrets), smoke_test.py
tests/              pytest suite and the Node interop driver
docs/               architecture, protocol, screenshots
```

## Where it came from

The first version was a TEK-UP school project: a Python messenger with a RabbitMQ-based CA and LDAP login, spread over a few Linux VMs. The architecture was the interesting part, but the messaging itself never got finished, and it had the shortcuts you take under a school deadline: keys committed to the repo, a hardcoded LDAP admin password, user input going straight into LDAP queries.

This is a full rewrite that keeps the same building blocks and takes them seriously:

| | First version | Now |
|---|---|---|
| Message crypto | RSA applied directly to the message text | AES-256-GCM per message, RSA-OAEP key wrapping, ECDSA signatures |
| Where keys live | `.pem` files on disk, private keys in git | Generated in the browser, non-extractable, never sent anywhere |
| CA protocol | `action::data` strings split on `::` over a hardcoded IP | JSON RPC over direct reply-to, publisher verified with AMQP `user_id` |
| Certificates | Signed any CSR, copied its extensions | Proof of possession, fixed profile, 7-day validity, published to LDAP |
| LDAP | f-string DNs and filters, admin bind, hardcoded password | Search then bind, escaped filters, least-privilege service accounts and ACLs |
| Secrets | In the source | Generated per deployment, nothing committed |
| Deploy | Manual VMs | Compose on one host, or three VMs with Vagrant and firewalled ports |
| Tests | None | 60 unit and interop tests, end-to-end smoke test in CI |

`rsa_crypto_functions.py` is the one file left exactly as it was uploaded in 2023, so you can compare the two approaches side by side.

## License

MIT
