// Driven by tests/test_js_interop.py. Proves the browser crypto and the Python crypto agree.
//   node interop.mjs <fixture.json> <out.json>

import { readFileSync, writeFileSync } from "node:fs";
import * as der from "../../securediscord/web/static/js/der.js";
import * as e2e from "../../securediscord/web/static/js/e2e.js";
import * as x509 from "../../securediscord/web/static/js/x509.js";

const [fixturePath, outPath] = process.argv.slice(2);
const fx = JSON.parse(readFileSync(fixturePath, "utf8"));
const results = {};
const check = (name, value) => (results[name] = value);

const ca = await x509.loadCa(fx.ca_pem);
check("ca_fingerprint", ca.fingerprint);

// --- certificate parsing + verification of a Python issued cert
const alice = await x509.checkPeer(fx.alice_cert_pem, ca, "alice");
check("alice_cert_ok", alice.ok);
check("alice_serial", alice.cert.serial);
check("wrong_name_rejected", !(await x509.checkPeer(fx.alice_cert_pem, ca, "bob")).ok);
const otherCa = await x509.loadCa(fx.other_ca_pem);
check("other_ca_rejected", !(await x509.checkPeer(fx.alice_cert_pem, otherCa, "alice")).ok);
check("expired_rejected", !(await x509.checkPeer(fx.alice_cert_pem, ca, "alice", new Date(Date.now() + 30 * 864e5))).ok);

// --- bob's keys (generated in Python, imported here as if they had been made in the browser)
const bobSign = await crypto.subtle.importKey("pkcs8", der.unb64(fx.bob_sign_pkcs8), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
const bobEnc = await crypto.subtle.importKey("pkcs8", der.unb64(fx.bob_enc_pkcs8), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["unwrapKey"]);

// --- open a message Python sealed for bob, check alice's signature
check("py_to_js_text", await e2e.open(fx.py_envelope, "bob", bobEnc));
check("py_to_js_sig", await e2e.verifySignature(fx.py_envelope, alice.verifyKey));
const tampered = structuredClone(fx.py_envelope);
tampered.to.name = "carol";
check("tamper_detected", !(await e2e.verifySignature(tampered, alice.verifyKey)));

// --- signing input must be identical byte for byte
check("signing_input_b64", der.b64(e2e.signingInput(fx.py_envelope)));

// --- seal a message from bob to alice for Python to open
const bobCert = x509.parseCertificate(fx.bob_cert_pem);
const env = await e2e.seal(
  { username: "bob", certSerial: bobCert.serial, signKey: bobSign },
  { type: "user", name: "alice" },
  "héllo from the browser side 🔐",
  { alice: alice.wrapKey },
);
check("js_envelope", env);

// --- proof of possession the CA has to accept
const bobSignPub = await crypto.subtle.importKey("spki", bobCert.spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
const pop = await crypto.subtle.sign(
  { name: "ECDSA", hash: "SHA-256" },
  bobSign,
  e2e.popMessage("bob", fx.nonce, await e2e.spki(bobSignPub), der.unb64(fx.bob_enc_spki)),
);
check("js_pop", der.b64(new Uint8Array(pop)));

// --- a fresh browser identity enrolls with the Python CA
const fresh = await e2e.generateIdentity();
check("fresh_enrollment", await e2e.enrollmentRequest(fresh, "dave", fx.nonce));

writeFileSync(outPath, JSON.stringify(results, null, 2));
