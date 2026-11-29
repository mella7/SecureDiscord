// Client-side crypto. Mirrors securediscord/e2e.py and securediscord/protocol.py byte for byte.

import * as der from "./der.js";

const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const ECDSA_SHA256 = { name: "ECDSA", hash: "SHA-256" };
const RSA_OAEP = { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };

export const POP_CONTEXT = "securediscord/enroll/v1";
export const SIG_CONTEXT = "securediscord/msg/v1";

/** Two key pairs per device. Private keys are non-extractable: they can be used and stored, never exported. */
export async function generateIdentity({ extractable = false } = {}) {
  const sign = await crypto.subtle.generateKey(ECDSA, extractable, ["sign", "verify"]);
  const enc = await crypto.subtle.generateKey(RSA_OAEP, extractable, ["wrapKey", "unwrapKey"]);
  return { sign, enc };
}

export async function spki(publicKey) {
  return new Uint8Array(await crypto.subtle.exportKey("spki", publicKey));
}

export function popMessage(username, nonce, signSpki, encSpki) {
  return der.utf8.encode([POP_CONTEXT, username, nonce, der.b64(signSpki), der.b64(encSpki)].join("\n"));
}

export async function enrollmentRequest(identity, username, nonce) {
  const signSpki = await spki(identity.sign.publicKey);
  const encSpki = await spki(identity.enc.publicKey);
  const pop = await crypto.subtle.sign(ECDSA_SHA256, identity.sign.privateKey, popMessage(username, nonce, signSpki, encSpki));
  return { sign_spki: der.b64(signSpki), enc_spki: der.b64(encSpki), pop: der.b64(new Uint8Array(pop)) };
}

export function nowTs(d = new Date()) {
  return d.toISOString(); // always YYYY-MM-DDTHH:MM:SS.sssZ
}

export function signingInput(env) {
  const keys = Object.keys(env.keys)
    .sort()
    .map((u) => [u, env.keys[u]]);
  const payload = [SIG_CONTEXT, env.id, env.from, env.to.type, env.to.name, env.ts, env.cert_serial, env.iv, env.ct, keys];
  return der.utf8.encode(JSON.stringify(payload));
}

/**
 * @param me {username, certSerial, signKey}
 * @param to {type, name}
 * @param recipients {username: RSA-OAEP public CryptoKey} - include yourself to keep a readable copy
 */
export async function seal(me, to, text, recipients) {
  const aes = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes, der.utf8.encode(JSON.stringify({ text })));
  const keys = {};
  for (const [user, pub] of Object.entries(recipients)) {
    keys[user] = der.b64(new Uint8Array(await crypto.subtle.wrapKey("raw", aes, pub, { name: "RSA-OAEP" })));
  }
  const env = {
    v: 1,
    id: crypto.randomUUID(),
    from: me.username,
    to: { type: to.type, name: to.name },
    ts: nowTs(),
    cert_serial: me.certSerial,
    iv: der.b64(iv),
    ct: der.b64(new Uint8Array(ct)),
    keys,
    sig: "",
  };
  const sig = await crypto.subtle.sign(ECDSA_SHA256, me.signKey, signingInput(env));
  env.sig = der.b64(new Uint8Array(sig));
  return env;
}

export async function verifySignature(env, verifyKey) {
  try {
    return await crypto.subtle.verify(ECDSA_SHA256, verifyKey, der.unb64(env.sig), signingInput(env));
  } catch {
    return false;
  }
}

export async function open(env, username, encPrivateKey) {
  const wrapped = env.keys[username];
  if (!wrapped) throw new Error("not encrypted for this device");
  const aes = await crypto.subtle.unwrapKey(
    "raw",
    der.unb64(wrapped),
    encPrivateKey,
    { name: "RSA-OAEP" },
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: der.unb64(env.iv) }, aes, der.unb64(env.ct));
  return JSON.parse(new TextDecoder().decode(plain)).text;
}
