// Parse and verify SecureDiscord certificates with WebCrypto. Only what this app issues is supported:
// ECDSA P-256 / SHA-256 signatures, with the user's RSA encryption key in a private extension.

import * as der from "./der.js";

export const OID = {
  commonName: "2.5.4.3",
  organization: "2.5.4.10",
  ecdsaWithSHA256: "1.2.840.10045.4.3.2",
  encryptionKey: "2.25.147609745125000604768546114434425051921",
};

function parseName(bytes, node) {
  const out = {};
  for (const rdn of der.children(bytes, node)) {
    for (const atv of der.children(bytes, rdn)) {
      const [type, value] = der.children(bytes, atv);
      out[der.oid(der.content(bytes, type))] = new TextDecoder().decode(der.content(bytes, value));
    }
  }
  return out;
}

export function parseCertificate(input) {
  const bytes = typeof input === "string" ? der.pemToDer(input) : input;
  const cert = der.tlv(bytes);
  const [tbs, sigAlg, sigValue] = der.children(bytes, cert);
  let fields = der.children(bytes, tbs);
  if (fields[0].tag === 0xa0) fields = fields.slice(1); // explicit version
  const [serial, , issuer, validity, subject, spki, ...rest] = fields;

  const [nb, na] = der.children(bytes, validity);
  const extensions = new Map();
  const extsWrapper = rest.find((n) => n.tag === 0xa3);
  if (extsWrapper) {
    const [seq] = der.children(bytes, extsWrapper);
    for (const ext of der.children(bytes, seq)) {
      const parts = der.children(bytes, ext);
      const id = der.oid(der.content(bytes, parts[0]));
      const critical = parts.length === 3 && der.content(bytes, parts[1])[0] === 0xff;
      extensions.set(id, { critical, value: der.content(bytes, parts[parts.length - 1]) });
    }
  }

  const sigBits = der.content(bytes, sigValue);
  return {
    der: bytes,
    tbs: der.whole(bytes, tbs),
    signatureAlgorithm: der.oid(der.content(bytes, der.children(bytes, sigAlg)[0])),
    signature: sigBits.subarray(1), // drop the "unused bits" byte
    serial: der.integerHex(der.content(bytes, serial)),
    issuer: parseName(bytes, issuer),
    subject: parseName(bytes, subject),
    notBefore: der.parseTime(nb.tag, der.content(bytes, nb)),
    notAfter: der.parseTime(na.tag, der.content(bytes, na)),
    spki: der.whole(bytes, spki),
    extensions,
    get commonName() {
      return this.subject[OID.commonName];
    },
  };
}

export async function fingerprint(cert) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", cert.der));
  return der.hex(digest, ":").toUpperCase();
}

export async function importSigningKey(cert) {
  return crypto.subtle.importKey("spki", cert.spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
}

export async function importEncryptionKey(cert) {
  const ext = cert.extensions.get(OID.encryptionKey);
  if (!ext) throw new Error("certificate has no encryption key");
  return crypto.subtle.importKey("spki", ext.value, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["wrapKey"]);
}

export async function signedBy(cert, caCert, caKey) {
  if (cert.signatureAlgorithm !== OID.ecdsaWithSHA256) return false;
  if (JSON.stringify(cert.issuer) !== JSON.stringify(caCert.subject)) return false;
  try {
    const raw = der.ecdsaDerToRaw(cert.signature);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, caKey, raw, cert.tbs);
  } catch {
    return false;
  }
}

/**
 * Everything a client checks before trusting a peer certificate. Returns a list of named checks
 * (the inspector panel shows them) plus the imported keys when everything passed.
 */
export async function checkPeer(certOrPem, ca, expectedUser, at = new Date()) {
  const checks = [];
  let cert;
  try {
    cert = typeof certOrPem === "string" ? parseCertificate(certOrPem) : certOrPem;
  } catch (e) {
    return { ok: false, checks: [{ name: "Certificate parses", ok: false, detail: String(e.message || e) }] };
  }
  checks.push({
    name: `Signed by ${ca.cert.subject[OID.commonName]}`,
    ok: await signedBy(cert, ca.cert, ca.key),
  });
  checks.push({
    name: "Valid at message time",
    ok: cert.notBefore <= at && at <= cert.notAfter,
    detail: `${cert.notBefore.toISOString().slice(0, 10)} to ${cert.notAfter.toISOString().slice(0, 10)}`,
  });
  checks.push({ name: `Issued to "${expectedUser}"`, ok: cert.commonName === expectedUser, detail: `CN=${cert.commonName}` });
  checks.push({ name: "Carries an encryption key", ok: cert.extensions.has(OID.encryptionKey) });
  const ok = checks.every((c) => c.ok);
  if (!ok) return { ok, checks, cert };
  return { ok, checks, cert, verifyKey: await importSigningKey(cert), wrapKey: await importEncryptionKey(cert) };
}

export async function loadCa(pem) {
  const cert = parseCertificate(pem);
  const key = await importSigningKey(cert);
  if (!(await signedBy(cert, cert, key))) throw new Error("CA certificate is not self-signed");
  return { cert, key, pem, fingerprint: await fingerprint(cert) };
}
