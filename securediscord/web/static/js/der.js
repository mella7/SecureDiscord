// Just enough DER to read X.509 certificates in the browser. No dependencies.

export const utf8 = new TextEncoder();

export function b64(bytes) {
  let s = "";
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < view.length; i += 0x8000) s += String.fromCharCode(...view.subarray(i, i + 0x8000));
  return btoa(s);
}

export function unb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function pemToDer(pem) {
  const body = pem.replace(/-----(BEGIN|END) [A-Z ]+-----/g, "").replace(/\s+/g, "");
  return unb64(body);
}

export function hex(bytes, sep = "") {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(sep);
}

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Read one TLV at `offset`. Returns {tag, start, end, next} where [start, end) is the content. */
export function tlv(bytes, offset = 0) {
  if (offset + 2 > bytes.length) throw new Error("DER: truncated");
  const tag = bytes[offset];
  let len = bytes[offset + 1];
  let start = offset + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error("DER: unsupported length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[start + i];
    start += n;
  }
  const end = start + len;
  if (end > bytes.length) throw new Error("DER: length past end");
  return { tag, offset, start, end, next: end };
}

/** All direct children of a constructed TLV. */
export function children(bytes, node) {
  const out = [];
  let off = node.start;
  while (off < node.end) {
    const child = tlv(bytes, off);
    out.push(child);
    off = child.next;
  }
  return out;
}

export const content = (bytes, node) => bytes.subarray(node.start, node.end);
export const whole = (bytes, node) => bytes.subarray(node.offset, node.end);

export function oid(bytes) {
  const arcs = [];
  let value = 0n;
  for (const b of bytes) {
    value = (value << 7n) | BigInt(b & 0x7f);
    if (!(b & 0x80)) {
      arcs.push(value);
      value = 0n;
    }
  }
  const first = arcs.shift();
  const head = first < 80n ? [first / 40n, first % 40n] : [2n, first - 80n];
  return [...head, ...arcs].join(".");
}

export function integerHex(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v.toString(16);
}

export function parseTime(tag, bytes) {
  const s = new TextDecoder().decode(bytes);
  // UTCTime YYMMDDHHMMSSZ or GeneralizedTime YYYYMMDDHHMMSSZ
  const m = tag === 0x17 ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
  if (!m) throw new Error("DER: bad time " + s);
  let year = Number(m[1]);
  if (tag === 0x17) year += year < 50 ? 2000 : 1900;
  return new Date(Date.UTC(year, m[2] - 1, m[3], m[4], m[5], m[6]));
}

/** DER ECDSA-Sig-Value { r INTEGER, s INTEGER } -> 64 byte r||s as WebCrypto wants it. */
export function ecdsaDerToRaw(der) {
  const seq = tlv(der);
  const [r, s] = children(der, seq).map((n) => content(der, n));
  const fix = (x) => {
    let v = x;
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    if (v.length > 32) throw new Error("ECDSA: integer too long");
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  return concat(fix(r), fix(s));
}
