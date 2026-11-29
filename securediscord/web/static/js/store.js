// IndexedDB: device keys (as non-extractable CryptoKeys), encrypted message history, seen certificates, CA pin.
// History is stored as the original envelopes, so it stays encrypted at rest and is re-verified on load.

const DB = "securediscord";
const VERSION = 1;

function req(r) {
  return new Promise((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

let dbPromise;
function db() {
  dbPromise ??= new Promise((resolve, reject) => {
    const open = indexedDB.open(DB, VERSION);
    open.onupgradeneeded = () => {
      const d = open.result;
      d.createObjectStore("identity");
      d.createObjectStore("pins");
      d.createObjectStore("certs");
      const m = d.createObjectStore("messages", { keyPath: "env.id" });
      m.createIndex("owner_conv", ["owner", "conv"]);
    };
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
  return dbPromise;
}

async function tx(store, mode, fn) {
  const d = await db();
  const t = d.transaction(store, mode);
  const done = new Promise((resolve, reject) => {
    t.oncomplete = resolve;
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
  const result = await fn(t.objectStore(store));
  await done;
  return result;
}

export const getIdentity = (user) => tx("identity", "readonly", (s) => req(s.get(user)));
export const putIdentity = (user, value) => tx("identity", "readwrite", (s) => req(s.put(value, user)));

export const getPin = (key) => tx("pins", "readonly", (s) => req(s.get(key)));
export const putPin = (key, value) => tx("pins", "readwrite", (s) => req(s.put(value, key)));

export const getCert = (serial) => tx("certs", "readonly", (s) => req(s.get(serial)));
export const putCert = (serial, pem) => tx("certs", "readwrite", (s) => req(s.put(pem, serial)));

export const putMessage = (owner, conv, env) => tx("messages", "readwrite", (s) => req(s.put({ owner, conv, env })));
export const messagesFor = (owner) =>
  tx("messages", "readonly", (s) => req(s.getAll())).then((all) => all.filter((m) => m.owner === owner));

export async function wipe(owner) {
  await tx("identity", "readwrite", (s) => req(s.delete(owner)));
  const mine = await messagesFor(owner);
  await tx("messages", "readwrite", (s) => Promise.all(mine.map((m) => req(s.delete(m.env.id)))));
}
