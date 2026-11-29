import * as der from "./der.js";
import * as e2e from "./e2e.js";
import * as store from "./store.js";
import * as x509 from "./x509.js";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};

const state = {
  me: null,
  ca: null,
  device: null, // { sign, enc, certPem, cert }
  users: new Map(), // username -> {display_name, enrolled}
  convs: new Map(), // key -> { key, type, name, views: [], unread }
  seen: new Set(),
  active: null,
  selected: null,
  members: new Map(), // room -> { at, list }
};

// ------------------------------------------------------------------ plumbing

async function api(path, { method = "GET", body } = {}) {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: { "X-SecureDiscord": "1", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401) {
    location.href = "/login";
    throw new Error("signed out");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error || res.statusText), { status: res.status });
  return data;
}

function fatal(message) {
  $("boot").hidden = true;
  const box = $("fatal");
  box.replaceChildren(el("h2", null, "Stopped for your safety"), el("p", null, message));
  box.hidden = false;
  throw new Error(message);
}

const bootStatus = (text) => ($("boot-status").textContent = text);
const hue = (name) => [...name].reduce((h, c) => (h * 31 + c.charCodeAt(0)) % 360, 7);
const displayName = (u) => state.users.get(u)?.display_name || u;
const timeOf = (iso) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const short = (s, n = 10) => (s.length > n ? s.slice(0, n) + "…" : s);

function avatar(node, username) {
  node.textContent = displayName(username).slice(0, 1).toUpperCase();
  node.style.setProperty("--hue", hue(username));
}

// ------------------------------------------------------------------ trust

async function loadCa() {
  const { cert_pem } = await api("/api/ca");
  const ca = await x509.loadCa(cert_pem);
  const pinned = await store.getPin("ca");
  if (pinned && pinned !== ca.fingerprint) {
    fatal(
      `The server presented a different root CA than the one this browser trusted before.\n` +
        `Pinned: ${pinned}\nNow: ${ca.fingerprint}\nIf the CA was rebuilt on purpose, clear this site's data to trust the new one.`,
    );
  }
  if (!pinned) await store.putPin("ca", ca.fingerprint);
  return ca;
}

async function ensureDevice(force = false) {
  const me = state.me.username;
  let device = await store.getIdentity(me);
  const published = state.me.cert_pem ? x509.parseCertificate(state.me.cert_pem) : null;

  if (device && !force) {
    const cert = x509.parseCertificate(device.certPem);
    const daysLeft = (cert.notAfter - Date.now()) / 864e5;
    if (daysLeft > 1 && published && published.serial === cert.serial) return { ...device, cert };
  }

  bootStatus("Generating your keys…");
  const identity = await e2e.generateIdentity();
  const { nonce } = await api("/api/enroll/nonce");
  bootStatus("Asking the CA for a certificate…");
  const { cert_pem } = await api("/api/enroll", { method: "POST", body: await e2e.enrollmentRequest(identity, me, nonce) });

  // Don't take the server's word for it: check the CA really signed *our* keys for *our* name.
  const check = await x509.checkPeer(cert_pem, state.ca, me);
  const ourSpki = await e2e.spki(identity.sign.publicKey);
  if (!check.ok || !der.equalBytes(check.cert.spki, ourSpki)) fatal("The certificate we got back does not match our keys.");

  device = { sign: identity.sign, enc: identity.enc, certPem: cert_pem };
  await store.putIdentity(me, device);
  await store.putCert(check.cert.serial, cert_pem);
  return { ...device, cert: check.cert };
}

/** Resolve and check the certificate an envelope was signed with. Works for rotated keys we have seen before. */
async function senderCert(username, serial, at) {
  let pem = await store.getCert(serial);
  if (!pem) {
    try {
      const { cert_pem } = await api(`/api/users/${username}/cert`);
      const c = x509.parseCertificate(cert_pem);
      await store.putCert(c.serial, cert_pem);
      if (c.serial === serial) pem = cert_pem;
    } catch {
      /* fall through */
    }
  }
  if (!pem) {
    // Signed with a key that has since been rotated: the CA keeps every certificate it issued.
    try {
      const { cert_pem } = await api(`/api/certs/${serial}`);
      if (x509.parseCertificate(cert_pem).serial === serial) {
        pem = cert_pem;
        await store.putCert(serial, cert_pem);
      }
    } catch {
      /* unknown serial */
    }
  }
  if (!pem) return { ok: false, checks: [{ name: "Sender certificate found", ok: false, detail: `serial ${short(serial, 12)} is unknown` }] };
  return x509.checkPeer(pem, state.ca, username, at);
}

// ------------------------------------------------------------------ messages

function convKeyOf(env) {
  if (env.to.type === "room") return `room:${env.to.name}`;
  const other = env.from === state.me.username ? env.to.name : env.from;
  return `dm:${other}`;
}

async function buildView(env) {
  const peer = await senderCert(env.from, env.cert_serial, new Date(env.ts));
  const checks = [...peer.checks];
  const sigOk = peer.ok ? await e2e.verifySignature(env, peer.verifyKey) : false;
  checks.push({ name: "Envelope signature (ECDSA P-256)", ok: sigOk });

  let text = null;
  try {
    text = await e2e.open(env, state.me.username, state.device.enc.privateKey);
    checks.push({ name: "Decrypted with this device's RSA-OAEP key", ok: true, detail: "AES-256-GCM" });
  } catch {
    const why = env.keys[state.me.username] ? "encrypted for an older key of yours" : "not encrypted for you";
    checks.push({ name: "Decrypted on this device", ok: false, detail: why });
  }
  return { env, text, verified: peer.ok && sigOk, checks };
}

async function ingest(env, { persist = true } = {}) {
  if (state.seen.has(env.id)) return;
  state.seen.add(env.id);
  const key = convKeyOf(env);
  if (persist) await store.putMessage(state.me.username, key, env);
  const conv = state.convs.get(key) || addConv(key);
  const view = await buildView(env);
  const sender = state.users.get(env.from);
  if (view.verified && sender && !sender.enrolled) {
    sender.enrolled = true;
    renderConvList();
  }
  conv.views.push(view);
  conv.views.sort((a, b) => a.env.ts.localeCompare(b.env.ts));
  if (key === state.active) renderMessages();
  else if (persist && env.from !== state.me.username) {
    conv.unread++;
    renderConvList();
  }
}

async function recipientsFor(conv) {
  const keys = { [state.me.username]: await x509.importEncryptionKey(state.device.cert) };
  const skipped = [];
  const candidates =
    conv.type === "room"
      ? (await roomMembers(conv.name, true)).filter((m) => m.username !== state.me.username)
      : [await api(`/api/users/${conv.name}/cert`).then((r) => ({ username: conv.name, cert_pem: r.cert_pem }), () => ({ username: conv.name, cert_pem: null }))];
  for (const m of candidates) {
    if (!m.cert_pem) {
      skipped.push(m.username);
      continue;
    }
    const check = await x509.checkPeer(m.cert_pem, state.ca, m.username);
    if (check.ok) keys[m.username] = check.wrapKey;
    else skipped.push(m.username);
  }
  return { keys, skipped };
}

async function send(text) {
  const conv = state.convs.get(state.active);
  const { keys, skipped } = await recipientsFor(conv);
  if (conv.type === "dm" && skipped.includes(conv.name)) {
    throw new Error(`${displayName(conv.name)} has not signed in yet, so there is no key to encrypt for.`);
  }
  const env = await e2e.seal(
    { username: state.me.username, certSerial: state.device.cert.serial, signKey: state.device.sign.privateKey },
    { type: conv.type === "room" ? "room" : "user", name: conv.name },
    text,
    keys,
  );
  await api("/api/messages", { method: "POST", body: env });
  await ingest(env);
  renderHeader(conv).catch(() => {});
  return skipped;
}

// ------------------------------------------------------------------ stream

function connect() {
  const live = $("live");
  const source = new EventSource("/api/stream");
  source.addEventListener("open", () => {
    live.textContent = "live";
    live.className = "pill ok";
  });
  source.addEventListener("envelope", (e) => ingest(JSON.parse(e.data)).catch(console.error));
  source.addEventListener("error", () => {
    live.textContent = "reconnecting";
    live.className = "pill warn";
  });
}

// ------------------------------------------------------------------ rendering

function addConv(key) {
  const [type, name] = key.split(":");
  const conv = { key, type, name, views: [], unread: 0 };
  state.convs.set(key, conv);
  return conv;
}

function renderConvList() {
  for (const [listId, type] of [
    ["rooms", "room"],
    ["dms", "dm"],
  ]) {
    const ul = $(listId);
    ul.replaceChildren();
    for (const conv of state.convs.values()) {
      if (conv.type !== type) continue;
      const li = el("li");
      const btn = el("button", "conv" + (conv.key === state.active ? " active" : ""));
      if (type === "room") {
        btn.append(el("span", "hash", "#"), el("span", "label", conv.name));
      } else {
        const a = el("span", "avatar tiny");
        avatar(a, conv.name);
        const enrolled = state.users.get(conv.name)?.enrolled;
        btn.append(a, el("span", "label", displayName(conv.name)), el("span", "dot " + (enrolled ? "on" : "off")));
        btn.title = enrolled ? "Has an active device key" : "Hasn't signed in yet";
      }
      if (conv.unread) btn.append(el("span", "badge", String(conv.unread)));
      btn.addEventListener("click", () => openConv(conv.key));
      li.append(btn);
      ul.append(li);
    }
  }
}

async function refreshUsers() {
  const { users } = await api("/api/users");
  for (const u of users) state.users.set(u.username, { ...state.users.get(u.username), ...u });
  state.users.set(state.me.username, { ...state.users.get(state.me.username), enrolled: true });
  return users;
}

async function roomMembers(room, fresh = false) {
  const cached = state.members.get(room);
  if (!fresh && cached && Date.now() - cached.at < 30_000) return cached.list;
  const { members } = await api(`/api/rooms/${room}/members`);
  state.members.set(room, { at: Date.now(), list: members });
  return members;
}

async function renderHeader(conv) {
  $("conv-title").textContent = conv.type === "room" ? `# ${conv.name}` : displayName(conv.name);
  $("composer-input").placeholder = conv.type === "room" ? `Message #${conv.name}` : `Message ${displayName(conv.name)}`;
  const sub = $("conv-sub");
  const note = $("composer-note");
  note.hidden = true;
  if (conv.type === "room") {
    const members = await roomMembers(conv.name);
    const pending = members.filter((m) => !m.cert_pem).map((m) => displayName(m.username));
    sub.textContent = `End-to-end encrypted for ${members.length - pending.length} of ${members.length} members`;
    if (pending.length) {
      note.textContent = `${pending.join(", ")} ${pending.length === 1 ? "hasn't" : "haven't"} signed in yet and won't be able to read new messages.`;
      note.hidden = false;
    }
  } else {
    const enrolled = state.users.get(conv.name)?.enrolled;
    sub.textContent = enrolled ? "End-to-end encrypted direct message" : "Waiting for them to sign in and create a key";
  }
}

function renderMessages() {
  const conv = state.convs.get(state.active);
  const box = $("messages");
  const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  box.replaceChildren();
  if (!conv.views.length) {
    box.append(el("p", "empty muted", "No messages yet. Everything you send here is encrypted in your browser first."));
  }
  let prev = null;
  for (const view of conv.views) {
    const { env } = view;
    const grouped = prev && prev.env.from === env.from && new Date(env.ts) - new Date(prev.env.ts) < 5 * 60e3;
    const row = el("article", "msg" + (grouped ? " cont" : "") + (state.selected === env.id ? " selected" : ""));
    if (!grouped) {
      const a = el("div", "avatar");
      avatar(a, env.from);
      row.append(a);
    } else {
      row.append(el("time", "gutter-time muted", timeOf(env.ts)));
    }
    const body = el("div", "msg-body");
    if (!grouped) {
      const head = el("header");
      head.append(el("span", "author", displayName(env.from)), el("time", "muted small", timeOf(env.ts)));
      body.append(head);
    }
    const line = el("div", "line");
    const p = el("p", "text" + (view.text === null ? " locked" : ""), view.text ?? "🔒 Can't decrypt on this device");
    const shield = el("span", "shield " + (view.verified ? "ok" : "bad"), view.verified ? "✓" : "!");
    shield.title = view.verified ? "Signature verified against the sender's certificate" : "Could not verify the sender";
    line.append(p, shield);
    body.append(line);
    row.append(body);
    row.addEventListener("click", () => {
      state.selected = env.id;
      renderMessages();
      inspect(view);
    });
    box.append(row);
    prev = view;
  }
  if (nearBottom || !box.dataset.scrolled) {
    box.scrollTop = box.scrollHeight;
    box.dataset.scrolled = "1";
  }
}

function inspect(view) {
  $("msg-hint").hidden = true;
  $("msg-detail").hidden = false;
  const ul = $("msg-checks");
  ul.replaceChildren();
  for (const c of view.checks) {
    const li = el("li", c.ok ? "ok" : "bad");
    li.append(el("span", "mark", c.ok ? "✓" : "✗"), el("span", null, c.name));
    if (c.detail) li.append(el("span", "muted small detail", c.detail));
    ul.append(li);
  }
  const names = Object.keys(view.env.keys);
  $("msg-recipients").textContent = `${names.length} wrapped keys: ${names.join(", ")}`;
  const display = structuredClone(view.env);
  display.ct = short(display.ct, 48);
  display.sig = short(display.sig, 32);
  for (const k of Object.keys(display.keys)) display.keys[k] = short(display.keys[k], 24);
  $("msg-raw").textContent = JSON.stringify(display, null, 2);
}

async function openConv(key) {
  state.active = key;
  state.selected = null;
  const conv = state.convs.get(key);
  conv.unread = 0;
  $("messages").dataset.scrolled = "";
  $("msg-hint").hidden = false;
  $("msg-detail").hidden = true;
  history.replaceState(null, "", `#${key}`);
  renderConvList();
  renderMessages();
  await renderHeader(conv).catch((e) => ($("conv-sub").textContent = e.message));
  $("composer-input").focus();
}

function renderTrust() {
  $("ca-name").textContent = state.ca.cert.subject[x509.OID.commonName];
  $("ca-fp").textContent = state.ca.fingerprint.split(":").reduce((acc, b, i) => acc + b + (i % 8 === 7 ? "\n" : " "), "").trim();
  $("dev-serial").textContent = short(state.device.cert.serial, 16);
  $("dev-expiry").textContent = state.device.cert.notAfter.toLocaleString();
  const days = Math.max(0, Math.round((state.device.cert.notAfter - Date.now()) / 864e5));
  $("me-cert").textContent = `key ${state.device.cert.serial.slice(0, 6)} · ${days}d left`;
}

// ------------------------------------------------------------------ wiring

function wire() {
  const input = $("composer-input");
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      $("composer").requestSubmit();
    }
  });
  input.addEventListener("input", () => {
    input.style.height = "auto";
    input.style.height = Math.min(input.scrollHeight, 200) + "px";
  });
  $("composer").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = input.value.trim();
    if (!text) return;
    $("send").disabled = true;
    try {
      await send(text);
      input.value = "";
      input.style.height = "auto";
    } catch (err) {
      const note = $("composer-note");
      note.textContent = err.message;
      note.hidden = false;
    } finally {
      $("send").disabled = false;
      input.focus();
    }
  });
  $("logout").addEventListener("click", async () => {
    await api("/api/logout", { method: "POST" }).catch(() => {});
    location.href = "/login";
  });
  $("toggle-inspector").addEventListener("click", (e) => {
    const narrow = matchMedia("(max-width: 1100px)").matches;
    const shown = narrow
      ? document.body.classList.toggle("show-inspector")
      : !document.body.classList.toggle("no-inspector");
    e.currentTarget.setAttribute("aria-pressed", String(shown));
  });
  $("rotate").addEventListener("click", async () => {
    if (!confirm("Create new keys for this device? Messages encrypted for the old key will no longer open here.")) return;
    state.device = await ensureDevice(true);
    renderTrust();
  });
}

async function main() {
  if (!window.isSecureContext || !crypto.subtle) {
    fatal("WebCrypto needs a secure context. Open this app over https:// or on http://localhost.");
  }
  state.me = await api("/api/me");
  bootStatus("Checking the root CA…");
  state.ca = await loadCa();
  state.device = await ensureDevice();

  const users = await refreshUsers();

  for (const room of state.me.rooms) addConv(`room:${room}`);
  for (const u of users) if (u.username !== state.me.username) addConv(`dm:${u.username}`);

  bootStatus("Decrypting history…");
  const history = await store.messagesFor(state.me.username);
  for (const m of history.sort((a, b) => a.env.ts.localeCompare(b.env.ts))) {
    if (state.convs.has(m.conv)) await ingest(m.env, { persist: false });
  }

  $("me-name").textContent = state.me.display_name;
  avatar($("me-avatar"), state.me.username);
  renderTrust();
  wire();
  const wanted = decodeURIComponent(location.hash.slice(1));
  await openConv(state.convs.has(wanted) ? wanted : state.convs.keys().next().value);
  connect();
  setInterval(() => refreshUsers().then(renderConvList).catch(() => {}), 60_000);
  $("boot").hidden = true;
}

main().catch((err) => {
  console.error(err);
  if ($("fatal").hidden) fatal(err.message || String(err));
});
