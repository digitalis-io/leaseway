// Stand-in backend that follows docs/API.md so the SPA can be developed and
// tested before the Go endpoints exist. In-memory, single process.
// Settings: MOCK_PORT (8080), MOCK_TTL seconds (120).
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { WebSocketServer } from "ws";

const PORT = Number(process.env.MOCK_PORT ?? 8080);
const DEFAULT_TTL = Number(process.env.MOCK_TTL ?? 120);

// One account per password method, like the real thing: userpass and an LDAP mount called "corp".
const METHODS = [
  { id: "userpass", type: "userpass", path: "userpass" },
  { id: "corp", type: "ldap", path: "corp" },
  { id: "oidc", type: "oidc", path: "oidc" },
];
// "nolist" may not list mounts; the "locked" mount hides its role list. Both still allow the credentials call.
const ACCOUNTS = { userpass: { alice: "alice-dev-password", nolist: "nolist-password" }, corp: { "jdoe": "ldap-secret" } };
// Clusters an administrator would define; the picker offers them.
const CLUSTERS = [
  { name: "prod-cassandra", engine: "cassandra", address: "10.0.0.10:9042", tls: true, verify: true },
  { name: "staging-cassandra", engine: "cassandra", address: "stg.internal:9042", tls: true, verify: false, client_source: "vault_kv" },
  { name: "byo-cassandra", engine: "cassandra", address: "byo.internal:9142", tls: true, verify: true, client_source: "upload" },
  { name: "prod-k8s", engine: "kubernetes", address: "10.0.0.20:6443", tls: true, verify: true },
];
// A Kubernetes secrets mount: role -> namespaces it allows. Vault does not say where the API server is.
const KUBE = { kubernetes: { viewer: ["dev", "staging"], "dev-only": ["dev"] } };
const ALLOW_UPLOAD = process.env.MOCK_ALLOW_UPLOAD !== "0";
const looksLikePem = (t, what) => typeof t === "string" && t.includes(`-----BEGIN ${what}`);
const HIDDEN = { locked: ["reports"] };
const flows = new Map(); // flow cookie -> state, for the OIDC round trip
const ROLES = { database: ["readonly", "denied"] };

const sessions = new Map(); // sid -> { username, leases: Map, tickets: Map }
const revoked = []; // lease ids revoked, for tests
let seq = 0;

const rid = (n = 8) => randomBytes(n).toString("hex");
const send = (res, status, body) => {
  res.writeHead(status, body === undefined ? {} : { "Content-Type": "application/json" });
  res.end(body === undefined ? undefined : JSON.stringify(body));
};
const fail = (res, status, error) => send(res, status, { error });

function sessionOf(req) {
  const m = /(?:^|;\s*)leaseway_session=([^;]+)/.exec(req.headers.cookie ?? "");
  return m ? sessions.get(m[1]) : undefined;
}

function view(l) {
  const ms = l.expiresAt - Date.now();
  return {
    target: l.target ?? null,
    id: l.id, mount: l.mount, role: l.role, kind: l.kind, username: l.username,
    ...(l.namespace ? { namespace: l.namespace } : {}),
    ttl_seconds: Math.max(0, Math.ceil(ms / 1000)), expires_at: new Date(l.expiresAt).toISOString(),
  };
}

function revoke(s, id) {
  const l = s.leases.get(id);
  if (!l) return false;
  clearTimeout(l.timer);
  for (const ws of l.sockets) ws.close(1000, "lease ended");
  s.leases.delete(id);
  revoked.push(id);
  return true;
}

function startSession(res, username, redirect) {
  const sid = rid(32);
  sessions.set(sid, { username, ttl: DEFAULT_TTL, leases: new Map(), tickets: new Map() });
  const cookie = `leaseway_session=${sid}; HttpOnly; SameSite=Strict; Path=/`;
  if (redirect) {
    res.writeHead(303, { "Set-Cookie": [cookie, "leaseway_oidc=; Max-Age=0; Path=/oidc/callback"], Location: redirect });
    return res.end();
  }
  res.setHeader("Set-Cookie", cookie);
  return send(res, 200, { username });
}

async function body(req) {
  let raw = "";
  for await (const c of req) raw += c;
  return raw ? JSON.parse(raw) : {};
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const path = url.pathname;
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  try {
    if (path === "/__mock/state") return send(res, 200, { revoked });
    if (path === "/__mock/reset") { revoked.length = 0; return send(res, 204); }

    if (req.method !== "GET" && req.headers["x-leaseway-csrf"] !== "1") return fail(res, 403, "Missing CSRF header.");

    if (path === "/api/auth/methods") return send(res, 200, METHODS);

    if (path === "/api/login" && req.method === "POST") {
      const { method = "userpass", username, password } = await body(req);
      const m = METHODS.find((x) => x.id === method);
      if (!m || m.type === "oidc") return fail(res, 400, "Unknown sign-in method.");
      if (!username || !password) return fail(res, 400, "Enter a username and password.");
      if (ACCOUNTS[m.id]?.[username] !== password) return fail(res, 401, "invalid credentials");
      return startSession(res, username);
    }

    if (path === "/api/login/oidc" && req.method === "POST") {
      const { method } = await body(req);
      if (METHODS.find((x) => x.id === method)?.type !== "oidc") return fail(res, 400, "That sign-in method does not use a redirect.");
      const flow = rid(16), state = rid(8);
      flows.set(flow, state);
      res.setHeader("Set-Cookie", `leaseway_oidc=${flow}; HttpOnly; SameSite=Lax; Path=/oidc/callback; Max-Age=300`);
      return send(res, 200, { auth_url: `/__mock/idp?state=${state}` });
    }

    // Stand-in identity provider: approves at once, or refuses with ?deny=1.
    if (path === "/__mock/idp") {
      const state = url.searchParams.get("state");
      res.writeHead(303, { Location: `/oidc/callback?state=${state}&` + (url.searchParams.get("deny") ? "error=access_denied" : "code=good-code") });
      return res.end();
    }

    if (path === "/oidc/callback" && req.method === "GET") {
      const flow = /(?:^|;\s*)leaseway_oidc=([^;]+)/.exec(req.headers.cookie ?? "")?.[1];
      const state = flows.get(flow);
      flows.delete(flow);
      const back = (code) => { res.writeHead(303, { Location: `/?login_error=${code}` }); res.end(); };
      if (!state) return back("expired");
      if (url.searchParams.get("error")) return back("denied");
      if (url.searchParams.get("state") !== state || url.searchParams.get("code") !== "good-code") return back("state");
      return startSession(res, "oidc-jane", "/");
    }

    const s = sessionOf(req);
    if (!s) return fail(res, 401, "Not signed in.");
    // Tests set a per-session lease length so parallel scenarios stay independent.
    if (path === "/__mock/ttl") { s.ttl = Number(url.searchParams.get("seconds")); return send(res, 204); }

    if (path === "/api/session") return send(res, 200, { username: s.username });
    if (path === "/api/logout" && req.method === "POST") {
      for (const id of [...s.leases.keys()]) revoke(s, id);
      for (const [sid, v] of sessions) if (v === s) sessions.delete(sid);
      res.setHeader("Set-Cookie", "leaseway_session=; Max-Age=0; Path=/");
      return send(res, 204);
    }
    if (path === "/api/clusters") return send(res, 200, CLUSTERS);
    if (path === "/api/features") return send(res, 200, { cert_upload: ALLOW_UPLOAD });
    if (path === "/api/mounts") {
      if (s.username === "nolist") return fail(res, 403, "Your account is not allowed to list secrets mounts.");
      return send(res, 200, [
        ...[...Object.keys(ROLES), ...Object.keys(HIDDEN)].map((p) => ({ path: p, type: "database" })),
        ...Object.keys(KUBE).map((p) => ({ path: p, type: "kubernetes" })),
      ]);
    }
    if (parts[0] === "api" && parts[1] === "mounts" && parts[3] === "roles" && parts.length === 4) {
      if (HIDDEN[parts[2]]) return fail(res, 403, `Your account is not allowed to list the roles of ${parts[2]}.`);
      if (KUBE[parts[2]]) return send(res, 200, Object.keys(KUBE[parts[2]]));
      return ROLES[parts[2]] ? send(res, 200, ROLES[parts[2]]) : fail(res, 404, "Unknown mount.");
    }
    if (parts[0] === "api" && parts[1] === "mounts" && parts[3] === "roles" && parts[5] === "leases" && req.method === "POST") {
      const [mount, role] = [parts[2], parts[4]];
      const given = await body(req);
      if (given.type === "kubernetes") {
        const allowed = KUBE[mount]?.[role];
        if (!allowed) return fail(res, 404, `There is no role ${role} on ${mount}.`);
        if (given.namespace && !/^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/.test(given.namespace)) return fail(res, 400, "That is not a valid namespace name.");
        const ns = given.namespace || (allowed.length === 1 ? allowed[0] : "");
        if (!ns) return fail(res, 400, "Vault refused: error verifying namespace: 'kubernetes_namespace' is required unless the OpenBao role has a single namespace specified.");
        if (!allowed.includes(ns)) return fail(res, 400, `Vault refused: kubernetes_namespace '${ns}' is not present in role's allowed_kubernetes_namespaces or does not match role's label selector allowed_kubernetes_namespace_selector.`);
        const id = rid(12);
        const l = { id, mount, role, kind: "kubernetes", namespace: ns, target: null, username: `v-${s.username}-${role}-${rid(3)}`, expiresAt: Date.now() + s.ttl * 1000, sockets: new Set(), timer: null };
        l.timer = setTimeout(() => revoke(s, id), s.ttl * 1000);
        s.leases.set(id, l);
        return send(res, 201, view(l));
      }
      if (!ROLES[mount]?.includes(role) && !HIDDEN[mount]?.includes(role)) return fail(res, 404, "Unknown role.");
      if (role === "denied") return fail(res, 403, `Your policy does not allow reading ${mount}/creds/${role}.`);
      const id = rid(12); // opaque handle, like the real backend
      const l = { id, mount, role, kind: "database", target: HIDDEN[mount] ? null : { engine: "cassandra", host: "cassandra.internal", port: 9042, tls: false, skip_verify: false, source: "vault" }, username: `v_userpass_${s.username}_${role}_${rid(4)}_${++seq}`, expiresAt: Date.now() + s.ttl * 1000, sockets: new Set(), timer: null };
      l.timer = setTimeout(() => revoke(s, id), s.ttl * 1000);
      s.leases.set(id, l);
      return send(res, 201, view(l));
    }
    if (path === "/api/leases" && req.method === "GET") return send(res, 200, [...s.leases.values()].map(view));
    if (parts[0] === "api" && parts[1] === "leases" && parts.length >= 3) {
      const isConsole = parts.at(-1) === "console";
      const id = isConsole ? parts.slice(2, -1).join("/") : parts.slice(2).join("/");
      const l = s.leases.get(id);
      if (!l) return fail(res, 404, "No such credential.");
      if (isConsole && req.method === "POST") {
        const given = await body(req);
        if (given.cluster !== undefined) {
          if (given.host !== undefined) return fail(res, 400, "Choose a cluster or type an address, not both.");
          const c = CLUSTERS.find((x) => x.name === given.cluster);
          if (!c) return fail(res, 400, `There is no cluster called ${given.cluster}.`);
          if ((c.engine === "kubernetes") !== (l.kind === "kubernetes")) return fail(res, 400, `The cluster ${c.name} does not take this kind of credential.`);
          const i = c.address.lastIndexOf(":");
          l.target = { engine: c.engine, host: c.address.slice(0, i), port: Number(c.address.slice(i + 1)), tls: c.tls, skip_verify: c.tls && !c.verify, cluster: c.name, source: "cluster", ...(c.client_source ? { client_source: c.client_source } : {}) };
        } else if (given.host !== undefined) {
          if (!/^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(given.host)) return fail(res, 400, "Database address: enter a host name or IP address.");
          if (given.skip_verify && !given.tls) return fail(res, 400, "Skipping the certificate check only applies with TLS.");
          if (l.kind === "kubernetes") Object.assign(given, { engine: "kubernetes", tls: true, database: undefined });
          const engine = given.engine || "cassandra";
          if (l.kind !== "kubernetes" && !["cassandra", "postgres"].includes(engine)) return fail(res, 400, "Database credentials only open a database console.");
          if (given.database && !/^[A-Za-z0-9_.$-]{1,63}$/.test(given.database)) return fail(res, 400, "Database name: use letters, digits and . _ $ - only.");
          l.target = { engine, host: given.host, port: given.port || { postgres: 5432, kubernetes: 6443 }[engine] || 9042, tls: !!given.tls, skip_verify: !!given.skip_verify, source: "user", ...(engine === "postgres" && given.database ? { database: given.database } : {}) };
        }
        if (given.client !== undefined) {
          const c = given.client;
          if (!l.target?.tls) return fail(res, 400, "A client certificate needs TLS.");
          if (c.source === "upload") {
            if (!ALLOW_UPLOAD && l.target.source !== "cluster") return fail(res, 403, "This server does not allow uploading certificates.");
            if (!looksLikePem(c.certificate, "CERTIFICATE") || !looksLikePem(c.private_key, "")) {
              return fail(res, 400, "The client certificate and key could not be read, or do not belong together.");
            }
            l.target.client_source = "upload";
          } else if (c.source === "vault_kv") {
            l.target.client_source = "vault_kv";
          } else if (c.source === "vault_pki") {
            l.target.client_source = "vault_pki";
          } else return fail(res, 400, "Choose Vault or upload as the source of the client certificate.");
        } else if (l.target?.client_source === "upload" && l.target.source === "cluster") {
          return fail(res, 400, "Provide the client certificate and key.");
        }
        if (!l.target) {
          const what = l.kind === "kubernetes" ? "the Kubernetes API server" : "the database";
          return send(res, 422, { error: `Where is ${what}? Enter its host and port.`, needs_target: true });
        }
        if (l.sockets.size >= 1) return fail(res, 429, "This credential already has a console open.");
        const ticket = rid(16);
        s.tickets.set(ticket, { id, until: Date.now() + 30_000 });
        return send(res, 201, { ticket });
      }
      if (!isConsole && req.method === "DELETE") { revoke(s, id); return send(res, 204); }
    }
    fail(res, 404, "Not found.");
  } catch (e) {
    fail(res, 500, String(e));
  }
});

const wss = new WebSocketServer({ noServer: true });
server.on("upgrade", (req, socket, head) => {
  const reject = (code) => { socket.write(`HTTP/1.1 ${code} x\r\nConnection: close\r\n\r\n`); socket.destroy(); };
  const m = /^\/console\/([^/?]+)/.exec(req.url);
  const s = sessionOf(req);
  if (!m || !s) return reject(404);
  // Cross-site hijack guard: Origin host must equal the Host the browser used.
  // The dev proxy forwards both unchanged.
  const origin = req.headers.origin;
  if (!origin || new URL(origin).host !== req.headers.host) return reject(403);
  const t = s.tickets.get(m[1]);
  s.tickets.delete(m[1]); // single use, even when expired
  if (!t || t.until < Date.now()) return reject(404);
  const l = s.leases.get(t.id);
  if (!l) return reject(404);
  wss.handleUpgrade(req, socket, head, (ws) => shell(s, l, ws));
});

function shell(s, l, ws) {
  l.sockets.add(ws);
  let line = "";
  const out = (t) => ws.send(Buffer.from(t));
  const engine = l.target?.engine;
  const prompt = engine === "postgres" ? "postgres=> " : engine === "kubernetes" ? `${l.namespace} $ ` : "cqlai> ";
  const program = engine === "postgres" ? "psql" : engine === "kubernetes" ? "shell with kubectl and k9s" : "cqlai";
  out(`Connected as ${l.username}\r\n${program} (mock)\r\n${prompt}`);
  ws.on("message", (data, isBinary) => {
    if (!isBinary) return; // resize frames are ignored by the mock
    for (const ch of data.toString()) {
      if (ch === "\r") {
        const cmd = line.trim(); line = ""; out("\r\n");
        if (cmd === "exit") { ws.close(1000, "bye"); return; }
        if (/^select release_version/i.test(cmd)) out("release_version\r\n---------------\r\n5.0.9\r\n\r\n(1 rows)\r\n");
        else if (engine === "kubernetes" && /^kubectl get pods/.test(cmd)) out(`No resources found in ${l.namespace} namespace.\r\n`);
        else if (cmd) out(`(mock) ran: ${cmd}\r\n`);
        out(prompt);
      } else if (ch === "\x7f") {
        if (line) { line = line.slice(0, -1); out("\b \b"); }
      } else if (ch >= " ") { line += ch; out(ch); }
    }
  });
  ws.on("close", () => {
    l.sockets.delete(ws);
    // Closing the console revokes the lease (docs/API.md).
    revoke(s, l.id);
  });
}

server.listen(PORT, "127.0.0.1", () => console.log(`mock backend on http://127.0.0.1:${PORT}`));
