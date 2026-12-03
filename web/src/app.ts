import { api, ApiError, type ClientRequest, type ClusterInfo, type ConsoleRequest, type Engine, type Features, type Lease, type Mount, type MountType, type Target } from "./api";
import { ConsoleSession } from "./console";
import { clear, h } from "./dom";
import { formatRemaining, WARN_MS } from "./time";

// Same rules the backend applies, so a typo is caught before the request.
const ROLE_NAME = /^[A-Za-z0-9_.@:+-]{1,128}$/;
const MOUNT_PATH = /^[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)*$/;

const ENGINES: { id: Engine; label: string; port: number }[] = [
  { id: "cassandra", label: "Cassandra", port: 9042 },
  { id: "postgres", label: "PostgreSQL", port: 5432 },
  { id: "kubernetes", label: "Kubernetes", port: 6443 },
];
const engineLabel = (e: Engine | undefined) => ENGINES.find((x) => x.id === e)?.label ?? "Database";
const DATABASE_NAME = /^[A-Za-z0-9_.$-]{1,63}$/;
const NAMESPACE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;

// A credential opens only consoles of its own kind.
const fitsKind = (engine: Engine, kind: MountType) => (engine === "kubernetes") === (kind === "kubernetes");

function splitAddress(address: string): [string, number] {
  const i = address.lastIndexOf(":");
  return i > 0 ? [address.slice(0, i), Number(address.slice(i + 1))] : [address, 0];
}

function clientSourceLabel(kind: string): string {
  switch (kind) {
    case "files":
      return "from the server";
    case "vault_kv":
      return "from a Vault secret";
    case "vault_pki":
      return "issued by Vault";
    case "upload":
      return "uploaded";
    default:
      return kind;
  }
}

const HOST_NAME = /^([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|[0-9A-Fa-f:]+)$/;

const OTHER = "__other";
const CHOOSE = "__choose";

function rememberedCluster(mount: string): string | null {
  try {
    return localStorage.getItem(`leaseway.cluster.${mount}`);
  } catch {
    return null;
  }
}

function rememberCluster(mount: string, name: string): void {
  try {
    localStorage.setItem(`leaseway.cluster.${mount}`, name);
  } catch {
    // Blocked storage: the choice is simply not remembered.
  }
}

function rememberedTarget(mount: string): Target | null {
  try {
    const raw = localStorage.getItem(`leaseway.target.${mount}`);
    return raw ? (JSON.parse(raw) as Target) : null;
  } catch {
    return null;
  }
}

function rememberTarget(mount: string, t: Target): void {
  try {
    localStorage.setItem(`leaseway.target.${mount}`, JSON.stringify(t));
  } catch {
    // Blocked storage: the address is simply not remembered.
  }
}

interface LeaseEntry {
  lease: Lease;
  targetText: HTMLElement;
  engineBadge: HTMLElement;
  clientText: HTMLElement;
  form: HTMLFormElement;
  endsAt: number; // local clock, derived from ttl_seconds so server skew is irrelevant
  card: HTMLElement;
  time: HTMLElement;
  bar: HTMLElement;
  open: HTMLButtonElement;
}

interface Tab {
  leaseId: string;
  label: string;
  session: ConsoleSession;
  pane: HTMLElement;
  button: HTMLElement;
}

export function showApp(root: HTMLElement, username: string, onSignedOut: (notice?: string) => void): void {
  clear(root);

  let clusters: ClusterInfo[] = [];
  let features: Features = { cert_upload: false };
  const leases = new Map<string, LeaseEntry>();
  const tabs = new Map<string, Tab>(); // keyed by lease id: one console per lease
  let activeTab: string | null = null;
  let ticker = 0;

  const notice = h("p", { class: "notice", testid: "app:notice", attrs: { role: "status" } });
  notice.hidden = true;
  const say = (text: string, kind: "info" | "error" = "error") => {
    notice.textContent = text;
    notice.dataset.kind = kind;
    notice.hidden = false;
  };
  const hush = () => {
    notice.hidden = true;
  };

  const endSession = (msg?: string) => {
    window.clearInterval(ticker);
    for (const t of tabs.values()) t.session.close();
    onSignedOut(msg);
  };
  // Any 401 means the backend dropped the session: go back to sign in.
  const guard = async <T>(fn: () => Promise<T>): Promise<T | undefined> => {
    try {
      return await fn();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        endSession("Your session has ended. Sign in again.");
        return undefined;
      }
      say(e instanceof Error ? e.message : "Something went wrong.");
      return undefined;
    }
  };

  // ---- roles -------------------------------------------------------------
  const rolesBox = h("div", { class: "roles", testid: "roles:list" });

  const requestCredentials = async (mount: string, role: string, btn: HTMLButtonElement, kube?: { namespace: string }) => {
    hush();
    btn.disabled = true;
    try {
      const lease = await guard(() => api.createLease(mount, role, kube));
      if (lease) {
        addLease(lease);
        say(`Credentials for ${role} are ready.`, "info");
      }
    } finally {
      btn.disabled = false;
    }
  };

  // Shown when the server will not list mounts or roles for this account: the
  // user types what they were given. With a fixed mount only the role is asked.
  const manualForm = (fixedMount?: string, fixedType?: MountType): HTMLElement => {
    const kind = h("select", { testid: "roles:manual-kind", attrs: { name: "kind", "aria-label": "Kind of credential" } });
    kind.append(h("option", { text: "Database", attrs: { value: "database" } }), h("option", { text: "Kubernetes", attrs: { value: "kubernetes" } }));
    kind.value = fixedType ?? "database";
    const namespace = namespaceInput("roles:manual-namespace");
    const syncKind = () => {
      namespace.hidden = kind.value !== "kubernetes";
    };
    kind.addEventListener("change", syncKind);
    syncKind();
    const mount = h("input", {
      testid: "roles:manual-mount",
      attrs: { name: "mount", value: "database", "aria-label": "Mount path", autocomplete: "off", spellcheck: "false" },
    });
    const role = h("input", {
      testid: "roles:manual-role",
      attrs: { name: "role", placeholder: "Role name", "aria-label": "Role name", autocomplete: "off", spellcheck: "false" },
    });
    const error = h("p", { class: "form-error", testid: "roles:manual-error", attrs: { role: "alert" } });
    error.hidden = true;
    const btn = h("button", { text: "Get credentials", testid: "roles:manual-submit", attrs: { type: "submit" } });
    return h(
      "form",
      {
        class: "manual",
        attrs: { novalidate: "" },
        on: {
          submit: (ev) => {
            ev.preventDefault();
            error.hidden = true;
            const m = (fixedMount ?? mount.value).trim().replace(/^\/+|\/+$/g, "");
            const r = role.value.trim();
            const kube = kind.value === "kubernetes";
            const ns = namespace.value.trim();
            const problem = !r
              ? "Enter a role name."
              : !ROLE_NAME.test(r)
                ? "Role names use letters, digits and . _ @ : + - only."
                : !MOUNT_PATH.test(m) || m.includes("..")
                  ? "Enter the mount path, for example database."
                  : kube && ns && !NAMESPACE.test(ns)
                    ? "Namespaces use lower-case letters, digits and - only."
                    : "";
            if (problem) {
              error.textContent = problem;
              error.hidden = false;
              return;
            }
            void requestCredentials(m, r, btn, kube ? { namespace: ns } : undefined);
          },
        },
      },
      fixedType ? null : h("label", { text: "Kind" }),
      fixedType ? null : kind,
      fixedMount ? null : h("label", { text: "Mount" }),
      fixedMount ? null : mount,
      h("label", { text: "Role" }),
      role,
      namespace,
      error,
      btn,
    );
  };

  const loadRoles = async () => {
    let mounts: Mount[] | undefined;
    try {
      mounts = await api.mounts();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return void endSession("Your session has ended. Sign in again.");
      clear(rolesBox);
      if (e instanceof ApiError && e.status === 403) {
        rolesBox.append(
          h(
            "section",
            { class: "mount", testid: "roles:manual" },
            h("p", { class: "empty", testid: "roles:denied", text: "Your account cannot list secrets mounts. Type the mount and role you were given." }),
            manualForm(),
          ),
        );
      } else {
        say(e instanceof Error ? e.message : "Could not load secrets mounts.");
      }
      return;
    }
    clear(rolesBox);
    if (mounts.length === 0) {
      rolesBox.append(h("p", { class: "empty", text: "No database or Kubernetes mounts are available to your account." }));
      return;
    }
    for (const m of mounts) {
      const heading = h("h3", { class: "mono", text: `${m.path}/` });
      if (m.type === "kubernetes") heading.append(h("span", { class: "engine", text: "Kubernetes" }));
      const group = h("section", { class: "mount", testid: `roles:mount-${m.path}` }, heading);
      rolesBox.append(group);
      try {
        const roles = await api.roles(m.path);
        if (roles.length === 0) group.append(h("p", { class: "empty", text: "No roles." }));
        for (const role of roles) group.append(roleRow(m, role));
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return void endSession("Your session has ended. Sign in again.");
        if (e instanceof ApiError && e.status === 403) {
          group.append(
            h("p", { class: "empty", testid: "roles:denied", text: "Your account cannot list the roles here. Type the role you were given." }),
            manualForm(m.path, m.type),
          );
        } else {
          group.append(h("p", { class: "form-error", testid: `roles:error-${m.path}`, text: "Could not load roles." }));
        }
      }
    }
  };

  const namespaceInput = (testid: string): HTMLInputElement =>
    h("input", {
      testid,
      attrs: { name: "namespace", placeholder: "Namespace", "aria-label": "Kubernetes namespace", autocomplete: "off", spellcheck: "false" },
    });

  const roleRow = (m: Mount, role: string): HTMLElement => {
    const btn = h("button", {
      text: "Get credentials",
      testid: `roles:get-credentials-${m.path}-${role}`,
      attrs: { type: "button" },
    });
    if (m.type !== "kubernetes") {
      btn.addEventListener("click", () => void requestCredentials(m.path, role, btn));
      return h("div", { class: "role" }, h("span", { class: "mono", text: role }), btn);
    }
    // A role may allow several namespaces; an empty field lets Vault use the only one.
    const namespace = namespaceInput(`roles:namespace-${m.path}-${role}`);
    btn.addEventListener("click", () => {
      const ns = namespace.value.trim();
      if (ns && !NAMESPACE.test(ns)) return say("Namespaces use lower-case letters, digits and - only.");
      void requestCredentials(m.path, role, btn, { namespace: ns });
    });
    return h("div", { class: "role kube" }, h("span", { class: "mono", text: role }), namespace, btn);
  };

  // ---- leases ------------------------------------------------------------
  const leaseList = h("div", { class: "leases", testid: "leases:list" });
  const leaseEmpty = h("p", { class: "empty", testid: "leases:empty", text: "No credentials yet. Get credentials for a role to start." });

  const syncEmpty = () => {
    leaseEmpty.hidden = leases.size > 0;
  };

  const addLease = (lease: Lease) => {
    const existing = leases.get(lease.id);
    if (existing) {
      existing.endsAt = Date.now() + lease.ttl_seconds * 1000;
      return;
    }
    const time = h("span", { class: "time mono", testid: "lease:time" });
    const bar = h("div", { class: "bar" });
    const open = h("button", { class: "primary", text: "Open console", testid: "lease:open", attrs: { type: "button" } });
    const revoke = h("button", { text: "Revoke", testid: "lease:revoke", attrs: { type: "button" } });
    const engineBadge = h("span", { class: "engine", testid: "lease:engine" });
    const targetText = h("span", { class: "mono", testid: "lease:target" });
    const clientText = h("div", { class: "client-note", testid: "lease:client" });
    const change = h("button", { class: "link", text: "Change", testid: "lease:target-edit", attrs: { type: "button" } });
    const form = targetForm(lease);
    form.hidden = true;
    const card = h(
      "article",
      { class: "lease", testid: "lease:card", attrs: { "data-role": lease.role, "data-lease-id": lease.id } },
      h(
        "div",
        { class: "lease-head" },
        h(
          "div",
          {},
          h(
            "div",
            { class: "lease-role", text: lease.role },
            lease.namespace ? h("span", { class: "namespace", testid: "lease:namespace", text: ` · ${lease.namespace}` }) : null,
          ),
          h("div", { class: "mono username", testid: "lease:username", text: lease.username }),
        ),
        time,
      ),
      h("div", { class: "bar-track" }, bar),
      h("div", { class: "target" }, h("span", {}, engineBadge, targetText), change),
      clientText,
      form,
      h("div", { class: "actions" }, open, revoke),
    );
    const entry: LeaseEntry = { lease, endsAt: Date.now() + lease.ttl_seconds * 1000, card, time, bar, open, targetText, engineBadge, clientText, form };
    change.addEventListener("click", () => {
      form.hidden = !form.hidden;
    });
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = await readTarget(form);
      if (typeof input === "string") return void showFormError(form, input);
      showFormError(form, "");
      await openConsole(entry, input);
      // A private key must not linger in the page once it has been sent.
      for (const f of form.querySelectorAll<HTMLInputElement>('input[type="file"]')) f.value = "";
    });
    leases.set(lease.id, entry);
    leaseList.prepend(card);
    open.addEventListener("click", () => {
      // Without a known database address the console cannot start: ask for it.
      if (!entry.lease.target) {
        form.hidden = false;
        form.querySelector<HTMLInputElement>("input")?.focus();
        return;
      }
      void openConsole(entry);
    });
    revoke.addEventListener("click", async () => {
      hush();
      revoke.disabled = true;
      const ok = await guard(async () => {
        await api.revokeLease(lease.id);
        return true;
      });
      if (ok) {
        closeTab(lease.id, false);
        dropLease(lease.id);
      } else revoke.disabled = false;
    });
    paintLease(entry);
    syncEmpty();
  };

  const dropLease = (id: string) => {
    leases.get(id)?.card.remove();
    leases.delete(id);
    syncEmpty();
  };

  const targetForm = (lease: Lease): HTMLFormElement => {
    const kube = lease.kind === "kubernetes";
    const fallback: Target = kube
      ? { engine: "kubernetes", host: "", port: 6443, tls: true, skip_verify: false }
      : { engine: "cassandra", host: "", port: 9042, tls: false, skip_verify: false };
    const remembered = rememberedTarget(lease.mount);
    const start = lease.target ?? (remembered && fitsKind(remembered.engine, lease.kind) ? remembered : fallback);
    const usable = clusters.filter((c) => fitsKind(c.engine, lease.kind));
    const cluster = h("select", { testid: "lease:target-cluster", attrs: { name: "cluster", "aria-label": "Cluster" } });
    cluster.append(h("option", { text: "Choose a cluster…", attrs: { value: CHOOSE } }));
    for (const c of usable) {
      cluster.append(h("option", { text: `${c.name} · ${c.address}`, attrs: { value: c.name } }));
    }
    cluster.append(h("option", { text: "Other address…", attrs: { value: OTHER } }));
    const savedCluster = rememberedCluster(lease.mount);
    cluster.value =
      lease.target?.cluster ??
      (lease.target ? OTHER : savedCluster && usable.some((c) => c.name === savedCluster) ? savedCluster : usable.length ? CHOOSE : OTHER);
    const engine = h("select", { testid: "lease:target-engine", attrs: { name: "engine", "aria-label": "Kind of database" } });
    for (const e of ENGINES) if (fitsKind(e.id, lease.kind)) engine.append(h("option", { text: e.label, attrs: { value: e.id } }));
    engine.value = start.engine ?? fallback.engine;
    engine.hidden = kube;
    const database = h("input", {
      testid: "lease:target-database",
      attrs: { name: "database", value: start.database ?? "", placeholder: "Database (default postgres)", "aria-label": "Database name", autocomplete: "off", spellcheck: "false" },
    });
    const host = h("input", {
      testid: "lease:target-host",
      attrs: { name: "host", value: start.host, placeholder: kube ? "API server host" : "Host", "aria-label": kube ? "API server host" : "Database host", autocomplete: "off", spellcheck: "false" },
    });
    const port = h("input", {
      testid: "lease:target-port",
      attrs: { name: "port", value: String(start.port), "aria-label": "Database port", inputmode: "numeric", autocomplete: "off" },
    });
    const tls = h("input", { testid: "lease:target-tls", attrs: { name: "tls", type: "checkbox", "aria-label": "Use TLS" } });
    tls.checked = start.tls;
    // The API server always speaks TLS.
    tls.disabled = kube;
    const skip = h("input", {
      testid: "lease:target-skip-verify",
      attrs: { name: "skip_verify", type: "checkbox", "aria-label": "Skip the certificate check" },
    });
    skip.checked = start.tls && start.skip_verify;
    // Skipping only means something when TLS is on.
    skip.disabled = !tls.checked;
    tls.addEventListener("change", () => {
      skip.disabled = !tls.checked;
      if (!tls.checked) skip.checked = false;
    });
    const error = h("p", { class: "form-error", testid: "lease:target-error", attrs: { role: "alert" } });
    error.hidden = true;
    // Changing the kind of database moves the port to that database's usual one.
    engine.addEventListener("change", () => {
      const was = ENGINES.find((e) => String(e.port) === port.value);
      const now = ENGINES.find((e) => e.id === engine.value)!;
      if (was || port.value === "") port.value = String(now.port);
      database.hidden = engine.value !== "postgres";
    });
    database.hidden = engine.value !== "postgres";
    // The typed fields only matter for "Other address".
    const typed = h(
      "div",
      { class: "typed" },
      engine,
      h("div", { class: "target-fields" }, host, port),
      database,
      kube ? null : h("label", { class: "check" }, tls, h("span", { text: "Use TLS" })),
      h("label", { class: "check" }, skip, h("span", { text: "Skip the certificate check" })),
      h("p", {
        class: "hint small",
        text: "Use this only when you do not have the CA certificate. The connection stays encrypted, but the server is not verified.",
      }),
    );
    // Client certificate: for servers that demand mutual TLS. A Kubernetes
    // console signs in with its token instead.
    const clientBox = clientCertFields(tls);
    if (!kube) typed.append(clientBox.element);
    const upload = clientUploadFields();
    const showTyped = () => {
      typed.hidden = cluster.value !== OTHER;
      // A cluster whose administrator says "bring your own certificate".
      const chosen = clusters.find((c) => c.name === cluster.value);
      upload.hidden = chosen?.client_source !== "upload";
      clientBox.refresh();
    };
    cluster.addEventListener("change", showTyped);
    showTyped();
    // With no cluster list the form is just the typed fields.
    cluster.hidden = usable.length === 0;
    return h(
      "form",
      { class: "target-form", attrs: { novalidate: "" } },
      cluster,
      typed,
      upload,
      error,
      // Not "Open console": that label belongs to the button on the card.
      h("button", { class: "primary", text: "Connect", testid: "lease:target-submit", attrs: { type: "submit" } }),
    );
  };

  const certField = (testid: string, label: string, accept = ".pem,.crt,.cer,.key,text/plain"): HTMLElement =>
    h(
      "label",
      { class: "file" },
      h("span", { text: label }),
      h("input", { testid, attrs: { type: "file", accept, "aria-label": label, "data-cert": testid.replace("lease:client-", "") } }),
    );

  // The upload fields, shared by "Other address" and by a cluster that asks for one.
  const clientUploadFields = (): HTMLElement => {
    const box = h(
      "div",
      { class: "client-upload", testid: "lease:client-upload" },
      certField("lease:client-cert-file", "Client certificate (PEM)"),
      certField("lease:client-key-file", "Private key (PEM)"),
      certField("lease:client-ca-file", "CA certificate (PEM, optional)"),
      h("p", {
        class: "hint small",
        text: "The key is sent to the server over this connection, kept in memory for this console only, and never stored.",
      }),
    );
    box.hidden = true;
    return box;
  };

  // The client certificate choice for a typed address.
  const clientCertFields = (tls: HTMLInputElement): { element: HTMLElement; refresh: () => void } => {
    const source = h("select", { testid: "lease:client-source", attrs: { name: "client_source", "aria-label": "Client certificate" } });
    source.append(h("option", { text: "No client certificate", attrs: { value: "" } }));
    source.append(h("option", { text: "From a Vault secret", attrs: { value: "vault_kv" } }));
    source.append(h("option", { text: "Issued by Vault", attrs: { value: "vault_pki" } }));
    if (features.cert_upload) source.append(h("option", { text: "Upload a certificate", attrs: { value: "upload" } }));
    const kvMount = h("input", { testid: "lease:client-kv-mount", attrs: { name: "kv_mount", value: "secret", placeholder: "Mount", "aria-label": "Secret mount", autocomplete: "off", spellcheck: "false" } });
    const kvPath = h("input", { testid: "lease:client-kv-path", attrs: { name: "kv_path", placeholder: "Secret path", "aria-label": "Secret path", autocomplete: "off", spellcheck: "false" } });
    const pkiMount = h("input", { testid: "lease:client-pki-mount", attrs: { name: "pki_mount", value: "pki", placeholder: "Mount", "aria-label": "PKI mount", autocomplete: "off", spellcheck: "false" } });
    const pkiRole = h("input", { testid: "lease:client-pki-role", attrs: { name: "pki_role", placeholder: "Role", "aria-label": "PKI role", autocomplete: "off", spellcheck: "false" } });
    const kv = h("div", { class: "target-fields" }, kvMount, kvPath);
    const pki = h("div", { class: "target-fields" }, pkiMount, pkiRole);
    const up = clientUploadFields();
    const element = h("div", { class: "client" }, source, kv, pki, up);
    const refresh = () => {
      // A client certificate only makes sense over TLS.
      source.disabled = !tls.checked;
      if (!tls.checked) source.value = "";
      kv.hidden = source.value !== "vault_kv";
      pki.hidden = source.value !== "vault_pki";
      up.hidden = source.value !== "upload";
    };
    source.addEventListener("change", refresh);
    tls.addEventListener("change", refresh);
    refresh();
    return { element, refresh };
  };

  // Reads one chosen file as text, or "" when none was chosen.
  const readFile = async (form: HTMLFormElement, key: string): Promise<string> => {
    // The typed and the cluster upload fields share names; use the one on show.
    const input = [...form.querySelectorAll<HTMLInputElement>(`[data-cert="${key}"]`)].find((i) => !i.closest("[hidden]"));
    const f = input?.files?.[0];
    return f ? await f.text() : "";
  };

  // Turns the certificate part of the form into a request, or a message.
  const readClient = async (form: HTMLFormElement, forceUpload: boolean): Promise<ClientRequest | undefined | string> => {
    const source = forceUpload ? "upload" : form.querySelector<HTMLSelectElement>('[name="client_source"]')?.value ?? "";
    const val = (name: string) => form.querySelector<HTMLInputElement>(`[name="${name}"]`)?.value.trim() ?? "";
    switch (source) {
      case "vault_kv":
        if (!val("kv_mount") || !val("kv_path")) return "Enter the mount and path of the secret that holds the certificate.";
        return { source: "vault_kv", mount: val("kv_mount"), path: val("kv_path") };
      case "vault_pki":
        if (!val("pki_mount") || !val("pki_role")) return "Enter the PKI mount and role that issue the certificate.";
        return { source: "vault_pki", mount: val("pki_mount"), role: val("pki_role") };
      case "upload": {
        const certificate = await readFile(form, "cert-file");
        const private_key = await readFile(form, "key-file");
        if (!certificate || !private_key) return "Choose the client certificate and its private key.";
        const ca = await readFile(form, "ca-file");
        return { source: "upload", certificate, private_key, ...(ca ? { ca } : {}) };
      }
      default:
        return undefined;
    }
  };

  // Reads the address form; a string is a message for the user.
  const readTarget = async (form: HTMLFormElement): Promise<ConsoleRequest | string> => {
    const chosen = form.querySelector<HTMLSelectElement>('[name="cluster"]')!.value;
    if (chosen === CHOOSE) return "Choose a cluster or enter an address.";
    if (chosen !== OTHER) {
      const needsUpload = clusters.find((c) => c.name === chosen)?.client_source === "upload";
      const client = needsUpload ? await readClient(form, true) : undefined;
      if (typeof client === "string") return client;
      return { cluster: chosen, ...(client ? { client } : {}) };
    }
    const host = form.querySelector<HTMLInputElement>('[name="host"]')!.value.trim();
    const engineNow = form.querySelector<HTMLSelectElement>('[name="engine"]')!.value as Engine;
    const portText = form.querySelector<HTMLInputElement>('[name="port"]')!.value.trim() || String(ENGINES.find((e) => e.id === engineNow)!.port);
    const tls = engineNow === "kubernetes" || form.querySelector<HTMLInputElement>('[name="tls"]')!.checked;
    const skip_verify = tls && form.querySelector<HTMLInputElement>('[name="skip_verify"]')!.checked;
    const engine = form.querySelector<HTMLSelectElement>('[name="engine"]')!.value as Engine;
    const database = form.querySelector<HTMLInputElement>('[name="database"]')!.value.trim();
    if (!host) return engineNow === "kubernetes" ? "Enter the API server host." : "Enter the database host.";
    if (host.length > 253 || !HOST_NAME.test(host)) return "Enter a host name or IP address.";
    const port = Number(portText);
    if (!/^\d+$/.test(portText) || port < 1 || port > 65535) return "Enter a port between 1 and 65535.";
    if (engine === "postgres" && database && !DATABASE_NAME.test(database)) return "Database names use letters, digits and . _ $ - only.";
    const client = engineNow === "kubernetes" ? undefined : await readClient(form, false);
    if (typeof client === "string") return client;
    return { engine, host, port, tls, skip_verify, ...(engine === "postgres" && database ? { database } : {}), ...(client ? { client } : {}) };
  };

  const showFormError = (form: HTMLFormElement, msg: string) => {
    const el = form.querySelector<HTMLElement>('[data-testid="lease:target-error"]')!;
    el.textContent = msg;
    el.hidden = msg === "";
  };

  const paintLease = (e: LeaseEntry) => {
    const t = e.lease.target;
    e.engineBadge.textContent = t ? engineLabel(t.engine) : "";
    e.targetText.textContent = t
      ? `${t.cluster ? `${t.cluster} · ` : ""}${t.host}:${t.port}${t.tls ? (t.skip_verify ? " (TLS, certificate not checked)" : " (TLS)") : ""}${t.database ? ` · ${t.database}` : ""}`
      : e.lease.kind === "kubernetes"
        ? "API server address not known"
        : "Database address not known";
    e.clientText.textContent = t?.client_source ? `Client certificate: ${clientSourceLabel(t.client_source)}` : "";
    e.clientText.hidden = !t?.client_source;
    const left = e.endsAt - Date.now();
    const total = e.lease.ttl_seconds * 1000;
    e.time.textContent = left > 0 ? formatRemaining(left) : "Expired";
    e.bar.style.width = `${Math.max(0, Math.min(1, left / total)) * 100}%`;
    e.card.dataset.state = left <= 0 ? "expired" : left <= WARN_MS ? "ending" : "live";
    e.open.disabled = left <= 0 || tabs.has(e.lease.id);
  };

  const refreshLeases = async () => {
    const list = await guard(() => api.leases());
    if (!list) return;
    const keep = new Set(list.map((l) => l.id));
    for (const id of [...leases.keys()]) if (!keep.has(id)) dropLease(id);
    for (const l of list) addLease(l);
  };

  // ---- consoles ----------------------------------------------------------
  const tabBar = h("div", { class: "tabs", testid: "console:tabs", attrs: { role: "tablist" } });
  const panes = h("div", { class: "panes" });
  const banner = h("p", { class: "banner", testid: "console:expiry-banner", attrs: { role: "status" } });
  banner.hidden = true;
  const consoleEmpty = h("p", { class: "empty console-empty", testid: "console:empty", text: "No console open. Open a console from one of your credentials." });

  const activate = (id: string | null) => {
    activeTab = id;
    for (const [tid, t] of tabs) {
      const on = tid === id;
      t.pane.hidden = !on;
      t.button.setAttribute("aria-selected", String(on));
      t.button.classList.toggle("active", on);
    }
    consoleEmpty.hidden = tabs.size > 0;
    if (id) tabs.get(id)?.session.focus();
    updateBanner();
  };

  const updateBanner = () => {
    const e = activeTab ? leases.get(activeTab) : undefined;
    const left = e ? e.endsAt - Date.now() : Infinity;
    if (e && left > 0 && left <= WARN_MS) {
      banner.textContent = `Credentials for ${e.lease.username} expire in ${formatRemaining(left)}. This console closes then.`;
      banner.hidden = false;
    } else banner.hidden = true;
  };

  const openConsole = async (entry: LeaseEntry, target?: ConsoleRequest) => {
    hush();
    entry.open.disabled = true;
    let res: { ticket: string } | undefined;
    try {
      res = await api.openConsole(entry.lease.id, target);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return void endSession("Your session has ended. Sign in again.");
      if (e instanceof ApiError && (e.needsTarget || e.status === 400 || e.status === 403)) {
        entry.form.hidden = false;
        showFormError(entry.form, e.message);
      } else say(e instanceof Error ? e.message : "Could not open the console.");
      return void paintLease(entry);
    }
    if (target) {
      if ("cluster" in target) {
        const c = clusters.find((x) => x.name === target.cluster);
        if (c) {
          const [host, port] = splitAddress(c.address);
          entry.lease.target = {
            engine: c.engine, host, port, tls: c.tls, skip_verify: c.tls && !c.verify, cluster: c.name, source: "cluster",
            ...(c.client_source ? { client_source: c.client_source } : {}),
          };
        }
        rememberCluster(entry.lease.mount, target.cluster);
      } else {
        const { client: _client, ...address } = target;
        entry.lease.target = { ...address, source: "user", ...(_client ? { client_source: _client.source } : {}) };
        rememberTarget(entry.lease.mount, address);
      }
      entry.form.hidden = true;
    }
    const id = entry.lease.id;
    const pane = h("div", { class: "pane", testid: "console:pane" });
    const label = `${entry.lease.role} · ${entry.lease.username.slice(-8)}`;
    const closeBtn = h("button", {
      class: "tab-close",
      text: "×",
      testid: "console:close",
      attrs: { type: "button", "aria-label": `Close console for ${entry.lease.role}` },
    });
    const button = h(
      "div",
      { class: "tab", testid: "console:tab", attrs: { role: "tab", tabindex: "0" } },
      h("span", { class: "tab-label", text: label }),
      closeBtn,
    );
    panes.append(pane);
    const session = new ConsoleSession(res.ticket, pane, (byUser) => {
      if (!byUser) {
        // The backend ended it (exit, lease expiry). The lease is revoked too.
        button.classList.add("ended");
        window.setTimeout(refreshLeases, 400);
      }
    });
    const tab: Tab = { leaseId: id, label, session, pane, button };
    tabs.set(id, tab);
    tabBar.append(button);
    button.addEventListener("click", (ev) => {
      if (ev.target !== closeBtn) activate(id);
    });
    closeBtn.addEventListener("click", () => {
      closeTab(id, true);
    });
    activate(id);
    paintLease(entry);
  };

  // Closing a console makes the backend revoke its lease, so drop the card.
  const closeTab = (id: string, revokes: boolean) => {
    const t = tabs.get(id);
    if (!t) return;
    t.session.close();
    t.pane.remove();
    t.button.remove();
    tabs.delete(id);
    if (revokes) dropLease(id);
    activate(activeTab === id ? ([...tabs.keys()].pop() ?? null) : activeTab);
  };

  // ---- shell -------------------------------------------------------------
  const signOut = h("button", { text: "Sign out", testid: "app:sign-out", attrs: { type: "button" } });
  signOut.addEventListener("click", async () => {
    signOut.disabled = true;
    try {
      await api.logout();
    } catch {
      // The session may already be gone; sign-out still returns to the form.
    }
    endSession();
  });

  root.append(
    h(
      "header",
      { class: "topbar" },
      h(
        "div",
        { class: "brandmark" },
        h("img", { attrs: { src: "/digitalis.png", alt: "Digitalis.io", width: "84", height: "34" } }),
        h("span", { class: "wordmark", text: "Leaseway" }),
      ),
      h("div", { class: "who" }, h("span", { class: "mono", testid: "app:username", text: username }), signOut),
    ),
    notice,
    h(
      "main",
      { class: "layout" },
      h("section", { class: "sidebar", attrs: { "aria-labelledby": "roles-h" } }, h("h2", { text: "Roles", attrs: { id: "roles-h" } }), rolesBox),
      h(
        "div",
        { class: "work" },
        h("section", { class: "credentials", attrs: { "aria-labelledby": "leases-h" } }, h("h2", { text: "Credentials", attrs: { id: "leases-h" } }), leaseEmpty, leaseList),
        h("section", { class: "consoles", attrs: { "aria-labelledby": "consoles-h" } }, h("h2", { text: "Consoles", attrs: { id: "consoles-h" } }), tabBar, banner, consoleEmpty, panes),
      ),
    ),
  );

  ticker = window.setInterval(() => {
    for (const e of leases.values()) {
      const wasLive = e.card.dataset.state !== "expired";
      paintLease(e);
      if (wasLive && e.card.dataset.state === "expired") window.setTimeout(refreshLeases, 1500);
    }
    updateBanner();
  }, 1000);

  syncEmpty();
  consoleEmpty.hidden = false;
  void (async () => {
    // The list is for the address form; without it the form just asks for an address.
    clusters = (await api.clusters().catch(() => [])) as ClusterInfo[];
    features = await api.features().catch(() => ({ cert_upload: false }));
    await refreshLeases();
    await loadRoles();
  })();
}
