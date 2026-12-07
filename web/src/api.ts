export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    // True when the backend does not know where the database is.
    public needsTarget = false,
  ) {
    super(message);
  }
}

export type Engine = "cassandra" | "postgres" | "kubernetes";

// The kind of secrets mount a credential comes from.
export type MountType = "database" | "kubernetes";

export interface Mount {
  path: string;
  type: MountType;
}

export interface Target {
  engine: Engine;
  // The database to open; only PostgreSQL asks for one.
  database?: string;
  host: string;
  port: number;
  tls: boolean;
  // Connect with TLS but do not check the server certificate.
  skip_verify: boolean;
}

export interface AuthMethod {
  id: string;
  type: "userpass" | "ldap" | "oidc";
  path: string;
}

export interface ClusterInfo {
  name: string;
  engine: Engine;
  address: string;
  tls: boolean;
  verify: boolean;
  // Where the cluster's client certificate comes from; "upload" means the user brings it.
  client_source?: "files" | "vault_kv" | "vault_pki" | "upload";
}

// Where a client certificate comes from when the user supplies it.
export type ClientRequest =
  | { source: "vault_kv"; mount: string; path: string }
  | { source: "vault_pki"; mount: string; role: string }
  | { source: "upload"; certificate: string; private_key: string; ca?: string };

export type ConsoleRequest = (Target & { client?: ClientRequest }) | { cluster: string; client?: ClientRequest };

export interface Features {
  cert_upload: boolean;
}

export interface Lease {
  id: string;
  mount: string;
  role: string;
  kind: MountType;
  // The database user, or the Kubernetes service account.
  username: string;
  // The Kubernetes namespace the token works in.
  namespace?: string;
  ttl_seconds: number;
  expires_at: string;
  target: (Target & { cluster?: string; source: "user" | "cluster" | "vault"; client_source?: string }) | null;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["X-Leaseway-CSRF"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    let message = res.statusText || `Request failed (${res.status})`;
    let needsTarget = false;
    try {
      const j = (await res.json()) as { error?: string; needs_target?: boolean };
      if (j.error) message = j.error;
      needsTarget = j.needs_target === true;
    } catch {
      // Body was not JSON; keep the status text.
    }
    throw new ApiError(res.status, message, needsTarget);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

const seg = encodeURIComponent;

export const api = {
  session: () => request<{ username: string }>("GET", "/api/session"),
  methods: () => request<AuthMethod[]>("GET", "/api/auth/methods"),
  login: (method: string, username: string, password: string) =>
    request<{ username: string }>("POST", "/api/login", { method, username, password }),
  startOidc: (method: string) => request<{ auth_url: string }>("POST", "/api/login/oidc", { method }),
  logout: () => request<void>("POST", "/api/logout"),
  mounts: () => request<Mount[]>("GET", "/api/mounts"),
  roles: (mount: string) => request<string[]>("GET", `/api/mounts/${seg(mount)}/roles`),
  createLease: (mount: string, role: string, kube?: { namespace: string }) =>
    request<Lease>(
      "POST",
      `/api/mounts/${seg(mount)}/roles/${seg(role)}/leases`,
      kube ? { type: "kubernetes", ...(kube.namespace ? { namespace: kube.namespace } : {}) } : undefined,
    ),
  leases: () => request<Lease[]>("GET", "/api/leases"),
  revokeLease: (id: string) => request<void>("DELETE", `/api/leases/${seg(id)}`),
  clusters: () => request<ClusterInfo[]>("GET", "/api/clusters"),
  features: () => request<Features>("GET", "/api/features"),
  openConsole: (id: string, target?: ConsoleRequest) =>
    request<{ ticket: string }>("POST", `/api/leases/${seg(id)}/console`, target),
};
