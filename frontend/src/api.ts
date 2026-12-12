const DEFAULT_BASE_URL = "http://localhost:8000/api/v1";
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL?.trim() || DEFAULT_BASE_URL).replace(/\/+$/, "");
const SESSION_STORAGE_KEY = "agent-z.session";

export interface ApiEnvelope<T> {
  data: T;
  meta?: { total?: number };
}

export interface Account {
  id: number;
  email: string;
  is_admin: boolean;
}

export interface Session {
  token: string;
  expires_at: string;
  account: Account;
}

export interface Me {
  account: Account | null;
  tenant: { is_admin: boolean };
}

export interface ApiKeyRecord {
  id: number;
  label: string | null;
  created_at: string | null;
  revoked_at: string | null;
}

export interface CreatedApiKey extends ApiKeyRecord {
  api_key: string;
}

export interface InvitationRecord {
  id: number;
  created_at: string | null;
  expires_at: string | null;
  used_at: string | null;
  used_by: number | null;
}

export interface CreatedInvitation {
  invitation_code: string;
  expires_at: string;
}

export interface Status {
  status: string;
  version: string;
}

export interface ScannerState {
  enabled: boolean;
  interval_seconds: number;
  last_scan_at: string | null;
  last_status: string | null;
  last_error: string | null;
}

export interface Project {
  id: number;
  path: string;
  name: string | null;
}

export interface Finding {
  id: number;
  rule: string;
  project_id: number | null;
  source: string | null;
  line: number | null;
  snippet: string | null;
  message: string | null;
  severity: string;
  details?: unknown;
  created_at?: string | null;
}

export interface Recommendation {
  id: number;
  finding_id: number;
  content: string;
}

export interface ScanSummary {
  scanned_projects: string[];
  findings_count: number;
  recommendations_count: number;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

// Repli mémoire pour les navigateurs où sessionStorage est indisponible
// (mode privé strict) : la session reste utilisable dans l'onglet courant.
let memorySession: Session | null = null;

function parseSession(raw: string): Session | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (
      parsed !== null &&
      typeof parsed === "object" &&
      "token" in parsed &&
      typeof parsed.token === "string" &&
      "account" in parsed &&
      parsed.account !== null &&
      typeof parsed.account === "object" &&
      "id" in parsed.account &&
      typeof parsed.account.id === "number" &&
      "email" in parsed.account &&
      typeof parsed.account.email === "string" &&
      "is_admin" in parsed.account &&
      typeof parsed.account.is_admin === "boolean"
    ) {
      return {
        token: parsed.token,
        expires_at:
          "expires_at" in parsed && typeof parsed.expires_at === "string" ? parsed.expires_at : "",
        account: {
          id: parsed.account.id,
          email: parsed.account.email,
          is_admin: parsed.account.is_admin,
        },
      };
    }
  } catch {
    // JSON corrompu : la valeur stockée est jetée par getSession.
  }
  return null;
}

export function getSession(): Session | null {
  if (memorySession !== null) return memorySession;
  let raw: string | null = null;
  try {
    raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
  } catch {
    return null;
  }
  if (raw === null) return null;
  const session = parseSession(raw);
  if (session === null) {
    try {
      sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch {
      // Rien à faire.
    }
  }
  return session;
}

export function saveSession(session: Session): void {
  memorySession = session;
  try {
    sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(session));
  } catch {
    // Stockage indisponible : la session reste en mémoire pour cet onglet.
  }
}

export function clearSession(): void {
  memorySession = null;
  try {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
  } catch {
    // Rien à faire si le stockage est déjà inaccessible.
  }
}

export function isUnauthorized(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401;
}

export function messageOf(error: unknown): string {
  if (!(error instanceof ApiError)) {
    return "Une erreur inattendue s'est produite.";
  }
  return error.message;
}

function extractError(payload: unknown, status: number): { code: string; message: string } {
  if (
    payload !== null &&
    typeof payload === "object" &&
    "error" in payload &&
    payload.error !== null &&
    typeof payload.error === "object"
  ) {
    const error = payload.error as { code?: unknown; message?: unknown };
    if (typeof error.message === "string" && error.message.trim() !== "") {
      return {
        code: typeof error.code === "string" ? error.code : "api_error",
        message: error.message,
      };
    }
  }
  return { code: "api_error", message: `Le serveur a répondu avec une erreur (HTTP ${status}).` };
}

async function send(path: string, init: RequestInit = {}): Promise<unknown> {
  const headers = new Headers(init.headers);
  const session = getSession();
  if (session !== null) {
    headers.set("Authorization", `Bearer ${session.token}`);
  }
  if (init.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, { ...init, headers });
  } catch {
    throw new ApiError(
      0,
      "network_error",
      "Impossible de joindre l'API. Vérifiez qu'elle est démarrée et que son adresse est correcte.",
    );
  }

  let payload: unknown = null;
  if (response.status !== 204) {
    try {
      payload = await response.json();
    } catch {
      // Certaines erreurs HTTP ne renvoient pas de JSON : on garde le message générique.
    }
  }

  if (!response.ok) {
    if (response.status === 401) {
      throw new ApiError(401, "unauthorized", "Session ou clé API invalide.");
    }
    const { code, message } = extractError(payload, response.status);
    if (code === "scan_in_progress") {
      throw new ApiError(409, code, "Un scan est déjà en cours. Réessayez dans quelques instants.");
    }
    if (code === "scan_failed") {
      throw new ApiError(500, code, "Le scan a échoué côté serveur. Consultez l'état du scanner.");
    }
    if (code === "duplicate") {
      throw new ApiError(response.status, code, "Ce chemin ou ce nom est déjà enregistré.");
    }
    if (code === "forbidden") {
      throw new ApiError(response.status, code, "Accès refusé : droits insuffisants.");
    }
    if (code === "not_found") {
      throw new ApiError(response.status, code, "Élément introuvable.");
    }
    if (code === "rate_limit_exceeded") {
      throw new ApiError(429, code, "Trop de requêtes. Patientez une minute avant de réessayer.");
    }
    throw new ApiError(response.status, code, message);
  }

  return payload;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<ApiEnvelope<T>> {
  const payload = await send(path, init);
  if (payload === null || typeof payload !== "object" || !("data" in payload)) {
    throw new ApiError(0, "invalid_response", "Réponse inattendue de l'API.");
  }
  return payload as ApiEnvelope<T>;
}

async function requestNoContent(path: string, init: RequestInit = {}): Promise<void> {
  await send(path, init);
}

export const api = {
  register: (email: string, password: string, invitationCode: string) =>
    request<{ account: Account; api_key: string }>("/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, password, invitation_code: invitationCode }),
    }),
  login: (email: string, password: string) =>
    request<{ session_token: string; expires_at: string; account: Account }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  logout: () => requestNoContent("/auth/logout", { method: "POST" }),
  me: () => request<Me>("/auth/me"),

  getKeys: () => request<ApiKeyRecord[]>("/keys"),
  createKey: (label?: string) =>
    request<CreatedApiKey>("/keys", {
      method: "POST",
      body: JSON.stringify(label === undefined ? {} : { label }),
    }),
  revokeKey: (id: number) => requestNoContent(`/keys/${encodeURIComponent(String(id))}`, { method: "DELETE" }),

  getInvitations: () => request<InvitationRecord[]>("/invitations"),
  createInvitation: (expiresInDays?: number) =>
    request<CreatedInvitation>("/invitations", {
      method: "POST",
      body: JSON.stringify(expiresInDays === undefined ? {} : { expires_in_days: expiresInDays }),
    }),

  getStatus: () => request<Status>("/status"),
  getScanner: () => request<ScannerState>("/scanner"),
  getProjects: () => request<Project[]>("/projects"),
  createProject: (path: string, name: string) =>
    request<Project>("/projects", {
      method: "POST",
      body: JSON.stringify({ path, name: name.trim() === "" ? undefined : name.trim() }),
    }),
  getFindings: () => request<Finding[]>("/findings"),
  getFinding: (id: number) => request<Finding>(`/findings/${encodeURIComponent(String(id))}`),
  getRecommendations: () => request<Recommendation[]>("/recommendations"),
  runScan: () => request<ScanSummary>("/scan", { method: "POST" }),
};
