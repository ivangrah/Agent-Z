import { useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import { AlertTriangle, CheckCircle2, LogIn, ShieldCheck, UserPlus } from "lucide-react";
import { api, ApiError, messageOf, saveSession, type Session } from "../api";

type Tab = "login" | "register";

export interface AuthNotice {
  kind: "error" | "success";
  text: string;
}

interface Props {
  notice?: AuthNotice | null;
  initialEmail?: string;
  initialTab?: Tab;
  onLoggedIn: (session: Session) => void;
  onRegistered: (email: string, apiKey: string) => void;
}

function authErrorMessage(cause: unknown): string {
  if (!(cause instanceof ApiError)) return messageOf(cause);
  switch (cause.status) {
    case 401:
      return "Email ou mot de passe incorrect.";
    case 409:
      return "Un compte existe déjà avec cet email.";
    case 410:
      return "Code d'invitation invalide, expiré ou déjà utilisé.";
    case 422:
      return "Champs invalides : vérifiez l'email et le mot de passe (8 caractères minimum).";
    case 429:
      return "Trop de tentatives. Patientez une minute avant de réessayer.";
    default:
      return messageOf(cause);
  }
}

export default function LoginScreen({
  notice,
  initialEmail = "",
  initialTab = "login",
  onLoggedIn,
  onRegistered,
}: Props) {
  const [tab, setTab] = useState<Tab>(initialTab);
  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState("");
  const [invitationCode, setInvitationCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loginTabRef = useRef<HTMLButtonElement>(null);
  const registerTabRef = useRef<HTMLButtonElement>(null);

  function selectTab(next: Tab) {
    setTab(next);
    setError(null);
  }

  function handleTabKey(event: KeyboardEvent<HTMLButtonElement>) {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    const next: Tab = tab === "login" ? "register" : "login";
    selectTab(next);
    (next === "login" ? loginTabRef : registerTabRef).current?.focus();
  }

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const trimmedEmail = email.trim();
    if (trimmedEmail === "" || password === "") {
      setError("Renseignez votre email et votre mot de passe.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const { data } = await api.login(trimmedEmail, password);
      const session: Session = {
        token: data.session_token,
        expires_at: data.expires_at,
        account: data.account,
      };
      saveSession(session);
      setPassword("");
      onLoggedIn(session);
    } catch (cause) {
      setError(authErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const trimmedEmail = email.trim();
    const trimmedCode = invitationCode.trim();
    if (trimmedEmail === "" || trimmedCode === "") {
      setError("Renseignez votre email et votre code d'invitation.");
      return;
    }
    if (password.length < 8) {
      setError("Le mot de passe doit contenir au moins 8 caractères.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const { data } = await api.register(trimmedEmail, password, trimmedCode);
      setPassword("");
      setInvitationCode("");
      onRegistered(data.account.email, data.api_key);
    } catch (cause) {
      setError(authErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-page">
      <section className="card login-card" aria-labelledby="login-title">
        <div className="brand-mark" aria-hidden="true">
          <ShieldCheck size={32} strokeWidth={2} />
        </div>
        <h1 id="login-title">Agent-Z</h1>
        <p className="muted">Console de pilotage de l'analyse de sécurité.</p>

        {notice !== null && notice !== undefined && (
          <p
            className={`notice ${notice.kind === "success" ? "notice-success" : "notice-error"}`}
            role={notice.kind === "success" ? "status" : "alert"}
            aria-live={notice.kind === "success" ? "polite" : "assertive"}
          >
            {notice.kind === "success" ? (
              <CheckCircle2 size={18} strokeWidth={2} aria-hidden="true" />
            ) : (
              <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
            )}
            <span>{notice.text}</span>
          </p>
        )}

        <div className="auth-tabs" role="tablist" aria-label="Accès au compte">
          <button
            ref={loginTabRef}
            id="tab-login"
            className="auth-tab"
            type="button"
            role="tab"
            aria-selected={tab === "login"}
            aria-controls="panel-login"
            tabIndex={tab === "login" ? 0 : -1}
            onClick={() => selectTab("login")}
            onKeyDown={handleTabKey}
          >
            Connexion
          </button>
          <button
            ref={registerTabRef}
            id="tab-register"
            className="auth-tab"
            type="button"
            role="tab"
            aria-selected={tab === "register"}
            aria-controls="panel-register"
            tabIndex={tab === "register" ? 0 : -1}
            onClick={() => selectTab("register")}
            onKeyDown={handleTabKey}
          >
            Inscription
          </button>
        </div>

        {tab === "login" ? (
          <form
            id="panel-login"
            role="tabpanel"
            aria-labelledby="tab-login"
            onSubmit={handleLogin}
            noValidate
          >
            <div className="field">
              <label htmlFor="login-email">Email</label>
              <input
                id="login-email"
                name="email"
                type="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                autoComplete="email"
                spellCheck={false}
                disabled={busy}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="login-password">Mot de passe</label>
              <input
                id="login-password"
                name="password"
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                autoComplete="current-password"
                disabled={busy}
                required
              />
            </div>

            {error !== null && (
              <p className="notice notice-error" id="auth-error" role="alert" aria-live="assertive">
                <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
                <span>{error}</span>
              </p>
            )}

            <button className="btn btn-primary btn-full" type="submit" disabled={busy}>
              <LogIn size={20} strokeWidth={2} aria-hidden="true" />
              {busy ? "Connexion…" : "Se connecter"}
            </button>
          </form>
        ) : (
          <form
            id="panel-register"
            role="tabpanel"
            aria-labelledby="tab-register"
            onSubmit={handleRegister}
            noValidate
          >
            <div className="field">
              <label htmlFor="register-email">Email</label>
              <input
                id="register-email"
                name="email"
                type="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                autoComplete="email"
                spellCheck={false}
                disabled={busy}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="register-password">Mot de passe</label>
              <input
                id="register-password"
                name="password"
                type="password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                autoComplete="new-password"
                minLength={8}
                aria-describedby="register-password-hint"
                disabled={busy}
                required
              />
              <p id="register-password-hint" className="hint">
                8 caractères minimum.
              </p>
            </div>
            <div className="field">
              <label htmlFor="register-invitation">Code d'invitation</label>
              <input
                id="register-invitation"
                name="invitation"
                value={invitationCode}
                onChange={(event) => setInvitationCode(event.target.value)}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
                required
              />
            </div>

            {error !== null && (
              <p className="notice notice-error" id="auth-error" role="alert" aria-live="assertive">
                <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
                <span>{error}</span>
              </p>
            )}

            <button className="btn btn-primary btn-full" type="submit" disabled={busy}>
              <UserPlus size={20} strokeWidth={2} aria-hidden="true" />
              {busy ? "Création…" : "Créer mon compte"}
            </button>
          </form>
        )}
      </section>
    </main>
  );
}
