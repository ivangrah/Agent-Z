import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FolderKanban,
  KeyRound,
  LayoutDashboard,
  Lightbulb,
  LogOut,
  Radar,
  ScanSearch,
  ShieldCheck,
  Ticket,
  type LucideIcon,
} from "lucide-react";
import {
  api,
  ApiError,
  clearSession,
  getSession,
  isUnauthorized,
  messageOf,
  saveSession,
  type Finding,
  type Project,
  type Recommendation,
  type ScannerState,
  type Session,
  type Status,
} from "./api";
import Dashboard from "./components/Dashboard";
import Findings from "./components/Findings";
import InvitationsView from "./components/InvitationsView";
import KeysView from "./components/KeysView";
import LoginScreen, { type AuthNotice } from "./components/LoginScreen";
import Projects from "./components/Projects";
import Recommendations from "./components/Recommendations";
import SecretRevealScreen from "./components/SecretRevealScreen";

type Tab = "dashboard" | "projects" | "findings" | "recommendations" | "keys" | "invitations";

interface ScanMessage {
  kind: "success" | "warning" | "error";
  text: string;
}

const AUTO_REFRESH_MS = 15_000;

const TABS: { id: Tab; label: string; icon: LucideIcon }[] = [
  { id: "dashboard", label: "Tableau de bord", icon: LayoutDashboard },
  { id: "projects", label: "Projets", icon: FolderKanban },
  { id: "findings", label: "Findings", icon: ScanSearch },
  { id: "recommendations", label: "Recommandations", icon: Lightbulb },
  { id: "keys", label: "Mes clés", icon: KeyRound },
];

const INVITATIONS_TAB: { id: Tab; label: string; icon: LucideIcon } = {
  id: "invitations",
  label: "Invitations",
  icon: Ticket,
};

interface PendingRegistration {
  email: string;
  apiKey: string;
}

export default function App() {
  const [session, setSession] = useState<Session | null>(() => getSession());
  const [authNotice, setAuthNotice] = useState<AuthNotice | null>(null);
  const [pendingRegistration, setPendingRegistration] = useState<PendingRegistration | null>(null);
  const [loginEmail, setLoginEmail] = useState("");
  const [activeTab, setActiveTab] = useState<Tab>("dashboard");
  const [focusFindingId, setFocusFindingId] = useState<number | null>(null);
  const [focusRecommendationId, setFocusRecommendationId] = useState<number | null>(null);
  const [status, setStatus] = useState<Status | null>(null);
  const [scanner, setScanner] = useState<ScannerState | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [findingsTotal, setFindingsTotal] = useState<number | null>(null);
  const [recommendations, setRecommendations] = useState<Recommendation[]>([]);
  const [loading, setLoading] = useState(() => getSession() !== null);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [scanBusy, setScanBusy] = useState(false);
  const [scanMessage, setScanMessage] = useState<ScanMessage | null>(null);
  const refreshInFlight = useRef(false);

  const resetData = useCallback(() => {
    setStatus(null);
    setScanner(null);
    setProjects([]);
    setFindings([]);
    setFindingsTotal(null);
    setRecommendations([]);
    setScanMessage(null);
  }, []);

  const handleUnauthorized = useCallback(() => {
    clearSession();
    setSession(null);
    setActiveTab("dashboard");
    setFocusFindingId(null);
    setFocusRecommendationId(null);
    resetData();
    setAuthNotice({ kind: "error", text: "Votre session a expiré. Reconnectez-vous." });
  }, [resetData]);

  const handleLogout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // La session locale est vidée même si l'appel réseau échoue.
    }
    clearSession();
    setSession(null);
    setActiveTab("dashboard");
    setFocusFindingId(null);
    setFocusRecommendationId(null);
    resetData();
    setAuthNotice(null);
  }, [resetData]);

  /**
   * Recharge toutes les données. `quiet` sert au rafraîchissement automatique :
   * pas de squelettes plein écran, et on évite d'empiler deux requêtes.
   */
  const refreshAll = useCallback(
    async (quiet = false) => {
      if (session === null) return;
      if (quiet && refreshInFlight.current) return;
      refreshInFlight.current = true;
      if (!quiet) {
        setLoading(true);
        setRefreshing(true);
        setLoadError(null);
      }
      try {
        const [s, sc, p, f, r, m] = await Promise.allSettled([
          api.getStatus(),
          api.getScanner(),
          api.getProjects(),
          api.getFindings(),
          api.getRecommendations(),
          api.me(),
        ]);

        const results = [s, sc, p, f, r, m];
        if (results.some((result) => result.status === "rejected" && isUnauthorized(result.reason))) {
          handleUnauthorized();
          return;
        }

        const errors: string[] = [];
        if (s.status === "fulfilled") setStatus(s.value.data);
        else errors.push(messageOf(s.reason));
        if (sc.status === "fulfilled") setScanner(sc.value.data);
        else errors.push(messageOf(sc.reason));
        if (p.status === "fulfilled") setProjects(p.value.data);
        else errors.push(messageOf(p.reason));
        if (f.status === "fulfilled") {
          setFindings(f.value.data);
          setFindingsTotal(f.value.meta?.total ?? f.value.data.length);
        } else {
          setFindingsTotal(null);
          errors.push(messageOf(f.reason));
        }
        if (r.status === "fulfilled") setRecommendations(r.value.data);
        else errors.push(messageOf(r.reason));

        // /auth/me rafraîchit le compte (droits admin) sans boucle : on ne
        // remplace la session que si quelque chose a réellement changé.
        if (m.status === "fulfilled") {
          const account = m.value.data.account;
          if (
            account !== null &&
            (account.id !== session.account.id ||
              account.email !== session.account.email ||
              account.is_admin !== session.account.is_admin)
          ) {
            const stored = getSession();
            if (stored !== null && stored.token === session.token) {
              const next: Session = { ...session, account };
              saveSession(next);
              setSession(next);
            }
          }
        }

        setLoadError(errors[0] ?? null);
      } finally {
        refreshInFlight.current = false;
        if (!quiet) {
          setRefreshing(false);
          setLoading(false);
        }
      }
    },
    [handleUnauthorized, session],
  );

  useEffect(() => {
    if (session !== null) void refreshAll();
  }, [session, refreshAll]);

  // Rafraîchissement automatique toutes les 15 s, uniquement quand l'onglet
  // est visible. L'intervalle et l'écouteur sont retirés au démontage.
  useEffect(() => {
    if (session === null) return;
    const tick = () => {
      if (document.visibilityState === "visible") void refreshAll(true);
    };
    const timer = window.setInterval(tick, AUTO_REFRESH_MS);
    const handleVisibility = () => {
      if (document.visibilityState === "visible") void refreshAll(true);
    };
    document.addEventListener("visibilitychange", handleVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", handleVisibility);
    };
  }, [session, refreshAll]);

  function handleLoggedIn(next: Session) {
    setSession(next);
    setAuthNotice(null);
    setActiveTab("dashboard");
  }

  function handleRegistered(email: string, apiKey: string) {
    setLoginEmail(email);
    setPendingRegistration({ email, apiKey });
  }

  async function handleScan() {
    if (scanBusy) return;
    setScanBusy(true);
    setScanMessage(null);
    try {
      const { data } = await api.runScan();
      const projectsLabel = `${data.scanned_projects.length} projet${data.scanned_projects.length > 1 ? "s" : ""} analysé${data.scanned_projects.length > 1 ? "s" : ""}`;
      setScanMessage({
        kind: "success",
        text: `Scan terminé : ${projectsLabel}, ${data.findings_count} finding(s), ${data.recommendations_count} recommandation(s).`,
      });
      await refreshAll();
    } catch (cause) {
      if (isUnauthorized(cause)) {
        handleUnauthorized();
        return;
      }
      const conflict = cause instanceof ApiError && cause.status === 409;
      setScanMessage({ kind: conflict ? "warning" : "error", text: messageOf(cause) });
      // Recharge l'état du scanner (dernier statut, dernière erreur) même en échec.
      await refreshAll(true);
    } finally {
      setScanBusy(false);
    }
  }

  function openRecommendation(id: number) {
    setFocusRecommendationId(id);
    setActiveTab("recommendations");
  }

  function openFinding(id: number) {
    setFocusFindingId(id);
    setActiveTab("findings");
  }

  if (session === null) {
    if (pendingRegistration !== null) {
      const registration = pendingRegistration;
      return (
        <SecretRevealScreen
          title="Votre clé API"
          description="Cette clé permet d'utiliser l'API avec votre compte. Conservez-la en lieu sûr."
          secret={registration.apiKey}
          doneLabel="Aller à la connexion"
          onDone={() => {
            setLoginEmail(registration.email);
            setAuthNotice({
              kind: "success",
              text: "Compte créé. Connectez-vous avec votre email et votre mot de passe.",
            });
            setPendingRegistration(null);
          }}
        />
      );
    }
    return (
      <LoginScreen
        notice={authNotice}
        initialEmail={loginEmail}
        onLoggedIn={handleLoggedIn}
        onRegistered={handleRegistered}
      />
    );
  }

  const tabs = session.account.is_admin ? [...TABS, INVITATIONS_TAB] : TABS;
  const visibleTab: Tab =
    activeTab === "invitations" && !session.account.is_admin ? "dashboard" : activeTab;

  return (
    <>
      <header className="app-header">
        <div className="header-inner">
          <div className="app-brand">
            <ShieldCheck size={24} strokeWidth={2} aria-hidden="true" />
            <span>Agent-Z</span>
          </div>
          <nav className="app-nav" aria-label="Navigation principale">
            {tabs.map(({ id, label, icon: Icon }) => (
              <button
                className={`nav-btn ${visibleTab === id ? "nav-btn-active" : ""}`}
                type="button"
                key={id}
                aria-current={visibleTab === id ? "page" : undefined}
                onClick={() => setActiveTab(id)}
              >
                <Icon size={18} strokeWidth={2} aria-hidden="true" />
                <span>{label}</span>
              </button>
            ))}
          </nav>
          <div className="header-account">
            <button
              className="btn scan-btn"
              type="button"
              onClick={() => void handleScan()}
              disabled={scanBusy}
              aria-busy={scanBusy}
            >
              <Radar size={20} strokeWidth={2} aria-hidden="true" />
              <span>{scanBusy ? "Scan en cours…" : "Lancer un scan"}</span>
            </button>
            <span className="account-email" title={session.account.email}>
              {session.account.email}
            </span>
            {session.account.is_admin && <span className="badge">Admin</span>}
            <button
              className="btn btn-ghost logout-btn"
              type="button"
              onClick={() => void handleLogout()}
            >
              <LogOut size={18} strokeWidth={2} aria-hidden="true" />
              <span>Se déconnecter</span>
            </button>
          </div>
        </div>
      </header>

      <main className="layout" aria-labelledby="view-title">
        {(scanMessage !== null || loadError !== null) && (
          <div className="global-notices">
            {scanMessage !== null && (
              <p
                className={`notice global-notice ${
                  scanMessage.kind === "error"
                    ? "notice-error"
                    : scanMessage.kind === "warning"
                      ? "notice-warning"
                      : "notice-success"
                }`}
                role="status"
                aria-live="polite"
              >
                {scanMessage.kind === "error" ? (
                  <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
                ) : scanMessage.kind === "warning" ? (
                  <Radar size={18} strokeWidth={2} aria-hidden="true" />
                ) : (
                  <CheckCircle2 size={18} strokeWidth={2} aria-hidden="true" />
                )}
                <span className="wrap">{scanMessage.text}</span>
              </p>
            )}
            {loadError !== null && (
              <p className="notice global-notice notice-error" role="alert" aria-live="assertive">
                <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
                <span className="wrap">{loadError}</span>
                <button
                  className="btn btn-secondary"
                  type="button"
                  onClick={() => void refreshAll()}
                  disabled={refreshing}
                >
                  Réessayer
                </button>
              </p>
            )}
          </div>
        )}

        {visibleTab === "dashboard" && (
          <Dashboard
            status={status}
            scanner={scanner}
            projectCount={projects.length}
            findingCount={findingsTotal ?? (findings.length > 0 ? findings.length : null)}
            recommendationCount={recommendations.length}
            findings={findings}
            loading={loading}
            refreshing={refreshing}
            onRefresh={() => void refreshAll()}
          />
        )}
        {visibleTab === "projects" && (
          <Projects
            projects={projects}
            findings={findings}
            recommendations={recommendations}
            loading={loading}
            onChanged={refreshAll}
            onUnauthorized={handleUnauthorized}
          />
        )}
        {visibleTab === "findings" && (
          <Findings
            findings={findings}
            total={findingsTotal}
            loading={loading}
            recommendations={recommendations}
            focusFindingId={focusFindingId}
            onOpenRecommendation={openRecommendation}
            onUnauthorized={handleUnauthorized}
          />
        )}
        {visibleTab === "recommendations" && (
          <Recommendations
            recommendations={recommendations}
            findings={findings}
            loading={loading}
            focusId={focusRecommendationId}
            onOpenFinding={openFinding}
          />
        )}
        {visibleTab === "keys" && <KeysView onUnauthorized={handleUnauthorized} />}
        {visibleTab === "invitations" && session.account.is_admin && (
          <InvitationsView onUnauthorized={handleUnauthorized} />
        )}
      </main>
    </>
  );
}
