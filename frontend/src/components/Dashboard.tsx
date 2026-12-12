import { useMemo } from "react";
import { AlertTriangle, CheckCircle2, CircleDot, RefreshCw } from "lucide-react";
import type { Finding, ScannerState, Status } from "../api";
import {
  formatDateTime,
  formatInterval,
  severityClass,
  severityLabel,
} from "../format";

interface Props {
  status: Status | null;
  scanner: ScannerState | null;
  projectCount: number;
  findingCount: number | null;
  recommendationCount: number;
  findings: Finding[];
  loading: boolean;
  refreshing: boolean;
  onRefresh: () => void;
}

function Skeleton() {
  return (
    <div className="skeleton-block" aria-hidden="true">
      <div className="skeleton skeleton-line" />
      <div className="skeleton skeleton-line skeleton-short" />
    </div>
  );
}

const SEVERITY_LEVELS = ["high", "medium", "low"] as const;

export default function Dashboard({
  status,
  scanner,
  projectCount,
  findingCount,
  recommendationCount,
  findings,
  loading,
  refreshing,
  onRefresh,
}: Props) {
  const severityCounts = useMemo(() => {
    const counts: Record<(typeof SEVERITY_LEVELS)[number], number> = {
      high: 0,
      medium: 0,
      low: 0,
    };
    for (const finding of findings) {
      const level = severityClass(finding.severity);
      if (level === "high" || level === "medium" || level === "low") {
        counts[level] += 1;
      }
    }
    return counts;
  }, [findings]);

  const serviceLabel = status
    ? status.status === "ok"
      ? "Opérationnel"
      : status.status
    : loading
      ? "Chargement…"
      : "Indisponible";

  const lastStatus = scanner?.last_status ?? null;
  const scannerStatus =
    lastStatus === "ok"
      ? { label: "Dernier scan réussi", tone: "low" }
      : lastStatus === "error"
        ? { label: "Dernier scan en erreur", tone: "high" }
        : { label: "Aucun scan enregistré", tone: "default" };

  return (
    <div className="view">
      <header className="view-header">
        <div>
          <h1 id="view-title">Tableau de bord</h1>
          <p className="muted">Vue d'ensemble du service et des analyses.</p>
        </div>
      </header>

      <section aria-labelledby="summary-title" aria-busy={loading}>
        <h2 id="summary-title" className="section-title">
          Synthèse
        </h2>
        <div className="grid-cards">
          <article className="card metric">
            <h3>Projets</h3>
            {loading && projectCount === 0 ? (
              <Skeleton />
            ) : (
              <p className="metric-value">{projectCount}</p>
            )}
            <p className="muted small">Répertoires surveillés</p>
          </article>
          <article className="card metric">
            <h3>Findings</h3>
            {loading && findingCount === null ? (
              <Skeleton />
            ) : (
              <p className="metric-value">{findingCount ?? "—"}</p>
            )}
            <p className="muted small">Anomalies détectées</p>
          </article>
          <article className="card metric">
            <h3>Recommandations</h3>
            {loading && recommendationCount === 0 ? (
              <Skeleton />
            ) : (
              <p className="metric-value">{recommendationCount}</p>
            )}
            <p className="muted small">Actions proposées</p>
          </article>
          <article className="card">
            <h3>Gravité des findings</h3>
            {loading && findings.length === 0 ? (
              <Skeleton />
            ) : (
              <ul className="metric-list">
                {SEVERITY_LEVELS.map((level) => (
                  <li key={level}>
                    <span className={`badge badge--${level}`}>{severityLabel(level)}</span>
                    <span className="metric-count">{severityCounts[level]}</span>
                  </li>
                ))}
              </ul>
            )}
          </article>
        </div>
      </section>

      <section aria-labelledby="scanner-title" aria-busy={loading}>
        <h2 id="scanner-title" className="section-title">
          Scanner
        </h2>
        <article className="card">
          <div className="card-head">
            <h3>État du scanner</h3>
            <button
              className="btn btn-secondary"
              type="button"
              onClick={onRefresh}
              disabled={refreshing}
              aria-busy={refreshing}
            >
              <RefreshCw size={18} strokeWidth={2} aria-hidden="true" />
              {refreshing ? "Actualisation…" : "Rafraîchir"}
            </button>
          </div>
          {loading && scanner === null ? (
            <Skeleton />
          ) : scanner === null ? (
            <p className="muted">État du scanner indisponible.</p>
          ) : (
            <>
              <p className="status-value">
                <span className={`badge badge--${scanner.enabled ? "low" : "medium"}`}>
                  {scanner.enabled ? "Activé" : "Désactivé"}
                </span>
                <span className="muted small">
                  {scanner.enabled ? "Analyse automatique planifiée" : "Analyse automatique suspendue"}
                </span>
              </p>
              <dl className="status-list">
                <div>
                  <dt>Intervalle</dt>
                  <dd>{formatInterval(scanner.interval_seconds)}</dd>
                </div>
                <div>
                  <dt>Dernier scan</dt>
                  <dd>{formatDateTime(scanner.last_scan_at)}</dd>
                </div>
                <div>
                  <dt>Statut</dt>
                  <dd>
                    <span className={`badge badge--${scannerStatus.tone}`}>
                      <CircleDot size={16} strokeWidth={2} aria-hidden="true" />
                      {scannerStatus.label}
                    </span>
                  </dd>
                </div>
              </dl>
              {scanner.last_error !== null && scanner.last_error !== "" && (
                <p className="notice notice-error" role="alert">
                  <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
                  <span className="wrap">{scanner.last_error}</span>
                </p>
              )}
            </>
          )}
        </article>
      </section>

      <section aria-labelledby="service-title" aria-busy={loading}>
        <h2 id="service-title" className="section-title">
          Service
        </h2>
        <article className="card">
          {loading && status === null ? (
            <Skeleton />
          ) : (
            <>
              <p className="status-value">
                <span className={`badge badge--${status?.status === "ok" ? "low" : "medium"}`}>
                  <CheckCircle2 size={16} strokeWidth={2} aria-hidden="true" />
                  {serviceLabel}
                </span>
              </p>
              <p className="muted small">Version : {status?.version ?? "non renseignée"}</p>
            </>
          )}
        </article>
      </section>

      <p className="hint">
        <RefreshCw size={16} strokeWidth={2} aria-hidden="true" />
        Actualisation automatique toutes les 15 s tant que l'onglet est visible, et après chaque
        action.
      </p>
    </div>
  );
}
