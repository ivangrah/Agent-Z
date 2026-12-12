import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  FileJson,
  FileSearch,
  FileSpreadsheet,
  Lightbulb,
  Search,
  X,
} from "lucide-react";
import { api, isUnauthorized, messageOf, type Finding, type Recommendation } from "../api";
import {
  downloadTextFile,
  exportTimestamp,
  findingsCsv,
  findingsJson,
} from "../findingsExport";
import {
  formatDateTime,
  severityClass,
  severityLabel,
  severityRank,
} from "../format";

interface Props {
  findings: Finding[];
  total: number | null;
  loading: boolean;
  recommendations: Recommendation[];
  focusFindingId: number | null;
  onOpenRecommendation: (id: number) => void;
  onUnauthorized: () => void;
}

const SEVERITY_FILTERS = [
  { value: "all", label: "Toutes" },
  { value: "high", label: "Élevée" },
  { value: "medium", label: "Moyenne" },
  { value: "low", label: "Faible" },
] as const;

type SeverityFilter = (typeof SEVERITY_FILTERS)[number]["value"];

/** Minuscule sans accents, pour une recherche tolérante. */
function normalize(value: string): string {
  return value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

function compareFindings(a: Finding, b: Finding): number {
  const bySeverity = severityRank(b.severity) - severityRank(a.severity);
  if (bySeverity !== 0) return bySeverity;
  const dateA = a.created_at ? Date.parse(a.created_at) : Number.NaN;
  const dateB = b.created_at ? Date.parse(b.created_at) : Number.NaN;
  const timeA = Number.isNaN(dateA) ? Number.NEGATIVE_INFINITY : dateA;
  const timeB = Number.isNaN(dateB) ? Number.NEGATIVE_INFINITY : dateB;
  if (timeA !== timeB) return timeB - timeA;
  return b.id - a.id;
}

export default function Findings({
  findings,
  total,
  loading,
  recommendations,
  focusFindingId,
  onOpenRecommendation,
  onUnauthorized,
}: Props) {
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<Finding | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");
  const [ruleFilter, setRuleFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  useEffect(() => {
    if (focusFindingId !== null) {
      setSelectedId(focusFindingId);
      // Le finding ciblé doit rester visible : on remet les filtres à zéro.
      setSeverityFilter("all");
      setRuleFilter("all");
      setQuery("");
    }
  }, [focusFindingId]);

  useEffect(() => {
    if (selectedId === null) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    setDetailError(null);
    setDetail(null);
    api
      .getFinding(selectedId)
      .then((envelope) => {
        if (!cancelled) setDetail(envelope.data);
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (isUnauthorized(cause)) {
          onUnauthorized();
          return;
        }
        setDetailError(messageOf(cause));
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, onUnauthorized]);

  const rules = useMemo(
    () =>
      Array.from(new Set(findings.map((finding) => finding.rule))).sort((a, b) =>
        a.localeCompare(b, "fr"),
      ),
    [findings],
  );

  const severityCounts = useMemo(() => {
    const counts: Record<SeverityFilter, number> = {
      all: findings.length,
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

  const filtered = useMemo(() => {
    const needle = normalize(query.trim());
    return findings
      .filter(
        (finding) =>
          severityFilter === "all" || severityClass(finding.severity) === severityFilter,
      )
      .filter((finding) => ruleFilter === "all" || finding.rule === ruleFilter)
      .filter(
        (finding) =>
          needle === "" ||
          normalize(`${finding.source ?? ""} ${finding.message ?? ""}`).includes(needle),
      )
      .sort(compareFindings);
  }, [findings, severityFilter, ruleFilter, query]);

  const hasActiveFilters =
    severityFilter !== "all" || ruleFilter !== "all" || query.trim() !== "";

  function resetFilters() {
    setSeverityFilter("all");
    setRuleFilter("all");
    setQuery("");
  }

  function handleExport(format: "json" | "csv") {
    if (findings.length === 0) return;
    const stamp = exportTimestamp();
    const countLabel = `${findings.length} finding${findings.length > 1 ? "s" : ""}`;
    try {
      if (format === "json") {
        const filename = `findings-${stamp}.json`;
        downloadTextFile(filename, findingsJson(findings), "application/json;charset=utf-8");
        setExportNotice(`Export JSON téléchargé : ${filename} (${countLabel}).`);
      } else {
        const filename = `findings-${stamp}.csv`;
        downloadTextFile(filename, findingsCsv(findings), "text/csv;charset=utf-8");
        setExportNotice(`Export CSV téléchargé : ${filename} (${countLabel}).`);
      }
    } catch {
      setExportNotice("L'export a échoué : le téléchargement est impossible dans ce navigateur.");
    }
  }

  const linkedRecommendation = recommendations.find(
    (recommendation) => recommendation.finding_id === selectedId,
  );
  const rawDetails = detail?.details === undefined ? null : JSON.stringify(detail.details, null, 2);

  return (
    <div className="view">
      <header className="view-header">
        <div>
          <h1 id="view-title">Findings</h1>
          <p className="muted">
            {total === null
              ? loading
                ? "Chargement…"
                : "Anomalies détectées"
              : `${total} anomalie${total > 1 ? "s" : ""} détectée${total > 1 ? "s" : ""}`}
          </p>
          <p className="hint" role="status" aria-live="polite">
            {exportNotice ?? ""}
          </p>
        </div>
        <div className="view-actions">
          <button
            className="btn btn-secondary"
            type="button"
            onClick={() => handleExport("json")}
            disabled={findings.length === 0}
          >
            <FileJson size={20} strokeWidth={2} aria-hidden="true" />
            Télécharger JSON
          </button>
          <button
            className="btn btn-secondary"
            type="button"
            onClick={() => handleExport("csv")}
            disabled={findings.length === 0}
          >
            <FileSpreadsheet size={20} strokeWidth={2} aria-hidden="true" />
            Télécharger CSV
          </button>
        </div>
      </header>

      <section className="card filters" aria-label="Filtres des findings">
        <div className="field">
          <label htmlFor="finding-search">Recherche</label>
          <div className="input-with-icon">
            <Search size={18} strokeWidth={2} aria-hidden="true" />
            <input
              id="finding-search"
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Source ou message…"
              autoComplete="off"
              spellCheck={false}
            />
          </div>
        </div>
        <div className="field">
          <label htmlFor="finding-rule">Règle</label>
          <select
            id="finding-rule"
            value={ruleFilter}
            onChange={(event) => setRuleFilter(event.target.value)}
          >
            <option value="all">Toutes les règles</option>
            {rules.map((rule) => (
              <option key={rule} value={rule}>
                {rule}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <span className="field-label" id="severity-filter-label">
            Gravité
          </span>
          <div className="chip-row" role="group" aria-labelledby="severity-filter-label">
            {SEVERITY_FILTERS.map(({ value, label }) => (
              <button
                key={value}
                className="filter-chip"
                type="button"
                aria-pressed={severityFilter === value}
                onClick={() => setSeverityFilter(value)}
              >
                {label}
                <span className="chip-count">{severityCounts[value]}</span>
              </button>
            ))}
          </div>
        </div>
      </section>

      <section aria-labelledby="findings-list-title" aria-busy={loading}>
        <h2 id="findings-list-title" className="section-title">
          Liste des findings
        </h2>
        <div className="list-toolbar">
          <p className="muted" role="status" aria-live="polite">
            {filtered.length} résultat{filtered.length > 1 ? "s" : ""} sur {findings.length}
          </p>
          {hasActiveFilters && (
            <button className="btn btn-secondary" type="button" onClick={resetFilters}>
              <X size={18} strokeWidth={2} aria-hidden="true" />
              Réinitialiser les filtres
            </button>
          )}
        </div>
        {loading && findings.length === 0 ? (
          <div className="card skeleton-block" aria-hidden="true">
            <div className="skeleton skeleton-line" />
            <div className="skeleton skeleton-line skeleton-short" />
          </div>
        ) : findings.length === 0 ? (
          <p className="card empty-state">Aucun finding pour le moment.</p>
        ) : filtered.length === 0 ? (
          <div className="card empty-state">
            <p>Aucun résultat avec ces filtres.</p>
            <button className="btn btn-secondary" type="button" onClick={resetFilters}>
              Réinitialiser les filtres
            </button>
          </div>
        ) : (
          <ul className="item-list">
            {filtered.map((finding) => (
              <li key={finding.id}>
                <button
                  type="button"
                  className={`item item-button ${selectedId === finding.id ? "item-selected" : ""}`}
                  onClick={() => setSelectedId(finding.id)}
                  aria-pressed={selectedId === finding.id}
                >
                  <span className="item-main">
                    <span className="wrap item-title">{finding.rule}</span>
                    <span className="wrap muted" title={finding.source ?? undefined}>
                      {finding.source ?? "Source inconnue"}
                      {finding.line !== null ? ` · ligne ${finding.line}` : ""}
                    </span>
                    {finding.message !== null && finding.message !== "" && (
                      <span className="wrap muted small">{finding.message}</span>
                    )}
                  </span>
                  <span className="item-aside">
                    <span className={`badge badge--${severityClass(finding.severity)}`}>
                      {severityLabel(finding.severity)}
                    </span>
                    <span className="muted small">{formatDateTime(finding.created_at)}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {selectedId !== null && (
        <section className="card detail" aria-labelledby="finding-detail-title" aria-busy={detailLoading}>
          <h2 id="finding-detail-title">Détail du finding #{selectedId}</h2>
          {detailLoading ? (
            <div className="skeleton-block" aria-hidden="true">
              <div className="skeleton skeleton-line" />
              <div className="skeleton skeleton-line skeleton-short" />
            </div>
          ) : detailError !== null ? (
            <p className="notice notice-error" role="alert" aria-live="assertive">
              <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
              <span>{detailError}</span>
            </p>
          ) : detail !== null ? (
            <>
              <dl className="detail-grid">
                <div>
                  <dt>Règle</dt>
                  <dd className="wrap">{detail.rule}</dd>
                </div>
                <div>
                  <dt>Gravité</dt>
                  <dd>
                    <span className={`badge badge--${severityClass(detail.severity)}`}>
                      {severityLabel(detail.severity)}
                    </span>
                  </dd>
                </div>
                <div>
                  <dt>Source</dt>
                  <dd className="wrap" title={detail.source ?? undefined}>
                    {detail.source ?? "Non renseignée"}
                    {detail.line !== null ? ` · ligne ${detail.line}` : ""}
                  </dd>
                </div>
                <div>
                  <dt>Projet</dt>
                  <dd>{detail.project_id === null ? "Non associé" : `#${detail.project_id}`}</dd>
                </div>
              </dl>
              {detail.message !== null && detail.message !== "" && (
                <p className="wrap">{detail.message}</p>
              )}
              {detail.snippet !== null && detail.snippet !== "" && (
                <pre className="snippet" tabIndex={0}>
                  {detail.snippet}
                </pre>
              )}
              {rawDetails !== null && (
                <details className="raw-details">
                  <summary>Détails techniques</summary>
                  <pre className="snippet" tabIndex={0}>
                    {rawDetails}
                  </pre>
                </details>
              )}
              {linkedRecommendation !== undefined ? (
                <button
                  className="btn btn-secondary"
                  type="button"
                  onClick={() => onOpenRecommendation(linkedRecommendation.id)}
                >
                  <FileSearch size={20} strokeWidth={2} aria-hidden="true" />
                  Voir la recommandation associée
                  <ArrowRight size={18} strokeWidth={2} aria-hidden="true" />
                </button>
              ) : (
                <p className="hint">
                  <Lightbulb size={16} strokeWidth={2} aria-hidden="true" />
                  Aucune recommandation associée pour le moment.
                </p>
              )}
            </>
          ) : null}
        </section>
      )}
    </div>
  );
}
