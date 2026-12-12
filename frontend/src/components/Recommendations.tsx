import { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRight,
  ChevronDown,
  ChevronRight,
  FileJson,
  FileSpreadsheet,
  Lightbulb,
} from "lucide-react";
import type { Finding, Recommendation } from "../api";
import { severityClass, severityLabel, severityRank } from "../format";
import {
  downloadRecommendations,
  globalExportFilename,
  type ExportFormat,
} from "../recommendationsExport";

interface Props {
  recommendations: Recommendation[];
  findings: Finding[];
  loading: boolean;
  focusId: number | null;
  onOpenFinding: (id: number) => void;
}

export default function Recommendations({
  recommendations,
  findings,
  loading,
  focusId,
  onOpenFinding,
}: Props) {
  const findingsById = useMemo(
    () => new Map(findings.map((finding) => [finding.id, finding])),
    [findings],
  );

  const groups = useMemo(() => {
    const byFinding = new Map<number, Recommendation[]>();
    for (const recommendation of recommendations) {
      const list = byFinding.get(recommendation.finding_id) ?? [];
      list.push(recommendation);
      byFinding.set(recommendation.finding_id, list);
    }
    return Array.from(byFinding.entries())
      .map(([findingId, items]) => ({
        findingId,
        finding: findingsById.get(findingId),
        items,
      }))
      .sort((a, b) => {
        const bySeverity =
          severityRank(b.finding?.severity ?? "") - severityRank(a.finding?.severity ?? "");
        return bySeverity !== 0 ? bySeverity : a.findingId - b.findingId;
      });
  }, [recommendations, findingsById]);

  // Groupes dépliés par défaut ; on ne stocke que ceux que l'utilisateur replie.
  const [collapsed, setCollapsed] = useState<Set<number>>(new Set());
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const scrolledFor = useRef<number | null>(null);

  function handleExport(format: ExportFormat) {
    if (recommendations.length === 0) return;
    const filename = globalExportFilename("recommendations", format);
    const countLabel = `${recommendations.length} recommandation${
      recommendations.length > 1 ? "s" : ""
    }`;
    try {
      downloadRecommendations(recommendations, findings, filename, format);
      setExportNotice(`Export ${format.toUpperCase()} téléchargé : ${filename} (${countLabel}).`);
    } catch {
      setExportNotice(
        "L'export a échoué : le téléchargement est impossible dans ce navigateur.",
      );
    }
  }

  function toggleGroup(findingId: number) {
    setCollapsed((previous) => {
      const next = new Set(previous);
      if (next.has(findingId)) next.delete(findingId);
      else next.add(findingId);
      return next;
    });
  }

  useEffect(() => {
    if (focusId === null || scrolledFor.current === focusId) return;
    const recommendation = recommendations.find((item) => item.id === focusId);
    if (recommendation === undefined) return;
    const groupId = recommendation.finding_id;
    if (collapsed.has(groupId)) {
      setCollapsed((previous) => {
        const next = new Set(previous);
        next.delete(groupId);
        return next;
      });
      return;
    }
    const element = document.getElementById(`recommandation-${focusId}`);
    if (element !== null) {
      element.scrollIntoView({ block: "center" });
      element.focus();
      scrolledFor.current = focusId;
    }
  }, [focusId, collapsed, recommendations]);

  return (
    <div className="view">
      <header className="view-header">
        <div>
          <h1 id="view-title">Recommandations</h1>
          <p className="muted">
            {recommendations.length} recommandation{recommendations.length > 1 ? "s" : ""} sur{" "}
            {groups.length} finding{groups.length > 1 ? "s" : ""} · actions proposées à partir des
            anomalies détectées.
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
            disabled={recommendations.length === 0}
          >
            <FileJson size={20} strokeWidth={2} aria-hidden="true" />
            Télécharger tout (JSON)
          </button>
          <button
            className="btn btn-secondary"
            type="button"
            onClick={() => handleExport("csv")}
            disabled={recommendations.length === 0}
          >
            <FileSpreadsheet size={20} strokeWidth={2} aria-hidden="true" />
            Télécharger tout (CSV)
          </button>
        </div>
      </header>

      <section aria-labelledby="recommendations-list-title" aria-busy={loading}>
        <h2 id="recommendations-list-title" className="section-title">
          Liste des recommandations
        </h2>
        {loading && recommendations.length === 0 ? (
          <div className="card skeleton-block" aria-hidden="true">
            <div className="skeleton skeleton-line" />
            <div className="skeleton skeleton-line skeleton-short" />
          </div>
        ) : recommendations.length === 0 ? (
          <p className="card empty-state">Aucune recommandation pour le moment.</p>
        ) : (
          <ul className="item-list">
            {groups.map((group) => {
              const expanded = !collapsed.has(group.findingId);
              const headerId = `rec-group-header-${group.findingId}`;
              const bodyId = `rec-group-${group.findingId}`;
              return (
                <li key={group.findingId} className="card accordion">
                  <button
                    className="accordion-header"
                    id={headerId}
                    type="button"
                    aria-expanded={expanded}
                    aria-controls={bodyId}
                    onClick={() => toggleGroup(group.findingId)}
                  >
                    <span className="accordion-heading">
                      {expanded ? (
                        <ChevronDown size={20} strokeWidth={2} aria-hidden="true" />
                      ) : (
                        <ChevronRight size={20} strokeWidth={2} aria-hidden="true" />
                      )}
                      <span className="wrap">
                        <span className="item-title">
                          {group.finding?.rule ?? `Finding #${group.findingId}`}
                        </span>
                        <span className="muted small">
                          Finding #{group.findingId} · {group.items.length} recommandation
                          {group.items.length > 1 ? "s" : ""}
                        </span>
                      </span>
                    </span>
                    {group.finding !== undefined && (
                      <span className={`badge badge--${severityClass(group.finding.severity)}`}>
                        {severityLabel(group.finding.severity)}
                      </span>
                    )}
                  </button>
                  <div
                    className="accordion-body"
                    id={bodyId}
                    role="region"
                    aria-labelledby={headerId}
                    hidden={!expanded}
                  >
                    <ul className="recommendation-list">
                      {group.items.map((recommendation) => (
                        <li
                          className="recommendation-entry"
                          id={`recommandation-${recommendation.id}`}
                          key={recommendation.id}
                          tabIndex={-1}
                        >
                          <div className="item-main">
                            <p className="item-title recommendation-title">
                              <Lightbulb size={18} strokeWidth={2} aria-hidden="true" />
                              Recommandation #{recommendation.id}
                            </p>
                            <p className="wrap">{recommendation.content}</p>
                          </div>
                          {group.finding !== undefined ? (
                            <button
                              className="btn btn-secondary"
                              type="button"
                              onClick={() => onOpenFinding(group.findingId)}
                            >
                              Voir le finding #{group.findingId}
                              <ArrowRight size={18} strokeWidth={2} aria-hidden="true" />
                            </button>
                          ) : (
                            <p className="muted small">Finding associé indisponible.</p>
                          )}
                        </li>
                      ))}
                    </ul>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
