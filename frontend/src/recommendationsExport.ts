import type { Finding, Project, Recommendation } from "./api";
import { csvCell, downloadTextFile, exportTimestamp } from "./findingsExport";

/**
 * Helpers purs d'export des recommandations, côté client uniquement :
 * aucune requête supplémentaire, tout est calculé depuis les données déjà
 * chargées (recommandations + findings pour la jointure finding_id).
 */

/** Ligne exportée : recommandation enrichie des champs du finding associé. */
export interface RecommendationExportRow {
  id: number;
  finding_id: number;
  rule: string | null;
  severity: string | null;
  source: string | null;
  line: number | null;
  content: string;
}

export type ExportFormat = "json" | "csv";
export type ExportKind = "findings" | "recommendations";

export const RECOMMENDATIONS_JSON_MIME = "application/json;charset=utf-8";
export const RECOMMENDATIONS_CSV_MIME = "text/csv;charset=utf-8";

/** Une ligne par recommandation, avec le finding associé quand il est chargé. */
export function toRecommendationRows(
  recommendations: Recommendation[],
  findings: Finding[],
): RecommendationExportRow[] {
  const findingsById = new Map(findings.map((finding) => [finding.id, finding]));
  return recommendations.map((recommendation) => {
    const finding = findingsById.get(recommendation.finding_id);
    return {
      id: recommendation.id,
      finding_id: recommendation.finding_id,
      rule: finding?.rule ?? null,
      severity: finding?.severity ?? null,
      source: finding?.source ?? null,
      line: finding?.line ?? null,
      content: recommendation.content,
    };
  });
}

/** JSON : tableau complet des recommandations, indenté pour rester lisible. */
export function recommendationsJson(
  recommendations: Recommendation[],
  findings: Finding[],
): string {
  return JSON.stringify(toRecommendationRows(recommendations, findings), null, 2);
}

/** CSV : en-tête fixe, une ligne par recommandation, BOM UTF-8 et CRLF pour Excel. */
export function recommendationsCsv(
  recommendations: Recommendation[],
  findings: Finding[],
): string {
  const header = ["id", "finding_id", "rule", "severity", "source", "line", "content"];
  const lines = toRecommendationRows(recommendations, findings).map((row) =>
    [row.id, row.finding_id, row.rule, row.severity, row.source, row.line, row.content]
      .map(csvCell)
      .join(","),
  );
  return `\uFEFF${[header.join(","), ...lines].join("\r\n")}\r\n`;
}

/** Contenu d'export selon le format demandé. */
export function recommendationsExportContent(
  recommendations: Recommendation[],
  findings: Finding[],
  format: ExportFormat,
): string {
  return format === "csv"
    ? recommendationsCsv(recommendations, findings)
    : recommendationsJson(recommendations, findings);
}

/** Déclenche le téléchargement d'un export de recommandations. */
export function downloadRecommendations(
  recommendations: Recommendation[],
  findings: Finding[],
  filename: string,
  format: ExportFormat,
): void {
  downloadTextFile(
    filename,
    recommendationsExportContent(recommendations, findings, format),
    format === "csv" ? RECOMMENDATIONS_CSV_MIME : RECOMMENDATIONS_JSON_MIME,
  );
}

/** Findings rattachés à un projet (les findings sans projet sont exclus). */
export function findingsForProject(findings: Finding[], projectId: number): Finding[] {
  return findings.filter((finding) => finding.project_id === projectId);
}

/**
 * Recommandations d'un projet : celles dont le finding associé appartient
 * au projet (jointure finding_id → finding.project_id).
 */
export function recommendationsForProject(
  recommendations: Recommendation[],
  findings: Finding[],
  projectId: number,
): Recommendation[] {
  const findingIds = new Set(
    findingsForProject(findings, projectId).map((finding) => finding.id),
  );
  return recommendations.filter((recommendation) => findingIds.has(recommendation.finding_id));
}

/** Nombre de findings par projet, pour activer/désactiver les boutons d'export. */
export function findingCountsByProject(findings: Finding[]): Map<number, number> {
  const counts = new Map<number, number>();
  for (const finding of findings) {
    if (finding.project_id === null) continue;
    counts.set(finding.project_id, (counts.get(finding.project_id) ?? 0) + 1);
  }
  return counts;
}

/** Nombre de recommandations par projet (même jointure que l'export). */
export function recommendationCountsByProject(
  recommendations: Recommendation[],
  findings: Finding[],
): Map<number, number> {
  const projectOfFinding = new Map(findings.map((finding) => [finding.id, finding.project_id]));
  const counts = new Map<number, number>();
  for (const recommendation of recommendations) {
    const projectId = projectOfFinding.get(recommendation.finding_id);
    if (projectId === undefined || projectId === null) continue;
    counts.set(projectId, (counts.get(projectId) ?? 0) + 1);
  }
  return counts;
}

/** Minuscule sans accents ni ponctuation, pour un nom de fichier sûr. */
export function slugify(value: string, maxLength = 48): string {
  const slug = value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (slug.length <= maxLength) return slug;
  return slug.slice(0, maxLength).replace(/-+$/g, "");
}

function basename(path: string): string {
  const parts = path.split(/[\\/]/).filter((part) => part.trim() !== "");
  return parts.length > 0 ? parts[parts.length - 1] : "";
}

/** Slug du projet : nom, sinon dernier segment du chemin, sinon identifiant. */
export function projectSlug(project: Project): string {
  const source = project.name?.trim() || basename(project.path);
  const slug = slugify(source);
  return slug === "" ? `projet-${project.id}` : slug;
}

/** Nom de fichier horodaté par projet, ex. findings-mon-app-2026-12-12-1015.json. */
export function projectExportFilename(
  kind: ExportKind,
  project: Project,
  format: ExportFormat,
  date = new Date(),
): string {
  return `${kind}-${projectSlug(project)}-${exportTimestamp(date)}.${format}`;
}

/** Nom de fichier horodaté pour un export global, ex. recommendations-2026-12-12-1015.json. */
export function globalExportFilename(
  kind: ExportKind,
  format: ExportFormat,
  date = new Date(),
): string {
  return `${kind}-${exportTimestamp(date)}.${format}`;
}
