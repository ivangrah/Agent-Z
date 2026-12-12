import type { Finding } from "./api";

/** Ligne exportée : les champs utiles du finding, dans un ordre stable. */
export interface FindingExportRow {
  id: number;
  rule: string;
  project_id: number | null;
  source: string | null;
  line: number | null;
  snippet: string | null;
  message: string | null;
  severity: string;
  details: unknown;
}

export function toExportRows(findings: Finding[]): FindingExportRow[] {
  return findings.map((finding) => ({
    id: finding.id,
    rule: finding.rule,
    project_id: finding.project_id,
    source: finding.source,
    line: finding.line,
    snippet: finding.snippet,
    message: finding.message,
    severity: finding.severity,
    details: finding.details ?? null,
  }));
}

/** JSON : tableau complet des findings, indenté pour rester lisible. */
export function findingsJson(findings: Finding[]): string {
  return JSON.stringify(toExportRows(findings), null, 2);
}

/** Cellule CSV échappée (guillemets doublés, encadrement si nécessaire). */
export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return "";
  const text = typeof value === "string" ? value : String(value);
  // Guillemets, virgules et retours à la ligne imposent d'encadrer la valeur ;
  // les guillemets internes sont doublés (RFC 4180).
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

/** CSV : en-tête fixe, une ligne par finding, BOM UTF-8 pour Excel. */
export function findingsCsv(findings: Finding[]): string {
  const header = ["id", "rule", "severity", "source", "line", "message"];
  const lines = findings.map((finding) =>
    [
      finding.id,
      finding.rule,
      finding.severity,
      finding.source,
      finding.line,
      finding.message,
    ]
      .map(csvCell)
      .join(","),
  );
  return `\uFEFF${[header.join(","), ...lines].join("\r\n")}\r\n`;
}

/** Horodatage local au format YYYY-MM-DD-HHmm pour nommer les fichiers. */
export function exportTimestamp(date = new Date()): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}-${pad(
    date.getHours(),
  )}${pad(date.getMinutes())}`;
}

/** Déclenche un téléchargement côté client (Blob + lien temporaire). */
export function downloadTextFile(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Laisse au navigateur le temps de démarrer le téléchargement avant de libérer l'URL.
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
