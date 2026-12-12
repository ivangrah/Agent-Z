export function formatDateTime(value: string | null | undefined): string {
  if (value === null || value === undefined || value.trim() === "") {
    return "Non renseigné";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "Date invalide";
  }
  return new Intl.DateTimeFormat("fr-FR", {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

export function severityLabel(severity: string): string {
  const labels: Record<string, string> = {
    critical: "Critique",
    high: "Élevée",
    medium: "Moyenne",
    low: "Faible",
    info: "Information",
  };
  return labels[severity.toLowerCase()] ?? severity;
}

export function severityClass(severity: string): string {
  const value = severity.toLowerCase();
  if (value === "critical" || value === "high") return "high";
  if (value === "medium") return "medium";
  if (value === "low" || value === "info") return "low";
  return "default";
}

const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/** Rang de tri : plus grave = plus grand (les gravités inconnues passent en dernier). */
export function severityRank(severity: string): number {
  return SEVERITY_RANK[severity.toLowerCase()] ?? -1;
}

/** Durée lisible en français (« 45 s », « 5 min », « 2 min 30 s »). */
export function formatInterval(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return "non planifié";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const minutes = Math.floor(seconds / 60);
  const rest = Math.round(seconds % 60);
  return rest === 0 ? `${minutes} min` : `${minutes} min ${rest} s`;
}
