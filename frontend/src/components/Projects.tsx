import { useMemo, useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  FileJson,
  FolderPlus,
  Lightbulb,
} from "lucide-react";
import {
  api,
  ApiError,
  isUnauthorized,
  messageOf,
  type Finding,
  type Project,
  type Recommendation,
} from "../api";
import { downloadTextFile, findingsJson } from "../findingsExport";
import {
  downloadRecommendations,
  findingCountsByProject,
  findingsForProject,
  projectExportFilename,
  recommendationCountsByProject,
  recommendationsForProject,
} from "../recommendationsExport";

interface Props {
  projects: Project[];
  findings: Finding[];
  recommendations: Recommendation[];
  loading: boolean;
  onChanged: () => void | Promise<void>;
  onUnauthorized: () => void;
}

/** Messages lisibles pour les erreurs d'ajout de projet (400 / 409). */
function projectErrorMessage(cause: unknown): string {
  if (cause instanceof ApiError) {
    if (cause.status === 400) {
      return "Requête invalide : vérifiez le chemin (dossier existant et lisible) et le nom du projet.";
    }
    if (cause.status === 409) {
      return "Ce projet existe déjà : ce chemin ou ce nom est déjà enregistré.";
    }
  }
  return messageOf(cause);
}

export default function Projects({
  projects,
  findings,
  recommendations,
  loading,
  onChanged,
  onUnauthorized,
}: Props) {
  const [path, setPath] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const [copyError, setCopyError] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<{ projectId: number; text: string } | null>(
    null,
  );

  const findingCounts = useMemo(() => findingCountsByProject(findings), [findings]);
  const recommendationCounts = useMemo(
    () => recommendationCountsByProject(recommendations, findings),
    [recommendations, findings],
  );

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmedPath = path.trim();
    if (trimmedPath === "") {
      setError("Indiquez le chemin du projet à ajouter.");
      return;
    }
    setBusy(true);
    setError(null);
    setSuccess(null);
    try {
      await api.createProject(trimmedPath, name);
      setPath("");
      setName("");
      setSuccess("Projet ajouté.");
      await onChanged();
    } catch (cause) {
      if (isUnauthorized(cause)) {
        onUnauthorized();
        return;
      }
      setError(projectErrorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  async function handleCopy(project: Project) {
    setCopyError(null);
    try {
      await navigator.clipboard.writeText(project.path);
      setCopiedId(project.id);
    } catch {
      setCopiedId(null);
      setCopyError("Copie automatique impossible : sélectionnez le chemin pour le copier.");
    }
  }

  function handleExportFindings(project: Project) {
    const projectFindings = findingsForProject(findings, project.id);
    if (projectFindings.length === 0) return;
    const filename = projectExportFilename("findings", project, "json");
    const countLabel = `${projectFindings.length} finding${projectFindings.length > 1 ? "s" : ""}`;
    try {
      downloadTextFile(
        filename,
        findingsJson(projectFindings),
        "application/json;charset=utf-8",
      );
      setExportNotice({
        projectId: project.id,
        text: `Export JSON téléchargé : ${filename} (${countLabel}).`,
      });
    } catch {
      setExportNotice({
        projectId: project.id,
        text: "L'export a échoué : le téléchargement est impossible dans ce navigateur.",
      });
    }
  }

  function handleExportRecommendations(project: Project) {
    const projectRecommendations = recommendationsForProject(
      recommendations,
      findings,
      project.id,
    );
    if (projectRecommendations.length === 0) return;
    const filename = projectExportFilename("recommendations", project, "json");
    const countLabel = `${projectRecommendations.length} recommandation${
      projectRecommendations.length > 1 ? "s" : ""
    }`;
    try {
      downloadRecommendations(projectRecommendations, findings, filename, "json");
      setExportNotice({
        projectId: project.id,
        text: `Export JSON téléchargé : ${filename} (${countLabel}).`,
      });
    } catch {
      setExportNotice({
        projectId: project.id,
        text: "L'export a échoué : le téléchargement est impossible dans ce navigateur.",
      });
    }
  }

  const copyStatus =
    copiedId !== null
      ? "Chemin copié dans le presse-papiers."
      : (copyError ?? "");

  return (
    <div className="view">
      <header className="view-header">
        <div>
          <h1 id="view-title">Projets</h1>
          <p className="muted">Répertoires surveillés par l'analyse.</p>
        </div>
      </header>

      <section className="card" aria-labelledby="add-project-title">
        <h2 id="add-project-title">Ajouter un projet</h2>
        <form onSubmit={handleSubmit} noValidate className="form-grid">
          <div className="field">
            <label htmlFor="project-path">Chemin du dossier</label>
            <input
              id="project-path"
              name="path"
              value={path}
              onChange={(event) => setPath(event.target.value)}
              placeholder="/chemin/du/projet"
              autoComplete="off"
              spellCheck={false}
              aria-describedby="project-path-hint"
              disabled={busy}
              required
            />
            <p id="project-path-hint" className="hint">
              Chemin absolu du dossier à analyser.
            </p>
          </div>
          <div className="field">
            <label htmlFor="project-name">Nom (facultatif)</label>
            <input
              id="project-name"
              name="name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              autoComplete="off"
              disabled={busy}
            />
          </div>
          <button className="btn btn-primary" type="submit" disabled={busy}>
            <FolderPlus size={20} strokeWidth={2} aria-hidden="true" />
            {busy ? "Ajout…" : "Ajouter le projet"}
          </button>
        </form>
        {error !== null && (
          <p className="notice notice-error" role="alert" aria-live="assertive">
            <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
            <span className="wrap">{error}</span>
          </p>
        )}
        {success !== null && (
          <p className="notice notice-success" role="status" aria-live="polite">
            <CheckCircle2 size={18} strokeWidth={2} aria-hidden="true" />
            <span>{success}</span>
          </p>
        )}
      </section>

      <section aria-labelledby="projects-list-title" aria-busy={loading}>
        <h2 id="projects-list-title" className="section-title">
          Projets enregistrés{projects.length > 0 ? ` (${projects.length})` : ""}
        </h2>
        {loading && projects.length === 0 ? (
          <div className="card skeleton-block" aria-hidden="true">
            <div className="skeleton skeleton-line" />
            <div className="skeleton skeleton-line skeleton-short" />
          </div>
        ) : projects.length === 0 ? (
          <p className="card empty-state">Aucun projet enregistré.</p>
        ) : (
          <>
            <ul className="item-list">
              {projects.map((project) => {
                const label = project.name ?? `projet #${project.id}`;
                const findingCount = findingCounts.get(project.id) ?? 0;
                const recommendationCount = recommendationCounts.get(project.id) ?? 0;
                const hintId = `project-export-hint-${project.id}`;
                const disabledReason = [
                  findingCount === 0 ? "Aucun finding à exporter." : null,
                  recommendationCount === 0 ? "Aucune recommandation à exporter." : null,
                ]
                  .filter((reason): reason is string => reason !== null)
                  .join(" ");
                return (
                  <li className="card item" key={project.id}>
                    <div className="item-main">
                      <h3 className="wrap">{project.name ?? `Projet #${project.id}`}</h3>
                      <code className="wrap" title={project.path}>
                        {project.path}
                      </code>
                    </div>
                    <button
                      className="btn btn-secondary"
                      type="button"
                      onClick={() => void handleCopy(project)}
                      aria-label={`Copier le chemin de ${project.name ?? `projet #${project.id}`}`}
                    >
                      {copiedId === project.id ? (
                        <Check size={20} strokeWidth={2} aria-hidden="true" />
                      ) : (
                        <Copy size={20} strokeWidth={2} aria-hidden="true" />
                      )}
                      {copiedId === project.id ? "Copié" : "Copier le chemin"}
                    </button>
                    <div className="project-exports">
                      <div className="view-actions">
                        <button
                          className="btn btn-secondary"
                          type="button"
                          onClick={() => handleExportFindings(project)}
                          disabled={findingCount === 0}
                          aria-label={`Télécharger les findings de ${label} au format JSON`}
                          aria-describedby={findingCount === 0 ? hintId : undefined}
                          title={findingCount === 0 ? "Aucun finding pour ce projet" : undefined}
                        >
                          <FileJson size={20} strokeWidth={2} aria-hidden="true" />
                          Télécharger findings
                        </button>
                        <button
                          className="btn btn-secondary"
                          type="button"
                          onClick={() => handleExportRecommendations(project)}
                          disabled={recommendationCount === 0}
                          aria-label={`Télécharger les recommandations de ${label} au format JSON`}
                          aria-describedby={
                            recommendationCount === 0 ? hintId : undefined
                          }
                          title={
                            recommendationCount === 0
                              ? "Aucune recommandation pour ce projet"
                              : undefined
                          }
                        >
                          <Lightbulb size={20} strokeWidth={2} aria-hidden="true" />
                          Télécharger recommandations
                        </button>
                      </div>
                      <p className="hint" id={hintId}>
                        {findingCount} finding{findingCount > 1 ? "s" : ""} ·{" "}
                        {recommendationCount} recommandation
                        {recommendationCount > 1 ? "s" : ""}
                        {disabledReason !== "" ? ` · ${disabledReason}` : ""}
                      </p>
                      {exportNotice !== null && exportNotice.projectId === project.id && (
                        <p className="hint" role="status" aria-live="polite">
                          {exportNotice.text}
                        </p>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
            <p className="hint" role="status" aria-live="polite">
              {copyStatus}
            </p>
          </>
        )}
      </section>
    </div>
  );
}
