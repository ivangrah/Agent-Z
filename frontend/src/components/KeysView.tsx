import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AlertTriangle, KeyRound, Plus, Trash2 } from "lucide-react";
import {
  api,
  isUnauthorized,
  messageOf,
  type ApiKeyRecord,
  type CreatedApiKey,
} from "../api";
import { formatDateTime } from "../format";
import SecretBox from "./SecretBox";

interface Props {
  onUnauthorized: () => void;
}

export default function KeysView({ onUnauthorized }: Props) {
  const [keys, setKeys] = useState<ApiKeyRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedApiKey | null>(null);
  const [confirmingId, setConfirmingId] = useState<number | null>(null);
  const [revokingId, setRevokingId] = useState<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const { data } = await api.getKeys();
      setKeys(data);
    } catch (cause) {
      if (isUnauthorized(cause)) {
        onUnauthorized();
        return;
      }
      setLoadError(messageOf(cause));
    } finally {
      setLoading(false);
    }
  }, [onUnauthorized]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleCreate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setActionError(null);
    setCreated(null);
    try {
      const trimmed = label.trim();
      const { data } = await api.createKey(trimmed === "" ? undefined : trimmed);
      setCreated(data);
      setLabel("");
      await load();
    } catch (cause) {
      if (isUnauthorized(cause)) {
        onUnauthorized();
        return;
      }
      setActionError(messageOf(cause));
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(id: number) {
    setRevokingId(id);
    setActionError(null);
    try {
      await api.revokeKey(id);
      setConfirmingId(null);
      await load();
    } catch (cause) {
      if (isUnauthorized(cause)) {
        onUnauthorized();
        return;
      }
      setActionError(messageOf(cause));
    } finally {
      setRevokingId(null);
    }
  }

  return (
    <div className="view">
      <header className="view-header">
        <div>
          <h1 id="view-title">Mes clés</h1>
          <p className="muted">Clés API rattachées à votre compte.</p>
        </div>
      </header>

      <section className="card" aria-labelledby="create-key-title">
        <h2 id="create-key-title">Créer une clé</h2>
        <form onSubmit={handleCreate} noValidate className="form-grid">
          <div className="field">
            <label htmlFor="key-label">Libellé (facultatif)</label>
            <input
              id="key-label"
              name="label"
              value={label}
              onChange={(event) => setLabel(event.target.value)}
              placeholder="ex. serveur de build"
              autoComplete="off"
              disabled={busy}
            />
          </div>
          <button className="btn btn-primary" type="submit" disabled={busy}>
            <Plus size={20} strokeWidth={2} aria-hidden="true" />
            {busy ? "Création…" : "Créer la clé"}
          </button>
        </form>
        {actionError !== null && (
          <p className="notice notice-error" role="alert" aria-live="assertive">
            <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
            <span className="wrap">{actionError}</span>
          </p>
        )}
      </section>

      {created !== null && (
        <section className="card" aria-labelledby="new-key-title">
          <h2 id="new-key-title">Nouvelle clé créée</h2>
          {created.label !== null && created.label !== "" && (
            <p className="muted">Libellé : {created.label}</p>
          )}
          <SecretBox
            secret={created.api_key}
            warning="Cette clé ne sera plus affichée. Copiez-la maintenant et conservez-la en lieu sûr."
          />
          <button
            className="btn btn-secondary"
            type="button"
            onClick={() => setCreated(null)}
          >
            J'ai copié la clé
          </button>
        </section>
      )}

      <section aria-labelledby="keys-list-title" aria-busy={loading}>
        <h2 id="keys-list-title" className="section-title">
          Clés enregistrées
        </h2>
        {loading && keys.length === 0 ? (
          <div className="card skeleton-block" aria-hidden="true">
            <div className="skeleton skeleton-line" />
            <div className="skeleton skeleton-line skeleton-short" />
          </div>
        ) : keys.length === 0 ? (
          <p className="card empty-state">Aucune clé enregistrée.</p>
        ) : (
          <ul className="item-list">
            {keys.map((key) => {
              const revoked = key.revoked_at !== null;
              return (
                <li className="card item" key={key.id}>
                  <div className="item-main">
                    <h3 className="wrap">
                      <KeyRound size={18} strokeWidth={2} aria-hidden="true" />{" "}
                      {key.label ?? `Clé #${key.id}`}
                    </h3>
                    <p className="muted small">Créée le {formatDateTime(key.created_at)}</p>
                    {revoked && (
                      <p className="muted small">Révoquée le {formatDateTime(key.revoked_at)}</p>
                    )}
                  </div>
                  <div className="item-aside">
                    <span className={`badge ${revoked ? "badge--medium" : "badge--low"}`}>
                      {revoked ? "Révoquée" : "Active"}
                    </span>
                    {!revoked &&
                      (confirmingId === key.id ? (
                        <div
                          className="confirm-row"
                          role="group"
                          aria-label={`Confirmer la révocation de ${key.label ?? `la clé #${key.id}`}`}
                        >
                          <span className="small">Révoquer cette clé ?</span>
                          <button
                            className="btn btn-danger"
                            type="button"
                            disabled={revokingId === key.id}
                            onClick={() => void handleRevoke(key.id)}
                          >
                            {revokingId === key.id ? "Révocation…" : "Oui, révoquer"}
                          </button>
                          <button
                            className="btn btn-secondary"
                            type="button"
                            disabled={revokingId === key.id}
                            onClick={() => setConfirmingId(null)}
                          >
                            Annuler
                          </button>
                        </div>
                      ) : (
                        <button
                          className="btn btn-secondary"
                          type="button"
                          onClick={() => setConfirmingId(key.id)}
                        >
                          <Trash2 size={20} strokeWidth={2} aria-hidden="true" />
                          Révoquer
                        </button>
                      ))}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
        {loadError !== null && (
          <p className="notice notice-error" role="alert">
            <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
            <span className="wrap">{loadError}</span>
          </p>
        )}
      </section>
    </div>
  );
}
