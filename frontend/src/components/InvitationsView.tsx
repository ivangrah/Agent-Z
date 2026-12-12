import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AlertTriangle, Ticket, TicketPlus } from "lucide-react";
import {
  api,
  isUnauthorized,
  messageOf,
  type CreatedInvitation,
  type InvitationRecord,
} from "../api";
import { formatDateTime } from "../format";
import SecretBox from "./SecretBox";

interface Props {
  onUnauthorized: () => void;
}

function invitationStatus(invitation: InvitationRecord): { label: string; className: string } {
  if (invitation.used_at !== null) {
    return { label: "Utilisée", className: "badge" };
  }
  if (invitation.expires_at !== null) {
    const expires = new Date(invitation.expires_at);
    if (!Number.isNaN(expires.getTime()) && expires.getTime() < Date.now()) {
      return { label: "Expirée", className: "badge badge--medium" };
    }
  }
  return { label: "Active", className: "badge badge--low" };
}

export default function InvitationsView({ onUnauthorized }: Props) {
  const [invitations, setInvitations] = useState<InvitationRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [expiresInDays, setExpiresInDays] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [created, setCreated] = useState<CreatedInvitation | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const { data } = await api.getInvitations();
      setInvitations(data);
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
    const trimmed = expiresInDays.trim();
    let days: number | undefined;
    if (trimmed !== "") {
      const parsed = Number.parseInt(trimmed, 10);
      if (Number.isNaN(parsed) || parsed < 1) {
        setActionError("La durée de validité doit être un nombre de jours supérieur à 0.");
        return;
      }
      days = parsed;
    }
    setBusy(true);
    setActionError(null);
    setCreated(null);
    try {
      const { data } = await api.createInvitation(days);
      setCreated(data);
      setExpiresInDays("");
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

  return (
    <div className="view">
      <header className="view-header">
        <div>
          <h1 id="view-title">Invitations</h1>
          <p className="muted">Créez des codes d'inscription et suivez leur utilisation.</p>
        </div>
      </header>

      <section className="card" aria-labelledby="create-invitation-title">
        <h2 id="create-invitation-title">Créer une invitation</h2>
        <form onSubmit={handleCreate} noValidate className="form-grid">
          <div className="field">
            <label htmlFor="invitation-days">Validité en jours (facultatif)</label>
            <input
              id="invitation-days"
              name="expires_in_days"
              type="number"
              min={1}
              inputMode="numeric"
              value={expiresInDays}
              onChange={(event) => setExpiresInDays(event.target.value)}
              placeholder="7"
              disabled={busy}
            />
          </div>
          <button className="btn btn-primary" type="submit" disabled={busy}>
            <TicketPlus size={20} strokeWidth={2} aria-hidden="true" />
            {busy ? "Création…" : "Créer l'invitation"}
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
        <section className="card" aria-labelledby="new-invitation-title">
          <h2 id="new-invitation-title">Nouvelle invitation</h2>
          <p className="muted small">Valable jusqu'au {formatDateTime(created.expires_at)}.</p>
          <SecretBox
            secret={created.invitation_code}
            warning="Ce code d'invitation ne sera plus affiché. Copiez-le maintenant et transmettez-le à la personne invitée."
          />
          <button className="btn btn-secondary" type="button" onClick={() => setCreated(null)}>
            J'ai copié le code
          </button>
        </section>
      )}

      <section aria-labelledby="invitations-list-title" aria-busy={loading}>
        <h2 id="invitations-list-title" className="section-title">
          Invitations émises
        </h2>
        {loading && invitations.length === 0 ? (
          <div className="card skeleton-block" aria-hidden="true">
            <div className="skeleton skeleton-line" />
            <div className="skeleton skeleton-line skeleton-short" />
          </div>
        ) : invitations.length === 0 ? (
          <p className="card empty-state">Aucune invitation émise.</p>
        ) : (
          <ul className="item-list">
            {invitations.map((invitation) => {
              const status = invitationStatus(invitation);
              return (
                <li className="card item" key={invitation.id}>
                  <div className="item-main">
                    <h3 className="wrap">
                      <Ticket size={18} strokeWidth={2} aria-hidden="true" /> Invitation #{invitation.id}
                    </h3>
                    <p className="muted small">Créée le {formatDateTime(invitation.created_at)}</p>
                    <p className="muted small">Expire le {formatDateTime(invitation.expires_at)}</p>
                    {invitation.used_at !== null && (
                      <p className="muted small">
                        Utilisée le {formatDateTime(invitation.used_at)}
                        {invitation.used_by !== null ? ` (compte #${invitation.used_by})` : ""}
                      </p>
                    )}
                  </div>
                  <div className="item-aside">
                    <span className={status.className}>{status.label}</span>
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
