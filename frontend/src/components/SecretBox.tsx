import { useState } from "react";
import { AlertTriangle, Check, Copy } from "lucide-react";

interface Props {
  secret: string;
  warning?: string;
}

/**
 * Affiche un secret une seule fois (clé API, code d'invitation) avec un bouton
 * de copie. Le secret n'est jamais stocké : il vit uniquement dans l'état React
 * de l'écran appelant.
 */
export default function SecretBox({ secret, warning }: Props) {
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);

  async function handleCopy() {
    setCopyError(null);
    try {
      await navigator.clipboard.writeText(secret);
      setCopied(true);
    } catch {
      setCopied(false);
      setCopyError("Copie automatique impossible : sélectionnez la valeur ci-dessus pour la copier.");
    }
  }

  return (
    <div className="secret-block">
      <p className="notice notice-warning" role="alert">
        <AlertTriangle size={18} strokeWidth={2} aria-hidden="true" />
        <span>{warning ?? "Cette valeur ne sera plus affichée. Copiez-la maintenant."}</span>
      </p>
      <code className="secret-value wrap">{secret}</code>
      <div className="secret-actions">
        <button className="btn btn-secondary" type="button" onClick={() => void handleCopy()}>
          {copied ? (
            <Check size={20} strokeWidth={2} aria-hidden="true" />
          ) : (
            <Copy size={20} strokeWidth={2} aria-hidden="true" />
          )}
          {copied ? "Copiée" : "Copier"}
        </button>
        <p className="hint" role="status" aria-live="polite">
          {copied ? "Valeur copiée dans le presse-papiers." : (copyError ?? "")}
        </p>
      </div>
    </div>
  );
}
