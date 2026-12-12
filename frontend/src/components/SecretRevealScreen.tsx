import { KeyRound } from "lucide-react";
import SecretBox from "./SecretBox";

interface Props {
  title: string;
  description: string;
  secret: string;
  warning?: string;
  doneLabel: string;
  onDone: () => void;
}

/** Écran plein-page affiché quand un secret doit être montré une seule fois. */
export default function SecretRevealScreen({
  title,
  description,
  secret,
  warning,
  doneLabel,
  onDone,
}: Props) {
  return (
    <main className="login-page">
      <section className="card login-card" aria-labelledby="secret-title">
        <div className="brand-mark" aria-hidden="true">
          <KeyRound size={32} strokeWidth={2} />
        </div>
        <h1 id="secret-title">{title}</h1>
        <p className="muted">{description}</p>
        <SecretBox secret={secret} warning={warning} />
        <button className="btn btn-primary btn-full" type="button" onClick={onDone}>
          {doneLabel}
        </button>
      </section>
    </main>
  );
}
