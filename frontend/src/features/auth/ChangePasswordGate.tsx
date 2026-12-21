import { useState } from "react";
import { KeyRound, ShieldAlert } from "lucide-react";
import { apiClient, apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";
import { ActionButton, ErrorNote, Field, Input } from "@/components/shared/ui";

export function ChangePasswordForm({ onDone, submitLabel = "Change password" }: { onDone: () => void; submitLabel?: string }) {
  const refreshMe = useAuth((state) => state.refreshMe);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    if (next.length < 12) { setError("New password must be at least 12 characters long."); return; }
    if (next !== confirm) { setError("New password and confirmation do not match."); return; }
    setBusy(true);
    try {
      await apiClient.post("/auth/change-password", { current_password: current, new_password: next });
      await refreshMe();
      onDone();
    } catch (err) {
      setError(apiErrorMessage(err, "Could not change the password."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-3">
      <Field label="Current password">
        <Input type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} required />
      </Field>
      <Field label="New password" hint="Minimum 12 characters. Do not reuse common or breached passwords.">
        <Input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} minLength={12} required />
      </Field>
      <Field label="Confirm new password">
        <Input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} minLength={12} required />
      </Field>
      <ErrorNote message={error} />
      <ActionButton type="submit" variant="primary" disabled={busy} className="w-full">
        <KeyRound className="size-3.5" /> {busy ? "Saving..." : submitLabel}
      </ActionButton>
    </form>
  );
}

export function ChangePasswordGate() {
  const user = useAuth((state) => state.user);
  const [done, setDone] = useState(false);
  return (
    <div className="grid-texture scanline flex min-h-screen items-center justify-center px-4 py-10">
      <div className="relative z-10 w-full max-w-md rounded-lg border border-border bg-surface-raised p-6">
        <div className="mb-4 flex items-center gap-2">
          <ShieldAlert className="size-5 text-severity-medium" />
          <h1 className="font-mono text-sm font-semibold uppercase tracking-[0.18em] text-slate-100">Password change required</h1>
        </div>
        <p className="text-xs leading-relaxed text-slate-400">
          Hello {user?.full_name}. This account uses a temporary bootstrap password. Change it now before you continue to the platform.
        </p>
        {done ? (
          <div className="mt-4 rounded-md border border-accent/40 bg-accent/10 px-3 py-2 font-mono text-[11px] text-accent">Password updated. Loading your workspace...</div>
        ) : (
          <div className="mt-4">
            <ChangePasswordForm onDone={() => setDone(true)} />
          </div>
        )}
        <div className="mt-4 flex justify-end">
          <button type="button" className="font-mono text-[10px] text-slate-500 hover:text-slate-200" onClick={() => void useAuth.getState().logout()}>
            Sign out
          </button>
        </div>
      </div>
    </div>
  );
}
