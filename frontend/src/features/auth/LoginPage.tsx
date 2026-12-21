import { useState } from "react";
import { useForm } from "react-hook-form";
import { useLocation, useNavigate } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorNote, Field, Input } from "@/components/shared/ui";
import { apiErrorMessage } from "@/lib/api/client";
import { useAuth } from "@/lib/auth/store";

interface LoginForm {
  email: string;
  password: string;
}

interface RegisterForm extends LoginForm {
  full_name: string;
  organization_name: string;
  organization_description: string;
}

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [error, setError] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [busy, setBusy] = useState(false);

  const { login, register: registerUser, completeMfa, mfaChallenge, clearMfa } = useAuth();
  const loginForm = useForm<LoginForm>({ defaultValues: { email: "", password: "" } });
  const registerForm = useForm<RegisterForm>({
    defaultValues: { email: "", password: "", full_name: "", organization_name: "", organization_description: "" },
  });

  const redirectTo = (location.state as { from?: string; idle?: boolean } | null)?.from ?? "/";
  const idleMessage = Boolean((location.state as { idle?: boolean } | null)?.idle);

  const onLogin = loginForm.handleSubmit(async (values) => {
    setError(null);
    setBusy(true);
    try {
      const result = await login(values.email, values.password);
      if (result === "ok") {
        navigate(redirectTo, { replace: true });
      }
    } catch (err) {
      setError(apiErrorMessage(err, "Login failed."));
    } finally {
      setBusy(false);
    }
  });

  const onRegister = registerForm.handleSubmit(async (values) => {
    setError(null);
    setBusy(true);
    try {
      await registerUser({ ...values, organization_description: values.organization_description.trim() || undefined });
      navigate("/", { replace: true });
    } catch (err) {
      setError(apiErrorMessage(err, "Registration failed."));
    } finally {
      setBusy(false);
    }
  });

  const onMfa = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await completeMfa(mfaCode.trim());
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setError(apiErrorMessage(err, "MFA verification failed."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid-texture scanline relative flex min-h-screen items-center justify-center px-4 py-10">
      <div className="relative z-10 w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 inline-flex size-12 items-center justify-center rounded-xl border border-accent/40 bg-accent/10">
            <ShieldCheck className="size-6 text-accent" aria-hidden="true" />
          </div>
          <h1 className="glow-accent font-mono text-2xl font-bold tracking-[0.32em]">BLACKTRACE</h1>
          <p className="mt-2 font-mono text-[10px] uppercase tracking-[0.22em] text-slate-500">
            Vulnerability intelligence · Incident response
          </p>
        </div>

        <Card>
          {mfaChallenge ? (
            <>
              <CardHeader>
                <CardTitle className="text-base">Two-factor verification</CardTitle>
                <CardDescription>Enter the 6-digit code from your authenticator app.</CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={(e) => void onMfa(e)} className="space-y-4">
                  <Field label="Authentication code">
                    <Input
                      value={mfaCode}
                      onChange={(e) => setMfaCode(e.target.value)}
                      inputMode="numeric"
                      autoComplete="one-time-code"
                      placeholder="000000"
                      required
                    />
                  </Field>
                  <ErrorNote message={error} />
                  <div className="flex gap-2">
                    <Button type="submit" disabled={busy} className="flex-1">
                      {busy ? "Verifying..." : "Verify and sign in"}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      onClick={() => {
                        clearMfa();
                        setError(null);
                      }}
                    >
                      Back
                    </Button>
                  </div>
                </form>
              </CardContent>
            </>
          ) : mode === "login" ? (
            <>
              <CardHeader>
                <CardTitle className="text-base">Sign in</CardTitle>
                <CardDescription>Access your organization&apos;s Command Center.</CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={(e) => void onLogin(e)} className="space-y-4">
                  <Field label="Email">
                    <Input type="email" autoComplete="email" placeholder="analyst@company.com" {...loginForm.register("email", { required: true })} />
                  </Field>
                  <Field label="Password">
                    <Input type="password" autoComplete="current-password" placeholder="••••••••••••" {...loginForm.register("password", { required: true })} />
                  </Field>
                  {idleMessage && !error && (
                    <p className="rounded-md border border-border bg-surface-base px-3 py-2 font-mono text-[11px] text-slate-400">You were signed out after inactivity.</p>
                  )}
                  <ErrorNote message={error} />
                  <Button type="submit" disabled={busy} className="w-full">
                    {busy ? "Signing in..." : "Sign in"}
                  </Button>
                </form>
                <p className="mt-4 text-center text-xs text-slate-500">
                  No account?{" "}
                  <button type="button" className="text-accent hover:underline" onClick={() => { setMode("register"); setError(null); }}>
                    Create an organization
                  </button>
                </p>
              </CardContent>
            </>
          ) : (
            <>
              <CardHeader>
                <CardTitle className="text-base">Create your organization</CardTitle>
                <CardDescription>You become the owner of a new isolated tenant. Password: 12+ characters.</CardDescription>
              </CardHeader>
              <CardContent>
                <form onSubmit={(e) => void onRegister(e)} className="space-y-4">
                  <Field label="Full name">
                    <Input autoComplete="name" {...registerForm.register("full_name", { required: true })} />
                  </Field>
                  <Field label="Organization name">
                    <Input {...registerForm.register("organization_name", { required: true })} />
                  </Field>
                  <Field label="Organization description (optional)">
                    <Input placeholder="What will you use BLACKTRACE for?" {...registerForm.register("organization_description")} />
                  </Field>
                  <Field label="Email">
                    <Input type="email" autoComplete="email" {...registerForm.register("email", { required: true })} />
                  </Field>
                  <Field label="Password" hint="Minimum 12 characters.">
                    <Input type="password" autoComplete="new-password" {...registerForm.register("password", { required: true, minLength: 12 })} />
                  </Field>
                  <ErrorNote message={error} />
                  <Button type="submit" disabled={busy} className="w-full">
                    {busy ? "Creating..." : "Create organization"}
                  </Button>
                </form>
                <p className="mt-4 text-center text-xs text-slate-500">
                  Already registered?{" "}
                  <button type="button" className="text-accent hover:underline" onClick={() => { setMode("login"); setError(null); }}>
                    Sign in
                  </button>
                </p>
              </CardContent>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
