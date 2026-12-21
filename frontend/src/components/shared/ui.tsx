import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from "react";
import { forwardRef } from "react";
import { Loader2, X } from "lucide-react";
import { cn } from "@/lib/utils";

export const inputClass =
  "h-9 w-full rounded-md border border-border bg-surface-base px-3 text-sm text-slate-200 placeholder:text-slate-600 focus:border-accent/60 focus:outline-none focus:ring-1 focus:ring-accent/40 disabled:opacity-50";

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(({ className, ...props }, ref) => (
  <input ref={ref} className={cn(inputClass, className)} {...props} />
));
Input.displayName = "Input";

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(({ className, ...props }, ref) => (
  <select ref={ref} className={cn(inputClass, "appearance-none pr-8", className)} {...props} />
));
Select.displayName = "Select";

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  ({ className, ...props }, ref) => (
    <textarea ref={ref} className={cn(inputClass, "h-auto min-h-[84px] py-2", className)} {...props} />
  ),
);
Textarea.displayName = "Textarea";

export function Field({ label, hint, children, className }: { label: string; hint?: string; children: ReactNode; className?: string }) {
  return (
    <label className={cn("block space-y-1.5", className)}>
      <span className="font-mono text-[10px] uppercase tracking-[0.16em] text-slate-500">{label}</span>
      {children}
      {hint && <span className="block text-[11px] text-slate-500">{hint}</span>}
    </label>
  );
}

export function Modal({
  open,
  onClose,
  title,
  children,
  width = "max-w-lg",
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  children: ReactNode;
  width?: string;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/70 p-4 backdrop-blur-sm sm:items-center" role="dialog" aria-modal="true" aria-label={title}>
      <div className={cn("w-full rounded-lg border border-border bg-surface-raised shadow-2xl", width)}>
        <header className="flex items-center justify-between border-b border-border px-4 py-3">
          <h2 className="font-mono text-xs font-semibold uppercase tracking-[0.18em] text-slate-200">{title}</h2>
          <button type="button" onClick={onClose} className="rounded p-1 text-slate-400 hover:bg-surface-overlay hover:text-white" aria-label="Close dialog">
            <X className="size-4" />
          </button>
        </header>
        <div className="max-h-[75vh] overflow-y-auto p-4">{children}</div>
      </div>
    </div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn("size-4 animate-spin text-accent", className)} aria-hidden="true" />;
}

export function LoadingBlock({ label = "Loading recorded data..." }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-8 font-mono text-xs text-slate-500">
      <Spinner /> {label}
    </div>
  );
}

export function ErrorNote({ message }: { message: string | null | undefined }) {
  if (!message) return null;
  return (
    <div role="alert" className="rounded-md border border-severity-critical/40 bg-severity-critical/10 px-3 py-2 text-xs text-severity-critical">
      {message}
    </div>
  );
}

export function EmptyState({ title, body }: { title: string; body?: string }) {
  return (
    <div className="rounded-md border border-dashed border-border px-4 py-8 text-center">
      <p className="font-mono text-xs uppercase tracking-[0.16em] text-slate-400">{title}</p>
      {body && <p className="mx-auto mt-2 max-w-md text-xs text-slate-500">{body}</p>}
    </div>
  );
}

export function Pagination({
  page,
  pages,
  total,
  onPage,
}: {
  page: number;
  pages: number;
  total: number;
  onPage: (page: number) => void;
}) {
  if (pages <= 1) return <p className="font-mono text-[11px] text-slate-600">{total} records</p>;
  return (
    <div className="flex items-center gap-3 font-mono text-[11px] text-slate-500">
      <button
        type="button"
        disabled={page <= 1}
        onClick={() => onPage(page - 1)}
        className="rounded border border-border px-2 py-1 hover:bg-surface-overlay disabled:opacity-40"
      >
        PREV
      </button>
      <span>
        PAGE {page}/{pages} · {total} TOTAL
      </span>
      <button
        type="button"
        disabled={page >= pages}
        onClick={() => onPage(page + 1)}
        className="rounded border border-border px-2 py-1 hover:bg-surface-overlay disabled:opacity-40"
      >
        NEXT
      </button>
    </div>
  );
}

export function ActionButton({
  children,
  className,
  variant = "outline",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "outline" | "primary" | "danger" | "ghost" }) {
  const styles: Record<string, string> = {
    primary: "bg-accent text-surface-base hover:bg-accent/85",
    outline: "border border-border bg-transparent text-slate-200 hover:bg-surface-overlay",
    danger: "bg-severity-critical text-white hover:bg-severity-critical/85",
    ghost: "text-slate-300 hover:bg-surface-overlay",
  };
  return (
    <button
      type="button"
      className={cn(
        "inline-flex h-8 items-center justify-center gap-1.5 rounded-md px-3 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
        styles[variant],
        className,
      )}
      {...props}
    >
      {children}
    </button>
  );
}
