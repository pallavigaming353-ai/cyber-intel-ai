import type { ReactNode } from "react";

type Variant = "info" | "ok" | "warn" | "danger";

const STYLES: Record<Variant, string> = {
  info: "border-intel-glow/40 bg-intel-glow/10 text-sky-200",
  ok: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200",
  warn: "border-amber-500/40 bg-amber-500/10 text-amber-200",
  danger: "border-red-500/40 bg-red-500/10 text-red-200",
};

export function AlertBanner({
  variant = "info",
  title,
  children,
}: {
  variant?: Variant;
  title?: string;
  children: ReactNode;
}) {
  return (
    <div
      role={variant === "danger" ? "alert" : "status"}
      className={`rounded-lg border px-4 py-3 text-sm ${STYLES[variant]}`}
    >
      {title && <p className="mb-1 font-semibold">{title}</p>}
      <div>{children}</div>
    </div>
  );
}
