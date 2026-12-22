import type { ReactNode } from "react";

export type BadgeTone = "info" | "ok" | "warn" | "danger" | "neutral";

const TONES: Record<BadgeTone, string> = {
  info: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  ok: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  warn: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  danger: "bg-red-500/15 text-red-300 border-red-500/30",
  neutral: "bg-slate-700/40 text-slate-300 border-slate-600/40",
};

export function Badge({ tone = "info", children }: { tone?: BadgeTone; children: ReactNode }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${TONES[tone]}`}
    >
      {children}
    </span>
  );
}
