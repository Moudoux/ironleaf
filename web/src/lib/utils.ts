import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));

export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

const relative = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

const plural = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;

/** "3 views" */
export const count = plural;

/** "5 minutes", "23 hours", "12 days": rounded down, so it never promises too much. */
export function duration(seconds: number): string {
  if (seconds < 60) return "less than a minute";
  if (seconds < 3600) return plural(Math.floor(seconds / 60), "minute");
  if (seconds < 2 * 86400) return plural(Math.floor(seconds / 3600), "hour");
  return plural(Math.floor(seconds / 86400), "day");
}

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
export const when = (unix: number) => dateTime.format(unix * 1000);

/** "5 minutes ago", from Unix seconds. */
export function ago(unix: number, now = Date.now()): string {
  const s = Math.round(unix - now / 1000);
  const abs = Math.abs(s);
  if (abs < 45) return "just now";
  if (abs < 3600) return relative.format(Math.round(s / 60), "minute");
  if (abs < 86400) return relative.format(Math.round(s / 3600), "hour");
  return relative.format(Math.round(s / 86400), "day");
}
