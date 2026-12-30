import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export const cn = (...inputs: ClassValue[]) => twMerge(clsx(inputs));

export const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

const relative = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

const plural = (n: number, unit: string, units = `${unit}s`) => `${n} ${n === 1 ? unit : units}`;

/** "3 views" */
export const count = plural;

/** "34 MB", in units of 1024 like the server's limits. */
export function fileSize(bytes: number): string {
  if (bytes < 1024) return plural(bytes, "byte");
  let n = bytes / 1024;
  let unit = "KB";
  for (const next of ["MB", "GB"]) {
    // What would round to 1024 is one of the next.
    if (n < 1023.5) break;
    n /= 1024;
    unit = next;
  }
  return `${n < 10 ? Math.round(n * 10) / 10 : Math.round(n)} ${unit}`;
}

/** "5 minutes", "23 hours", "12 days": rounded down, so it never promises too much. */
export function duration(seconds: number): string {
  if (seconds < 60) return "less than a minute";
  if (seconds < 3600) return plural(Math.floor(seconds / 60), "minute");
  if (seconds < 2 * 86400) return plural(Math.floor(seconds / 3600), "hour");
  return plural(Math.floor(seconds / 86400), "day");
}

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
export const when = (unix: number) => dateTime.format(unix * 1000);

const timeOnly = new Intl.DateTimeFormat(undefined, { timeStyle: "short" });
/** Only the time of day. */
export const atTime = (unix: number) => timeOnly.format(unix * 1000);

/** "5 minutes ago", from Unix seconds. */
export function ago(unix: number, now = Date.now()): string {
  const s = Math.round(unix - now / 1000);
  const abs = Math.abs(s);
  if (abs < 45) return "just now";
  // Not "60 minutes ago" or "24 hours ago".
  if (abs < 3570) return relative.format(Math.round(s / 60), "minute");
  if (abs < 84_600) return relative.format(Math.round(s / 3600), "hour");
  return relative.format(Math.round(s / 86400), "day");
}
