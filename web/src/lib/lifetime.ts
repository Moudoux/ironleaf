// How long a secret lives, as it's chosen on screen.

export const UNITS = { minutes: 60, hours: 3600, days: 86400 } as const;
export type Unit = keyof typeof UNITS;
export const PRESETS = [
  { value: "3600", label: "1 hour" },
  { value: "86400", label: "1 day" },
  { value: "604800", label: "7 days" },
  { value: "2592000", label: "30 days" },
];

export interface Lifetime {
  /** A preset's seconds, or `custom`. */
  preset: string;
  amount: string;
  unit: Unit;
}

export const DEFAULT_LIFETIME: Lifetime = { preset: "86400", amount: "3", unit: "days" };

/** In seconds, or null if it isn't a number from `min` to `max`. */
export function lifetimeSeconds(l: Lifetime, min: number, max: number): number | null {
  const s = l.preset === "custom" ? Number(l.amount || NaN) * UNITS[l.unit] : Number(l.preset);
  return Number.isInteger(s) && s >= min && s <= max ? s : null;
}
