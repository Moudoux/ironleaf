// Radio buttons and checkboxes. Native inputs, each in a label of its own: a label around a group
// of controls would click the first of them.

import { type ReactNode, useId } from "react";

import { cn } from "@/lib/utils";

export interface Option<T extends string> {
  value: T;
  label: string;
  hint?: string;
}

/** One of a few short options, in a row that wraps. */
export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: Option<T>[];
  onChange: (value: T) => void;
}) {
  const name = useId();
  return (
    <div role="radiogroup" aria-label={label} className="flex flex-wrap gap-1.5">
      {options.map((o) => (
        <label
          key={o.value}
          className="border-input hover:bg-accent has-checked:border-brand has-checked:bg-brand-soft has-checked:text-brand has-focus-visible:ring-ring/50 relative inline-flex h-9 pointer-coarse:h-10 items-center rounded-md border px-3 text-sm font-medium whitespace-nowrap transition-colors select-none has-focus-visible:ring-[3px]"
        >
          <input
            type="radio"
            name={name}
            className="sr-only"
            checked={o.value === value}
            onChange={() => onChange(o.value)}
          />
          {o.label}
        </label>
      ))}
    </div>
  );
}

/** One of a few options that need explaining, one under the other. */
export function RadioList<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: T;
  options: Option<T>[];
  onChange: (value: T) => void;
}) {
  const name = useId();
  return (
    <div role="radiogroup" aria-label={label} className="divide-y rounded-lg border">
      {options.map((o) => (
        <label key={o.value} className="flex items-start gap-3 px-3.5 py-2.5 text-sm">
          <input
            type="radio"
            name={name}
            className="accent-brand mt-0.5 size-4 shrink-0"
            checked={o.value === value}
            onChange={() => onChange(o.value)}
          />
          <span className="min-w-0">
            <span className="block font-medium">{o.label}</span>
            {o.hint && <span className="text-muted-foreground block text-[13px]">{o.hint}</span>}
          </span>
        </label>
      ))}
    </div>
  );
}

export function Checkbox({
  checked,
  onChange,
  className,
  children,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  className?: string;
  children: ReactNode;
}) {
  return (
    <label className={cn("flex items-start gap-3 text-sm", className)}>
      <input
        type="checkbox"
        className="accent-brand mt-0.5 size-4 shrink-0"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span className="min-w-0">{children}</span>
    </label>
  );
}
