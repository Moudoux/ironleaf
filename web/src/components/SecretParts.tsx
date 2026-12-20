// Pieces shared by the screens for creating, managing and viewing secrets.

import { Check, Copy } from "lucide-react";
import { useId, useState } from "react";

import { Segmented } from "@/components/ui/choice";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { type Lifetime, PRESETS, UNITS, type Unit } from "@/lib/lifetime";

/** Copies `text`. Says so if the browser won't, since the text can still be selected. */
export function CopyButton({
  text,
  label = "Copy",
  primary = false,
}: {
  text: string;
  label?: string;
  primary?: boolean;
}) {
  const [state, setState] = useState<"" | "done" | "failed">("");
  const copy = () => {
    // Not there at all on a plain http address.
    const done = navigator.clipboard?.writeText(text) ?? Promise.reject(new Error("no clipboard"));
    done.then(
      () => setState("done"),
      () => setState("failed"),
    );
  };
  return (
    <>
      <Button variant={primary ? "default" : "outline"} size={primary ? "default" : "sm"} onClick={copy}>
        {state === "done" ? <Check /> : <Copy />} {state === "done" ? "Copied" : label}
      </Button>
      {state === "failed" && (
        <span role="alert" className="text-destructive text-xs">
          Copying didn't work. Select it and copy it yourself.
        </span>
      )}
    </>
  );
}

/** A secret's text, exactly as written: nothing in it is rendered or made a link. */
export function SecretText({ text }: { text: string }) {
  return (
    <pre
      tabIndex={0}
      aria-label="The secret"
      className="bg-muted/60 scroll-thin focus-visible:ring-ring/50 relative max-h-[50dvh] overflow-auto rounded-lg border px-3.5 py-3 text-left font-mono text-[13px] leading-relaxed wrap-anywhere whitespace-pre-wrap outline-none focus-visible:ring-[3px]"
    >
      {text}
    </pre>
  );
}

/** The presets shorter than `max`, or a custom time. */
export function LifetimePicker({
  label,
  value,
  onChange,
  max,
  error,
}: {
  label: string;
  value: Lifetime;
  onChange: (l: Lifetime) => void;
  max: number;
  error: string | null;
}) {
  const id = useId();
  const custom = value.preset === "custom";
  return (
    <div className="space-y-2.5">
      <Segmented
        label={label}
        value={value.preset}
        options={[...PRESETS.filter((p) => Number(p.value) <= max), { value: "custom", label: "Custom" }]}
        onChange={(preset) => onChange({ ...value, preset })}
      />
      {custom && (
        <div className="flex items-center gap-2">
          <Input
            type="number"
            inputMode="numeric"
            min={1}
            className="w-24"
            aria-label="How long"
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? id : undefined}
            value={value.amount}
            onChange={(e) => onChange({ ...value, amount: e.target.value })}
          />
          <select
            aria-label="Unit"
            value={value.unit}
            onChange={(e) => onChange({ ...value, unit: e.target.value as Unit })}
            className="border-input dark:bg-input/30 bg-background focus-visible:border-ring focus-visible:ring-ring/50 h-9 rounded-md border px-2.5 text-base shadow-xs outline-none focus-visible:ring-[3px] md:text-sm"
          >
            {Object.keys(UNITS).map((u) => (
              <option key={u}>{u}</option>
            ))}
          </select>
        </div>
      )}
      {custom && error && (
        <p id={id} className="text-destructive text-xs">
          {error}
        </p>
      )}
    </div>
  );
}
