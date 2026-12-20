import { Dices, Link2 } from "lucide-react";
import { type FormEvent, type ReactNode, useId } from "react";
import { useLocation } from "wouter";

import { ErrorNote } from "@/components/Frame";
import { LifetimePicker } from "@/components/SecretParts";
import { Button } from "@/components/ui/button";
import { Checkbox, RadioList } from "@/components/ui/choice";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { type Draft, EMPTY_DRAFT } from "@/lib/draft";
import { lifetimeSeconds } from "@/lib/lifetime";
import { personName, useCreateSecret, usePeople } from "@/lib/secrets";
import type { Access } from "@/lib/types";

const MAX_TEXT = 1024 * 1024;
const MIN_LIFETIME = 5 * 60;
const MAX_LIFETIME = 30 * 86400;
const MIN_PASSWORD = 8;

/** 20 letters and digits without look-alikes: about 98 bits. */
function randomPassword(): string {
  const chars = "abcdefghjkmnpqrstuvwxyz23456789";
  let out = "";
  while (out.length < 20) {
    const [b] = crypto.getRandomValues(new Uint8Array(1));
    // The bytes past the last whole run of characters would favour the first ones.
    if (b < 256 - (256 % chars.length)) out += chars[b % chars.length];
  }
  return out;
}

function Group({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="space-y-2.5">
      <div>
        <h2 id={id} className="text-sm font-medium">
          {title}
        </h2>
        {hint && <p className="text-muted-foreground text-[13px]">{hint}</p>}
      </div>
      {children}
    </section>
  );
}

/** `draft` is held by the app, so a vault that locks meanwhile doesn't lose what was typed. */
export function Create({ draft: d, onChange }: { draft: Draft; onChange: (d: Draft) => void }) {
  const [, navigate] = useLocation();
  const create = useCreateSecret((id) => {
    onChange(EMPTY_DRAFT);
    navigate(`/secrets/${id}`, { replace: true });
  });
  const id = useId();
  const set = (change: Partial<Draft>) => onChange({ ...d, ...change });

  const tooLong = new Blob([d.text]).size > MAX_TEXT;
  const lifetime = lifetimeSeconds(d.lifetime, MIN_LIFETIME, MAX_LIFETIME);
  const limit = Number(d.limit || NaN);
  const badLimit = d.limited && !(Number.isInteger(limit) && limit >= 1 && limit <= 1000);
  const shortPassword = d.protect && [...d.password].length < MIN_PASSWORD;
  const nobody = d.access === "chosen" && d.viewers.length === 0;
  const ready = d.text.trim() && !tooLong && lifetime !== null && !badLimit && !shortPassword && !nobody;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!ready || create.isPending) return;
    create.mutate({
      text: d.text,
      label: d.label.trim() || undefined,
      lifetime,
      access: d.access,
      viewers: d.access === "chosen" ? d.viewers : undefined,
      view_limit: d.limited ? limit : undefined,
      password: d.protect ? d.password : undefined,
    });
  };

  return (
    <form className="space-y-8" onSubmit={submit}>
      <h1 className="text-xl font-semibold tracking-tight">New secret</h1>
      <div className="space-y-4">
        <div className="space-y-1.5">
          <label htmlFor={`${id}-text`} className="block text-sm font-medium">
            Secret
          </label>
          <Textarea
            id={`${id}-text`}
            rows={6}
            className="min-h-32 font-mono"
            autoComplete="off"
            spellCheck={false}
            value={d.text}
            onChange={(e) => set({ text: e.target.value })}
            aria-invalid={tooLong || undefined}
            aria-describedby={tooLong ? `${id}-long` : undefined}
            autoFocus
          />
          {tooLong && (
            <p id={`${id}-long`} className="text-destructive text-xs">
              That's too long: the most is 1 MB.
            </p>
          )}
        </div>
        <div className="space-y-1.5">
          <label htmlFor={`${id}-label`} className="block text-sm font-medium">
            Label <span className="text-muted-foreground font-normal">(optional)</span>
          </label>
          <Input
            id={`${id}-label`}
            maxLength={100}
            autoComplete="off"
            value={d.label}
            onChange={(e) => set({ label: e.target.value })}
            aria-describedby={`${id}-label-hint`}
          />
          <p id={`${id}-label-hint`} className="text-muted-foreground text-xs">
            So you can find it in your list. Nobody else sees it.
          </p>
        </div>
      </div>

      <Group title="Destroy it after">
        <LifetimePicker
          label="Destroy it after"
          value={d.lifetime}
          onChange={(l) => set({ lifetime: l })}
          max={MAX_LIFETIME}
          error={lifetime === null ? "Choose from 5 minutes to 30 days." : null}
        />
      </Group>

      <Group title="Who can view it">
        <RadioList<Access>
          label="Who can view it"
          value={d.access}
          onChange={(access) => set({ access })}
          options={[
            { value: "link", label: "Anyone with the link" },
            { value: "users", label: "Anyone signed in", hint: "With the link and an account here." },
            { value: "chosen", label: "Chosen people", hint: "With the link, signed in as one of them." },
          ]}
        />
        {d.access === "chosen" && <PeoplePicker chosen={d.viewers} onChange={(viewers) => set({ viewers })} />}
      </Group>

      <Group title="More protection">
        <div className="space-y-4">
          <div className="space-y-2.5">
            <Checkbox checked={d.limited} onChange={(limited) => set({ limited })}>
              <span className="block font-medium">Limit how often it can be viewed</span>
              <span className="text-muted-foreground block text-[13px]">The last view destroys it.</span>
            </Checkbox>
            {d.limited && (
              <div className="space-y-1.5 pl-7">
                <div className="flex items-center gap-2 text-sm">
                  <Input
                    type="number"
                    inputMode="numeric"
                    min={1}
                    max={1000}
                    className="w-24"
                    aria-label="Views allowed"
                    aria-invalid={badLimit || undefined}
                    aria-describedby={badLimit ? `${id}-limit` : undefined}
                    value={d.limit}
                    onChange={(e) => set({ limit: e.target.value })}
                  />
                  {limit === 1 ? "view" : "views"}
                </div>
                {badLimit && (
                  <p id={`${id}-limit`} className="text-destructive text-xs">
                    Choose from 1 to 1000.
                  </p>
                )}
              </div>
            )}
          </div>
          <div className="space-y-2.5">
            <Checkbox checked={d.protect} onChange={(protect) => set({ protect })}>
              <span className="block font-medium">Ask for a password</span>
              <span className="text-muted-foreground block text-[13px]">Send it another way than the link.</span>
            </Checkbox>
            {d.protect && (
              <div className="space-y-1.5 pl-7">
                <div className="flex flex-wrap gap-2">
                  <Input
                    className="w-56 flex-1 font-mono"
                    aria-label="Password"
                    autoComplete="off"
                    spellCheck={false}
                    value={d.password}
                    onChange={(e) => set({ password: e.target.value })}
                    aria-describedby={`${id}-password`}
                  />
                  <Button variant="outline" onClick={() => set({ password: randomPassword() })}>
                    <Dices /> Generate
                  </Button>
                </div>
                <p id={`${id}-password`} className="text-muted-foreground text-xs">
                  At least {MIN_PASSWORD} characters. Keep it until you've sent it: it can't be shown again.
                </p>
              </div>
            )}
          </div>
        </div>
      </Group>

      <div className="space-y-3">
        <ErrorNote error={create.error} />
        <Button type="submit" size="lg" className="w-full sm:w-auto" disabled={!ready || create.isPending}>
          <Link2 /> {create.isPending ? "Creating…" : "Create the link"}
        </Button>
      </div>
    </form>
  );
}

function PeoplePicker({ chosen, onChange }: { chosen: number[]; onChange: (ids: number[]) => void }) {
  const people = usePeople(true);
  if (!people.data) return <ErrorNote error={people.error} />;
  if (people.data.length === 0)
    return (
      <p className="text-muted-foreground rounded-lg border border-dashed px-3.5 py-3 text-[13px]">
        Nobody else has signed in yet. People show up here once they have.
      </p>
    );
  return (
    <div
      role="group"
      aria-label="Chosen people"
      className="scroll-thin relative max-h-64 divide-y overflow-y-auto rounded-lg border"
    >
      {people.data.map((p) => (
        <Checkbox
          key={p.id}
          className="px-3.5 py-2.5"
          checked={chosen.includes(p.id)}
          onChange={(on) => onChange(on ? [...chosen, p.id] : chosen.filter((id) => id !== p.id))}
        >
          <span className="block truncate font-medium">{personName(p)}</span>
          {p.name && p.email && <span className="text-muted-foreground block truncate text-[13px]">{p.email}</span>}
        </Checkbox>
      ))}
    </div>
  );
}
