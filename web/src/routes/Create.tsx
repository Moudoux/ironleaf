import { Camera as CameraIcon, Dices, Link2, Paperclip, X } from "lucide-react";
import { type FormEvent, type ReactNode, useEffect, useEffectEvent, useId, useRef, useState } from "react";
import { useLocation } from "wouter";

import { Camera } from "@/components/Camera";
import { Back, ErrorNote } from "@/components/Frame";
import { DriftingLeaves } from "@/components/Leaf";
import { CopyButton, FileList, LifetimePicker } from "@/components/SecretParts";
import { Button } from "@/components/ui/button";
import { Checkbox, RadioList } from "@/components/ui/choice";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { HAS_CAMERA, cameraFirst } from "@/lib/camera";
import { type Draft, EMPTY_DRAFT } from "@/lib/draft";
import { lifetimeSeconds } from "@/lib/lifetime";
import { personName, useCreateSecret, useLimits, usePeople } from "@/lib/secrets";
import type { Access } from "@/lib/types";
import { cn, fileSize } from "@/lib/utils";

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
  const limits = useLimits().data;
  const size = d.files.reduce((sum, f) => sum + f.size, new Blob([d.text]).size);
  const tooMuch = !limits
    ? null
    : d.files.length > limits.files
      ? `That's ${d.files.length} files: the most is ${limits.files}.`
      : size > limits.secret
        ? `That's ${fileSize(size)} in all: the most is ${fileSize(limits.secret)}.`
        : size > limits.left
          ? `That's ${fileSize(size)}, and you have room for ${fileSize(limits.left)}. Destroy a secret with files first.`
          : null;
  const something = d.text.trim() !== "" || d.files.length > 0;
  const ready = something && !tooLong && !tooMuch && lifetime !== null && !badLimit && !shortPassword && !nobody;

  // What is wrong with a field is said there. This is for what hasn't been filled in yet.
  const missing = !something
    ? "Write some text, or add a file or photo first."
    : nobody
      ? "Choose at least one person who can view it."
      : shortPassword
        ? `Choose a password of at least ${MIN_PASSWORD} characters.`
        : !ready
          ? "Correct what's marked above first."
          : null;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!ready || create.isPending) return;
    const secret = {
      text: d.text,
      label: d.label.trim() || undefined,
      lifetime,
      access: d.access,
      viewers: d.access === "chosen" ? d.viewers : undefined,
      view_limit: d.limited ? limit : undefined,
      password: d.protect ? d.password : undefined,
    };
    create.mutate({ secret, files: d.files });
  };

  // Closing the tab would cancel it without a word.
  const uploading = create.sent !== null;
  useEffect(() => {
    if (!uploading) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, [uploading]);

  return (
    <form className="space-y-8" onSubmit={submit}>
      <div className="space-y-4">
        <Back />
        <h1 className="text-xl font-semibold tracking-tight">New secret</h1>
      </div>
      {/* What's being sent can't be changed any more. */}
      <fieldset
        disabled={create.isPending}
        className={cn("min-w-0 space-y-8 transition-opacity", create.isPending && "opacity-60")}
      >
        <div className="space-y-4">
          <div className="space-y-1.5">
            <label htmlFor={`${id}-text`} className="block text-sm font-medium">
              Text
            </label>
            <Textarea
              id={`${id}-text`}
              rows={6}
              className="min-h-32 font-mono"
              autoComplete="off"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={d.text}
              onChange={(e) => set({ text: e.target.value })}
              aria-invalid={tooLong || undefined}
              aria-describedby={tooLong ? `${id}-long` : undefined}
              // The camera is in front of it, and the keyboard would be too.
              autoFocus={!cameraFirst()}
            />
            {tooLong && (
              <p id={`${id}-long`} className="text-destructive text-[13px]">
                That's too long: the most is 1 MB.
              </p>
            )}
          </div>
          <FilePicker
            files={d.files}
            error={tooMuch}
            disabled={create.isPending}
            onChange={(files) => set({ files })}
          />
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
            <p id={`${id}-label-hint`} className="text-muted-foreground text-[13px]">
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
              { value: "users", label: "Anyone signed in", hint: "They need the link and an account here." },
              { value: "chosen", label: "Chosen people", hint: "They need the link and have to sign in." },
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
                    <p id={`${id}-limit`} className="text-destructive text-[13px]">
                      Choose from 1 to 1000.
                    </p>
                  )}
                </div>
              )}
            </div>
            <div className="space-y-2.5">
              <Checkbox checked={d.protect} onChange={(protect) => set({ protect })}>
                <span className="block font-medium">Ask for a password</span>
                <span className="text-muted-foreground block text-[13px]">Send it separately from the link.</span>
              </Checkbox>
              {d.protect && (
                <div className="space-y-1.5 pl-7">
                  <div className="flex flex-wrap gap-2">
                    <Input
                      className="min-w-60 flex-1 font-mono"
                      aria-label="Password"
                      autoComplete="off"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      value={d.password}
                      onChange={(e) => set({ password: e.target.value })}
                      aria-describedby={`${id}-password`}
                    />
                    <Button variant="outline" onClick={() => set({ password: randomPassword() })}>
                      <Dices /> Generate
                    </Button>
                    {/* A new one hasn't been copied. */}
                    {!shortPassword && <CopyButton key={d.password} text={d.password} size="default" />}
                  </div>
                  <p id={`${id}-password`} className="text-muted-foreground text-[13px]">
                    At least {MIN_PASSWORD} characters. Keep it until you've sent it: it can't be shown again.
                  </p>
                </div>
              )}
            </div>
          </div>
        </Group>
      </fieldset>

      <div className="space-y-3">
        <ErrorNote error={create.error} />
        {create.sent !== null && (
          <Progress sent={create.sent} total={d.files.reduce((sum, f) => sum + f.size, 0)} onCancel={create.cancel} />
        )}
        <div className="flex flex-col gap-x-3 gap-y-2 sm:flex-row sm:items-center">
          <Button
            type="submit"
            size="lg"
            disabled={!ready || create.isPending}
            aria-describedby={missing ? `${id}-missing` : undefined}
          >
            <Link2 /> {create.isPending ? "Creating…" : "Create the link"}
          </Button>
          {missing && (
            <p id={`${id}-missing`} className="text-muted-foreground text-[13px] max-sm:text-center">
              {missing}
            </p>
          )}
        </div>
      </div>
    </form>
  );
}

/** "photo-2.jpg", the first that is free. Not named after the time, which a viewer would see. */
function photoName(files: File[]): string {
  const taken = new Set(files.map((f) => f.name));
  let n = 1;
  while (taken.has(`photo-${n}.jpg`)) n++;
  return `photo-${n}.jpg`;
}

/** Files can also be dropped anywhere on the page, and photos taken on a phone. */
function FilePicker({
  files,
  error,
  disabled,
  onChange,
}: {
  files: File[];
  error: string | null;
  disabled: boolean;
  onChange: (files: File[]) => void;
}) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const [folder, setFolder] = useState(false);
  const [camera, setCamera] = useState(() => HAS_CAMERA && cameraFirst());
  const add = (more: File[]) => more.length > 0 && onChange([...files, ...more]);

  const dropped = useEffectEvent((data: DataTransfer) => {
    if (disabled) return;
    // A folder comes as a file that can't be read.
    const items = [...data.items].filter((i) => i.kind === "file");
    const real = items.filter((i) => !i.webkitGetAsEntry()?.isDirectory);
    setFolder(real.length < items.length);
    add(real.map((i) => i.getAsFile()).filter((f) => f !== null));
  });
  // On the whole window: a file dropped beside the target would replace the page, and lose what
  // was typed.
  useEffect(() => {
    const hasFiles = (e: DragEvent) => e.dataTransfer?.types.includes("Files") ?? false;
    const onOver = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      setOver(true);
    };
    const onLeave = (e: DragEvent) => {
      if (e.relatedTarget === null) setOver(false);
    };
    const onDrop = (e: DragEvent) => {
      setOver(false);
      if (!hasFiles(e)) return;
      e.preventDefault();
      dropped(e.dataTransfer!);
    };
    window.addEventListener("dragover", onOver);
    window.addEventListener("dragleave", onLeave);
    window.addEventListener("drop", onDrop);
    return () => {
      window.removeEventListener("dragover", onOver);
      window.removeEventListener("dragleave", onLeave);
      window.removeEventListener("drop", onDrop);
    };
  }, []);

  return (
    <div role="group" aria-labelledby={id} className="space-y-1.5">
      <p id={id} className="text-sm font-medium">
        Files
      </p>
      {files.length > 0 && (
        <FileList
          files={files}
          action={(f, n) => (
            <Button
              variant="ghost"
              size="icon-sm"
              aria-label={`Remove ${f.name}`}
              title="Remove"
              onClick={() => onChange(files.filter((_, i) => i !== n))}
            >
              <X />
            </Button>
          )}
        />
      )}
      <div
        className={cn(
          "flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border border-dashed px-3.5 py-3 transition-colors",
          over && !disabled && "border-brand bg-brand-soft",
        )}
      >
        <input
          ref={input}
          type="file"
          multiple
          hidden
          aria-label="Files to add"
          onChange={(e) => {
            setFolder(false);
            add([...(e.target.files ?? [])]);
            // So that the same file can be picked again after it was removed.
            e.target.value = "";
          }}
        />
        <Button variant="outline" size="sm" onClick={() => input.current?.click()}>
          <Paperclip /> Add files
        </Button>
        {HAS_CAMERA && (
          <Button
            variant="outline"
            size="sm"
            className="hidden pointer-coarse:inline-flex"
            onClick={() => setCamera(true)}
          >
            <CameraIcon /> Take a photo
          </Button>
        )}
        <span className="text-muted-foreground text-[13px] pointer-coarse:hidden">Or drop them here.</span>
      </div>
      {camera && (
        <Camera
          onPhoto={(photo) => add([new File([photo], photoName(files), { type: photo.type })])}
          onClose={() => {
            setCamera(false);
            // Or a reload would open it again.
            if (cameraFirst()) history.replaceState(null, "");
          }}
        />
      )}
      {folder && (
        <p role="alert" className="text-destructive text-[13px]">
          Folders can't be shared. Put them in an archive first, such as a .zip file.
        </p>
      )}
      {error && (
        <p role="alert" className="text-destructive text-[13px]">
          {error}
        </p>
      )}
    </div>
  );
}

function Progress({ sent, total, onCancel }: { sent: number; total: number; onCancel: () => void }) {
  const id = useId();
  const percent = total === 0 ? 100 : Math.floor((sent / total) * 100);
  return (
    <div className="bg-card space-y-2.5 rounded-xl border p-4">
      <DriftingLeaves late />
      <div className="flex items-center gap-3 text-sm">
        <span id={id} className="min-w-0 flex-1 tabular-nums">
          {sent < total ? `Sent ${fileSize(sent)} of ${fileSize(total)}` : "Saving…"}
        </span>
        <Button variant="outline" size="sm" onClick={onCancel}>
          Cancel
        </Button>
      </div>
      <div
        role="progressbar"
        aria-labelledby={id}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
        className="bg-muted h-1.5 overflow-hidden rounded-full"
      >
        <div className="bg-brand h-full rounded-full transition-[width] duration-200" style={{ width: `${percent}%` }} />
      </div>
      <p className="text-muted-foreground text-[13px]">Keep this page open until it's done.</p>
    </div>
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
          {/* Never cut short: it tells people with one name apart. */}
          <span className="block font-medium wrap-anywhere">{personName(p)}</span>
          {p.name && p.email && <span className="text-muted-foreground block text-[13px] wrap-anywhere">{p.email}</span>}
        </Checkbox>
      ))}
    </div>
  );
}
