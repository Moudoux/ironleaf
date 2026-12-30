// Pieces shared by the screens for creating, managing and viewing secrets.

import { Check, Copy, Download, File } from "lucide-react";
import { type ReactNode, useEffect, useId, useState } from "react";

import { ErrorNote } from "@/components/Frame";
import { DriftingLeaves } from "@/components/Leaf";
import { Segmented } from "@/components/ui/choice";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { canCopy, useCopyFile } from "@/lib/copy";
import { type Lifetime, PRESETS, UNITS, type Unit } from "@/lib/lifetime";
import type { FileInfo } from "@/lib/types";
import { fileSize } from "@/lib/utils";

/** Copies `text`, and says so for a moment. If the browser won't, the text can still be selected. */
export function CopyButton({
  text,
  label = "Copy",
  primary = false,
  size = primary ? "default" : "sm",
}: {
  text: string;
  label?: string;
  primary?: boolean;
  size?: "default" | "sm";
}) {
  const [state, setState] = useState<"" | "done" | "failed">("");
  // The clipboard may soon hold something else.
  useEffect(() => {
    if (state !== "done") return;
    const timer = setTimeout(() => setState(""), 2_500);
    return () => clearTimeout(timer);
  }, [state]);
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
      <Button variant={primary ? "default" : "outline"} size={size} onClick={copy}>
        {state === "done" ? <Check /> : <Copy />} {state === "done" ? "Copied" : label}
      </Button>
      {state === "failed" && (
        <span role="alert" className="text-destructive text-[13px]">
          Copying didn't work. Select it and copy it yourself.
        </span>
      )}
    </>
  );
}

/** A secret's text, exactly as written: nothing in it is rendered or made a link. */
export function SecretText({ text, label = "The secret" }: { text: string; label?: string }) {
  return (
    <pre
      tabIndex={0}
      aria-label={label}
      className="bg-muted/60 scroll-thin focus-visible:ring-ring/50 relative max-h-[50dvh] overflow-auto rounded-lg border px-3.5 py-3 text-left font-mono text-[13px] leading-relaxed wrap-anywhere whitespace-pre-wrap outline-none focus-visible:ring-[3px]"
    >
      {text}
    </pre>
  );
}

type Listed = Pick<FileInfo, "name" | "size">;

const LIST = "bg-background divide-y rounded-lg border";

/** A file by name and size, with something to do with it. `below` is for what went wrong. */
function FileRow({ file, action, below }: { file: Listed; action: ReactNode; below?: ReactNode }) {
  return (
    <li>
      <div className="flex min-h-12 items-center gap-3 py-2 pr-2 pl-3.5 text-sm">
        <File className="text-muted-foreground size-4 shrink-0" />
        <span className="min-w-0 flex-1">
          {/* Never cut short, which could hide what kind of file it is. */}
          <span className="block font-medium wrap-anywhere">{file.name}</span>
          <span className="text-muted-foreground block text-[13px]">{fileSize(file.size)}</span>
        </span>
        {action}
      </div>
      {below}
    </li>
  );
}

/** Files that aren't sent yet. */
export function FileList({ files, action }: { files: Listed[]; action: (file: Listed, n: number) => ReactNode }) {
  return (
    <ul aria-label="Files" className={LIST}>
      {files.map((f, n) => (
        // Two files can have one name, and their order never changes while they're shown.
        <FileRow key={n} file={f} action={action(f, n)} />
      ))}
    </ul>
  );
}

/** Files on the server, to download or copy. `over`: no more can be started, but what runs may finish. */
export function SavedFiles({
  files,
  path,
  over = false,
}: {
  files: FileInfo[];
  path: (n: number) => string;
  over?: boolean;
}) {
  return (
    <ul aria-label="Files" className={LIST}>
      {files.map((f, n) => (
        <SavedFile key={n} file={f} path={path(n)} over={over} />
      ))}
    </ul>
  );
}

function SavedFile({ file, path, over }: { file: FileInfo; path: string; over: boolean }) {
  // Here and not in the button, as one that goes away would stop the copy.
  const { copy, state, error } = useCopyFile(path, file.type);
  return (
    <FileRow
      file={file}
      action={
        !over && (
          <div className="flex shrink-0 gap-2">
            {canCopy(file) && <CopyFileButton name={file.name} state={state} onCopy={() => void copy()} />}
            <DownloadLink href={path} name={file.name} />
          </div>
        )
      }
      below={
        error && (
          <div className="px-2 pb-2">
            <ErrorNote error={error} />
          </div>
        )
      }
    />
  );
}

/**
 * A plain link, so that the browser saves the file as it arrives and shows how far it is. On a
 * phone only its icon shows, which leaves the room to the file's name.
 */
function DownloadLink({ href, name }: { href: string; name: string }) {
  return (
    <Button asChild variant="outline" size="sm">
      <a href={href} download aria-label={`Download ${name}`} title="Download">
        <Download /> <span className="max-sm:hidden">Download</span>
      </a>
    </Button>
  );
}

/** Beside `DownloadLink`, and like it only an icon on a phone. */
function CopyFileButton({
  name,
  state,
  onCopy,
}: {
  name: string;
  state: "" | "copying" | "done";
  onCopy: () => void;
}) {
  const label = { "": "Copy", copying: "Copying…", done: "Copied" }[state];
  return (
    <Button
      variant="outline"
      size="sm"
      aria-label={`${label} ${name}`}
      title={label}
      disabled={state === "copying"}
      onClick={onCopy}
    >
      {state === "done" ? <Check /> : <Copy />} <span className="max-sm:hidden">{label}</span>
    </Button>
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
            className="border-input dark:bg-input/30 bg-background focus-visible:border-ring focus-visible:ring-ring/50 h-9 pointer-coarse:h-10 rounded-md border px-2.5 text-base shadow-xs outline-none focus-visible:ring-[3px] pointer-fine:text-sm"
          >
            {Object.keys(UNITS).map((u) => (
              <option key={u}>{u}</option>
            ))}
          </select>
        </div>
      )}
      {error && (
        <p id={id} className="text-destructive text-[13px]">
          {error}
        </p>
      )}
    </div>
  );
}

/** How far files that are being sent have got. */
export function Progress({ sent, total, onCancel }: { sent: number; total: number; onCancel: () => void }) {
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
