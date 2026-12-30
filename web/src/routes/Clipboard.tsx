import { Camera as CameraIcon, Paperclip, Trash2 } from "lucide-react";
import { type FormEvent, type ReactNode, useEffect, useEffectEvent, useId, useRef, useState } from "react";

import { Camera } from "@/components/Camera";
import { Back, ErrorNote, Loading } from "@/components/Frame";
import { CopyButton, CopyFileButton, DownloadLink, FileList, Progress, SecretText } from "@/components/SecretParts";
import { Button } from "@/components/ui/button";
import { Segmented } from "@/components/ui/choice";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { HAS_CAMERA, photoName } from "@/lib/camera";
import {
  CLIP_LIFETIMES,
  useAddText,
  useClearClips,
  useClipLifetime,
  useClipText,
  useClips,
  useRemoveClip,
  useSendFiles,
} from "@/lib/clips";
import { canCopy, useCopyFile } from "@/lib/copy";
import { useFileDrop, useKeepOpen } from "@/lib/files";
import { useNow } from "@/lib/secrets";
import type { Clip } from "@/lib/types";
import { ago, cn, count, duration } from "@/lib/utils";

const MAX_TEXT = 1024 * 1024;

/** `draft` is held by the app, so a vault that locks meanwhile doesn't lose what was typed. */
export function Clipboard({
  draft,
  onDraft,
}: {
  draft: string;
  onDraft: (change: (draft: string) => string) => void;
}) {
  const id = useId();
  const now = useNow();
  const clips = useClips();
  const [lifetime, setLifetime] = useClipLifetime();
  // Only what was saved: something else may have been typed since.
  const add = useAddText(({ text }) => onDraft((d) => (d === text ? "" : d)));
  const files = useSendFiles();
  const input = useRef<HTMLInputElement>(null);
  const [folder, setFolder] = useState(false);
  const [camera, setCamera] = useState(false);
  const [photos, setPhotos] = useState<{ name: string }[]>([]);
  useKeepOpen(files.progress !== null);

  const sendFiles = (more: File[]) => {
    setFolder(false);
    files.send(more, Number(lifetime));
  };
  const over = useFileDrop((dropped) => {
    sendFiles(dropped.files);
    setFolder(dropped.folder);
  });
  const tooLong = new Blob([draft]).size > MAX_TEXT;
  const save = (text: string) => {
    if (text.trim() !== "") add.mutate({ text, lifetime: Number(lifetime) });
  };
  const submit = (e?: FormEvent) => {
    e?.preventDefault();
    if (!tooLong && !add.isPending) save(draft);
  };

  // Anywhere on the page. What's pasted into text that is being written only becomes part of it.
  const paste = useEffectEvent((e: ClipboardEvent) => {
    const data = e.clipboardData;
    if (!data || document.querySelector("[role=dialog]")) return;
    const text = data.getData("text/plain");
    // Office programs add a picture of the text that was copied.
    if (data.files.length > 0 && !(text && data.getData("text/html"))) {
      e.preventDefault();
      sendFiles([...data.files]);
      return;
    }
    const writing = e.target instanceof HTMLTextAreaElement && draft !== "";
    if (text.trim() === "" || writing) return;
    e.preventDefault();
    // Kept in the box until it's saved, in case that fails.
    onDraft((d) => (d === "" ? text : d));
    // Too long a text is explained under the box, or else by the server.
    if (draft !== "" || new Blob([text]).size <= MAX_TEXT) save(text);
  });
  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => paste(e);
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, []);

  const live = clips.data?.filter((c) => c.expires_at > now);
  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <Back />
        <div className="space-y-1">
          <h1 className="text-xl font-semibold tracking-tight">Clipboard</h1>
          <p className="text-muted-foreground text-sm text-pretty">
            Move text and files between your own devices. Only you can see what's here, and it can't be shared.
          </p>
        </div>
      </div>

      <form className="space-y-4" onSubmit={submit}>
        <div className="space-y-1.5">
          <Textarea
            rows={3}
            className={cn("min-h-20 font-mono", over && "border-brand bg-brand-soft")}
            aria-label="Text to save"
            placeholder="Paste or type something"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            autoFocus
            value={draft}
            readOnly={add.isPending}
            onChange={(e) => {
              const { value } = e.target;
              onDraft(() => value);
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) submit();
            }}
            aria-invalid={tooLong || undefined}
            aria-describedby={`${id}-hint`}
          />
          <p id={`${id}-hint`} className={cn("text-[13px]", tooLong ? "text-destructive" : "text-muted-foreground")}>
            {tooLong ? (
              "That's too long: the most is 1 MB."
            ) : (
              <>
                What you paste is saved at once.
                <span className="pointer-coarse:hidden"> You can also drop files anywhere on this page.</span>
              </>
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={draft.trim() === "" || tooLong || add.isPending}>
            {add.isPending ? "Saving…" : "Save text"}
          </Button>
          <input
            ref={input}
            type="file"
            multiple
            hidden
            aria-label="Files to add"
            onChange={(e) => {
              sendFiles([...(e.target.files ?? [])]);
              // So that the same file can be picked again.
              e.target.value = "";
            }}
          />
          <Button variant="outline" onClick={() => input.current?.click()}>
            <Paperclip /> Add files
          </Button>
          {HAS_CAMERA && (
            <Button variant="outline" className="hidden pointer-coarse:inline-flex" onClick={() => setCamera(true)}>
              <CameraIcon /> Take a photo
            </Button>
          )}
        </div>
        <div className="space-y-2">
          <p className="text-sm font-medium">Delete new entries after</p>
          <Segmented
            label="Delete new entries after"
            value={lifetime}
            options={CLIP_LIFETIMES}
            onChange={setLifetime}
          />
        </div>
        {folder && (
          <p role="alert" className="text-destructive text-[13px]">
            Folders can't be added. Put them in an archive first, such as a .zip file.
          </p>
        )}
        <ErrorNote error={add.error} />
        <ErrorNote error={files.error} />
        {files.progress && <Progress {...files.progress} onCancel={files.cancel} />}
      </form>
      {camera && (
        <Camera
          onPhoto={(photo) => {
            const file = new File([photo], photoName([...photos, ...(live ?? []).flatMap((c) => c.file ?? [])]), {
              type: photo.type,
            });
            setPhotos([...photos, { name: file.name }]);
            sendFiles([file]);
          }}
          onClose={() => setCamera(false)}
        />
      )}

      {!live ? (
        clips.isError ? (
          <ErrorNote error={clips.error} />
        ) : (
          <Loading />
        )
      ) : live.length === 0 ? (
        <p className="text-muted-foreground rounded-xl border border-dashed px-4 py-8 text-center text-sm">
          Nothing here right now. What you add shows up on your other devices within seconds.
        </p>
      ) : (
        <section aria-label="Entries" className="space-y-3">
          <div className="flex items-center justify-between gap-3">
            <h2 className="text-[15px] font-semibold tracking-tight">{count(live.length, "entry", "entries")}</h2>
            <ClearAll />
          </div>
          {/* What's on screen may be old by now. */}
          <ErrorNote error={clips.error} />
          <ul className="space-y-3">
            {live.map((c) => (
              <Entry key={c.id} clip={c} now={now} />
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function Entry({ clip, now }: { clip: Clip; now: number }) {
  return clip.file ? <FileEntry clip={clip} file={clip.file} now={now} /> : <TextEntry clip={clip} now={now} />;
}

function FileEntry({ clip, file, now }: { clip: Clip; file: NonNullable<Clip["file"]>; now: number }) {
  const path = `/api/clips/${clip.id}/file`;
  const { copy, state, error } = useCopyFile(path, file.type);
  return (
    <Card clip={clip} now={now} name={file.name}>
      <FileList
        files={[{ name: file.name, size: clip.size }]}
        action={(f) => (
          <div className="flex shrink-0 gap-2">
            {canCopy({ type: file.type, size: clip.size }) && (
              <CopyFileButton name={f.name} state={state} onCopy={() => void copy()} />
            )}
            <DownloadLink href={path} name={f.name} />
          </div>
        )}
      />
      <ErrorNote error={error} />
    </Card>
  );
}

function TextEntry({ clip, now }: { clip: Clip; now: number }) {
  const text = useClipText(clip.id);
  return (
    <Card clip={clip} now={now} name="this text" action={text.data && <CopyButton text={text.data.text} />}>
      {text.data ? (
        <SecretText text={text.data.text} label="Text" />
      ) : text.isError ? (
        <ErrorNote error={text.error} />
      ) : (
        <div className="bg-muted/60 h-12 rounded-lg border" />
      )}
    </Card>
  );
}

/** `action` goes beside the button that deletes it, which says it deletes `name`. */
function Card({
  clip,
  now,
  name,
  action,
  children,
}: {
  clip: Clip;
  now: number;
  name: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  const remove = useRemoveClip();
  return (
    <li className="bg-card space-y-2.5 rounded-xl border p-3 sm:p-4">
      {children}
      <div className="flex flex-wrap items-center justify-end gap-2">
        <p className="text-muted-foreground min-w-0 flex-1 text-[13px]">
          Added {ago(clip.added_at)}, {duration(clip.expires_at - now)} left
        </p>
        {action}
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={`Delete ${name}`}
          title="Delete"
          disabled={remove.isPending}
          onClick={() => remove.mutate(clip.id)}
        >
          <Trash2 />
        </Button>
      </div>
      <ErrorNote error={remove.error} />
    </li>
  );
}

function ClearAll() {
  const [open, setOpen] = useState(false);
  const clear = useClearClips();
  return (
    <>
      <Button variant="outline" size="sm" onClick={() => setOpen(true)}>
        Clear all
      </Button>
      <Dialog
        open={open}
        onOpenChange={setOpen}
        title="Clear the clipboard?"
        description="Every text and file on it is deleted, on all your devices. Your secrets stay."
      >
        <ErrorNote error={clear.error} />
        <DialogActions>
          <Button
            variant="destructive"
            disabled={clear.isPending}
            onClick={() => clear.mutate(undefined, { onSuccess: () => setOpen(false) })}
          >
            Delete everything
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
}
