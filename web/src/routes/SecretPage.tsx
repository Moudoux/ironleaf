// One secret, for its owner.

import { ArrowLeft, Eye, EyeOff, Flame, Hourglass, ListMinus } from "lucide-react";
import { type FormEvent, type ReactNode, useId, useState } from "react";
import { Link } from "wouter";

import { ErrorNote, Loading } from "@/components/Frame";
import { Leaf } from "@/components/Leaf";
import { SecretLog } from "@/components/SecretLog";
import { CopyButton, DownloadLink, FileList, LifetimePicker, SecretText } from "@/components/SecretParts";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { isNotFound } from "@/lib/api";
import { type Lifetime, lifetimeSeconds } from "@/lib/lifetime";
import {
  endText,
  isClosing,
  isLive,
  leafColour,
  openOwn,
  personName,
  revoke,
  tighten,
  timeLeft,
  useNow,
  useSecret,
  useSecretAction,
  viewsText,
} from "@/lib/secrets";
import type { SecretDetails } from "@/lib/types";
import { cn, count, duration, fileSize, when } from "@/lib/utils";

export function SecretPage({ id }: { id: number }) {
  const secret = useSecret(id);
  if (isNotFound(secret.error))
    return (
      <div className="space-y-4">
        <Back />
        <h1 className="text-xl font-semibold tracking-tight">There's no such secret</h1>
        <p className="text-muted-foreground text-sm">What's left of a destroyed one, with its log, is kept for 90 days.</p>
      </div>
    );
  if (!secret.data)
    return secret.isError ? <ErrorNote error={secret.error} /> : <Loading />;
  return <Details s={secret.data} />;
}

function Back() {
  return (
    <Link
      href="/"
      className="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 inline-flex items-center gap-1.5 rounded-sm text-[13px] outline-none focus-visible:ring-2"
    >
      <ArrowLeft className="size-3.5" /> Your secrets
    </Link>
  );
}

function Details({ s }: { s: SecretDetails }) {
  const now = useNow();
  const live = isLive(s, now);
  const closing = isClosing(s, now);
  const [dialog, setDialog] = useState<"life" | "limit" | "revoke" | null>(null);
  const close = () => setDialog(null);
  // One that has a single view left, or less than a minute, can't be tightened any further.
  const canLower = s.view_limit === null ? s.views < 1000 : s.view_limit - s.views > 1;

  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <Back />
        <div className="flex items-start gap-3.5">
          <Leaf className={cn("size-10 shrink-0", leafColour(s, now), !live && "rotate-[125deg] opacity-60")} />
          <div className="min-w-0">
            <h1 className="text-xl font-semibold tracking-tight wrap-anywhere">{s.label ?? "Secret without a label"}</h1>
            <p className="text-muted-foreground text-sm">
              {live
                ? `${timeLeft(s, now)}, ${viewsText(s)}`
                : closing
                  ? "Viewed for the last time. The link is dead, and its files go once that viewer has had time to download them."
                  : `${endText(s, now)}. Its contents and link are gone.`}
            </p>
          </div>
        </div>
      </div>

      {live && s.link && (
        <section aria-label="Link" className="bg-card space-y-3 rounded-xl border p-4 sm:p-5">
          <p className="bg-muted/60 rounded-md border px-3 py-2 font-mono text-[13px] break-all select-all">{s.link}</p>
          <div className="flex flex-wrap items-center gap-3">
            <CopyButton text={s.link} label="Copy the link" primary />
          </div>
          <p className="text-muted-foreground text-[13px]">
            It works while your vault is unlocked. After the server restarts, unlock it again.
            {s.has_password && " Send the password another way."}
          </p>
        </section>
      )}

      {live && <Contents s={s} />}

      <dl className="bg-card divide-y rounded-xl border text-sm">
        <Fact name="Who can view it">
          {s.access === "link" && "Anyone with the link"}
          {s.access === "users" && "Anyone signed in"}
          {s.access === "chosen" && (
            <ul className="space-y-1">
              {s.viewers.map((p) => (
                <li key={p.id}>
                  {personName(p)}
                  {p.name && p.email && <span className="text-muted-foreground"> ({p.email})</span>}
                </li>
              ))}
            </ul>
          )}
        </Fact>
        <Fact name="Password">{s.has_password ? "Yes" : "No"}</Fact>
        <Fact name="Views">{s.view_limit === null ? `${s.views}, no limit` : `${s.views} of ${s.view_limit}`}</Fact>
        {s.files > 0 && <Fact name="Files">{`${s.files}, ${fileSize(s.size)} in all`}</Fact>}
        <Fact name="Shared">{when(s.published_at)}</Fact>
        {live || closing ? (
          <Fact name="Expires">{when(s.expires_at)}</Fact>
        ) : (
          <Fact name="Destroyed">{when(s.destroyed_at ?? s.expires_at)}</Fact>
        )}
      </dl>

      {closing && (
        <Button variant="destructive" size="sm" onClick={() => setDialog("revoke")}>
          <Flame /> Destroy it now
        </Button>
      )}

      {live && (
        <section aria-labelledby="change" className="space-y-3">
          <div>
            <h2 id="change" className="text-[15px] font-semibold tracking-tight">
              Change it
            </h2>
            <p className="text-muted-foreground text-[13px]">
              You can only make it stricter. To give more time or views, share it again.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => setDialog("life")}>
              <Hourglass /> Shorten its life
            </Button>
            <Button variant="outline" size="sm" disabled={!canLower} onClick={() => setDialog("limit")}>
              <ListMinus /> {s.view_limit === null ? "Limit its views" : "Lower its view limit"}
            </Button>
            <Button variant="destructive" size="sm" onClick={() => setDialog("revoke")}>
              <Flame /> Destroy it now
            </Button>
          </div>
        </section>
      )}

      <SecretLog id={s.id} files={s.contents} />

      <Dialog
        open={live && dialog === "life"}
        onOpenChange={(open) => !open && close()}
        title="Shorten its life"
        description={`It has ${duration(s.expires_at - now)} left. It can't be given more time later.`}
      >
        <Shorten s={s} now={now} onDone={close} />
      </Dialog>
      <Dialog
        open={live && dialog === "limit"}
        onOpenChange={(open) => !open && close()}
        title={s.view_limit === null ? "Limit its views" : "Lower its view limit"}
        description={`It has been viewed ${count(s.views, "time")} so far${s.view_limit === null ? "" : `, of ${s.view_limit}`}. The limit can't be raised later.`}
      >
        <LowerLimit s={s} onDone={close} />
      </Dialog>
      <Dialog
        open={(live || closing) && dialog === "revoke"}
        onOpenChange={(open) => !open && close()}
        title="Destroy it now?"
        description={
          closing
            ? "Its files are erased, and a download that's still running is cut off."
            : "Its contents are erased and the link stops working for good. Whoever has viewed it may have kept a copy."
        }
      >
        <Revoke id={s.id} onDone={close} />
      </Dialog>
    </div>
  );
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="flex gap-4 px-4 py-2.5 sm:px-5">
      <dt className="text-muted-foreground w-28 shrink-0 sm:w-36">{name}</dt>
      <dd className="min-w-0 flex-1 wrap-anywhere">{children}</dd>
    </div>
  );
}

/** The owner's own look, which isn't a view. */
function Contents({ s }: { s: SecretDetails }) {
  const files = s.contents;
  const hasText = s.size > files.reduce((sum, f) => sum + f.size, 0);
  return (
    <section aria-label="Contents" className="space-y-4">
      {hasText && <Text id={s.id} />}
      {files.length > 0 && (
        <div className="space-y-2">
          <FileList
            files={files}
            action={(f, n) => <DownloadLink href={`/api/secrets/${s.id}/files/${n}`} name={f.name} />}
          />
          <p className="text-muted-foreground text-[13px]">Downloading them here doesn't count as a view.</p>
        </div>
      )}
    </section>
  );
}

function Text({ id }: { id: number }) {
  const [text, setText] = useState<string | null>(null);
  const open = useSecretAction<{ text: string | null }>((r) => setText(r.text));
  if (text !== null)
    return (
      <div className="space-y-3">
        <SecretText text={text} />
        <div className="flex flex-wrap items-center gap-2">
          <CopyButton text={text} />
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setText(null);
              open.reset();
            }}
          >
            <EyeOff /> Hide
          </Button>
        </div>
      </div>
    );
  return (
    <div className="space-y-3">
      <ErrorNote error={open.error} />
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Button variant="outline" size="sm" disabled={open.isPending} onClick={() => open.mutate(() => openOwn(id))}>
          <Eye /> Show the text
        </Button>
        <span className="text-muted-foreground text-[13px]">Doesn't count as a view.</span>
      </div>
    </div>
  );
}

function Shorten({ s, now, onDone }: { s: SecretDetails; now: number; onDone: () => void }) {
  const left = s.expires_at - now;
  const [life, setLife] = useState<Lifetime>(() =>
    left > 3600 ? { preset: "3600", amount: "30", unit: "minutes" } : { preset: "custom", amount: "5", unit: "minutes" },
  );
  const act = useSecretAction(onDone);
  // The time that counts is when it's sent, so a minute of it is enough.
  const seconds = lifetimeSeconds(life, 60, left - 1);
  return (
    <form
      className="space-y-4"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        if (seconds === null || act.isPending) return;
        act.mutate(() => tighten(s.id, { expires_at: Math.floor(Date.now() / 1000) + seconds }));
      }}
    >
      <LifetimePicker
        label="Destroy it in"
        value={life}
        onChange={setLife}
        max={left - 1}
        error={seconds === null ? "Choose less time than it has left." : null}
      />
      <ErrorNote error={act.error} />
      <DialogActions>
        <Button type="submit" disabled={seconds === null || act.isPending}>
          Shorten
        </Button>
      </DialogActions>
    </form>
  );
}

function LowerLimit({ s, onDone }: { s: SecretDetails; onDone: () => void }) {
  const least = s.views + 1;
  const most = s.view_limit === null ? 1000 : s.view_limit - 1;
  const [typed, setTyped] = useState(String(least));
  const act = useSecretAction(onDone);
  const id = useId();
  const n = Number(typed || NaN);
  const ok = Number.isInteger(n) && n >= least && n <= most;
  return (
    <form
      className="space-y-4"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        if (ok && !act.isPending) act.mutate(() => tighten(s.id, { view_limit: n }));
      }}
    >
      <div className="space-y-1.5">
        <label htmlFor={id} className="block text-sm font-medium">
          Views in all
        </label>
        <Input
          id={id}
          type="number"
          inputMode="numeric"
          min={least}
          max={most}
          className="w-28"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          aria-invalid={!ok || undefined}
          aria-describedby={`${id}-hint`}
        />
        <p id={`${id}-hint`} className={cn("text-xs", ok ? "text-muted-foreground" : "text-destructive")}>
          {least === most ? `Only ${least} is possible.` : `From ${least} to ${most}.`}
          {ok && ` That leaves ${count(n - s.views, "more view")}.`}
        </p>
      </div>
      <ErrorNote error={act.error} />
      <DialogActions>
        <Button type="submit" disabled={!ok || act.isPending}>
          Save
        </Button>
      </DialogActions>
    </form>
  );
}

function Revoke({ id, onDone }: { id: number; onDone: () => void }) {
  const act = useSecretAction(onDone);
  return (
    <>
      <ErrorNote error={act.error} />
      <DialogActions>
        <Button variant="destructive" disabled={act.isPending} onClick={() => act.mutate(() => revoke(id))}>
          Destroy it
        </Button>
      </DialogActions>
    </>
  );
}
