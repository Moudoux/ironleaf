// "Notifications" in Settings: the user's own Switchboard token, and what is sent with it.

import { BellRing, Send } from "lucide-react";
import { useId, useState } from "react";

import { ErrorNote } from "@/components/Frame";
import { Section } from "@/components/Section";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/choice";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useNotifySettings, useNotifySwitch, useNotifyTest, useNotifyToken } from "@/lib/notify";
import type { NotifySettings as Settings, NotifySwitches } from "@/lib/types";
import { ago } from "@/lib/utils";

const SWITCHES: { name: keyof NotifySwitches; title: string; hint: string }[] = [
  {
    name: "waiting",
    title: "Someone is waiting",
    hint: "They tried a link while your vault was locked. At most once an hour for each secret.",
  },
  { name: "viewed", title: "A secret was viewed", hint: "By anyone but you." },
  { name: "last_view", title: "A secret was destroyed by its last view", hint: "Sent instead of “A secret was viewed”." },
  {
    name: "wrong_passwords",
    title: "Repeated wrong passwords",
    hint: "After five wrong tries, then at most once an hour for each secret.",
  },
  { name: "expired", title: "A secret expired", hint: "Its time was up." },
  {
    name: "recovery",
    title: "Your vault was opened with the recovery code",
    hint: "If that wasn't you, someone else has the code.",
  },
];

/** Works while the vault is locked, and without one. */
export function NotifySettings() {
  const settings = useNotifySettings();
  const s = settings.data;
  if (s?.url === null && !s.token)
    return (
      <Section
        title="Notifications"
        description="This server isn't connected to Switchboard, so it can't send any. Whoever runs it can set that up."
      />
    );
  return (
    <Section
      title="Notifications"
      description="Ironleaf can tell you through Switchboard when something happens to your secrets. It never sends what's in them, their links or passwords, or who viewed them."
    >
      {s ? <Connected s={s} /> : <ErrorNote error={settings.error} />}
    </Section>
  );
}

function Connected({ s }: { s: Settings }) {
  const [dialog, setDialog] = useState<"replace" | "remove" | null>(null);
  const test = useNotifyTest();
  const close = (open: boolean) => {
    if (!open) setDialog(null);
  };
  if (!s.token)
    return (
      <div className="bg-card rounded-xl border px-4 py-4 sm:px-5">
        <TokenForm url={s.url} />
      </div>
    );
  return (
    <>
      <div className="bg-card divide-y rounded-xl border">
        <div className="flex items-start gap-3 px-4 py-3 sm:px-5">
          <BellRing className="text-muted-foreground mt-0.5 size-4.5 shrink-0" />
          <div className="min-w-0 flex-1">
            <div className="text-sm font-medium">Your token is saved</div>
            <div className="text-muted-foreground text-[13px] break-words">
              {s.url ? `Notifications go to ${s.url}.` : "This server isn't connected to Switchboard any more."}
            </div>
            <LastOne last={s.last} />
          </div>
        </div>
        <Switches switches={s.switches} />
      </div>
      <div className="flex flex-wrap gap-2">
        {s.url && (
          <>
            <Button size="sm" variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>
              <Send /> {test.isPending ? "Sending…" : "Send a test"}
            </Button>
            <Button size="sm" variant="outline" onClick={() => setDialog("replace")}>
              Replace the token
            </Button>
          </>
        )}
        <Button size="sm" variant="outline" onClick={() => setDialog("remove")}>
          Remove the token
        </Button>
      </div>

      <Dialog
        open={dialog === "replace"}
        onOpenChange={close}
        title="Replace your token"
        description="Ironleaf forgets the old one. It keeps working in Switchboard until you remove it there."
      >
        <TokenForm url={s.url} onDone={() => setDialog(null)} />
      </Dialog>
      <Dialog
        open={dialog === "remove"}
        onOpenChange={close}
        title="Remove your token?"
        description="You won't get notifications until you save another. What you chose to hear about stays."
      >
        <Remove onDone={() => setDialog(null)} />
      </Dialog>
    </>
  );
}

function LastOne({ last }: { last: Settings["last"] }) {
  if (!last) return <div className="text-muted-foreground text-[13px]">None sent since the server started.</div>;
  if (last.error === null)
    return <div className="text-muted-foreground text-[13px]">The last one was sent {ago(last.at)}.</div>;
  return (
    <div role="alert" className="text-destructive text-[13px] break-words">
      The last one, {ago(last.at)}, wasn't sent. {last.error}
    </div>
  );
}

function Switches({ switches }: { switches: NotifySwitches }) {
  const change = useNotifySwitch();
  const toggle = (name: keyof NotifySwitches, title: string, hint: string) => (
    <Checkbox
      key={name}
      className="px-4 py-2.5 sm:px-5"
      checked={switches[name]}
      onChange={(on) => change.mutate({ [name]: on })}
    >
      <span className="block font-medium">{title}</span>
      <span className="text-muted-foreground block text-[13px]">{hint}</span>
    </Checkbox>
  );
  return (
    <>
      {change.error && (
        <div className="px-4 py-3 sm:px-5">
          <ErrorNote error={change.error} />
        </div>
      )}
      <div role="group" aria-label="What to tell you" className="py-1.5">
        {SWITCHES.map((o) => toggle(o.name, o.title, o.hint))}
      </div>
      <div className="py-1.5">
        {toggle(
          "label",
          "Include the secret's label",
          "Never while your vault is locked. Switchboard keeps notifications for a while and passes them on to other services.",
        )}
      </div>
    </>
  );
}

/** In a dialog if there is an `onDone`, which closes it. */
function TokenForm({ url, onDone }: { url: string | null; onDone?: () => void }) {
  const [token, setToken] = useState("");
  const save = useNotifyToken(onDone);
  const id = useId();
  const submit = (
    <Button type="submit" disabled={save.isPending || !token.trim()}>
      {save.isPending ? "Saving…" : "Save the token"}
    </Button>
  );
  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (token.trim() && !save.isPending) save.mutate(token);
      }}
    >
      <div className="space-y-1.5">
        <label htmlFor={id} className="block text-sm font-medium">
          Source token
        </label>
        <Input
          id={id}
          type="password"
          autoComplete="off"
          spellCheck={false}
          placeholder="sb_…"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          aria-invalid={save.isError || undefined}
          aria-describedby={save.isError ? `${id}-error` : `${id}-hint`}
        />
        <p id={`${id}-hint`} className="text-muted-foreground text-[13px] break-words">
          Add a source for Ironleaf in{" "}
          {url ? (
            <a href={url} target="_blank" rel="noreferrer" className="tap-area text-foreground underline underline-offset-4">
              Switchboard
            </a>
          ) : (
            "Switchboard"
          )}{" "}
          and make a token for it. It's stored encrypted and never shown again.
        </p>
      </div>
      <ErrorNote id={`${id}-error`} error={save.error} />
      {onDone ? <DialogActions>{submit}</DialogActions> : submit}
    </form>
  );
}

function Remove({ onDone }: { onDone: () => void }) {
  const save = useNotifyToken(onDone);
  return (
    <>
      <ErrorNote error={save.error} />
      <DialogActions>
        <Button variant="destructive" disabled={save.isPending} onClick={() => save.mutate(null)}>
          Remove the token
        </Button>
      </DialogActions>
    </>
  );
}
