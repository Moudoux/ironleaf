import { Camera, ChevronRight, KeyRound, Plus } from "lucide-react";
import { Link } from "wouter";

import { ErrorNote, Loading } from "@/components/Frame";
import { Leaf, SecretLeaf } from "@/components/Leaf";
import { Section } from "@/components/Section";
import { Button } from "@/components/ui/button";
import { CAMERA_FIRST, HAS_CAMERA } from "@/lib/camera";
import { endText, isLive, timeLeft, useNow, useSecrets, viewsText } from "@/lib/secrets";
import type { Secret, VaultState } from "@/lib/types";
import { cn, count } from "@/lib/utils";

/** The list of secrets. */
export function Home({ vault }: { vault: VaultState }) {
  return vault === "setup" ? (
    <Empty title="Nothing shared yet" action={<Link href="/setup">Set up your vault</Link>}>
      Before you share your first secret, choose how to unlock the key that protects it.
    </Empty>
  ) : (
    <Secrets />
  );
}

function Empty({ title, action, children }: { title: string; action: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-3 py-16 text-center">
      <Leaf className="text-leaf-green size-12" />
      <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
      <p className="text-muted-foreground max-w-sm text-sm text-pretty">{children}</p>
      <Button asChild className="mt-2">
        {action}
      </Button>
    </div>
  );
}

/** Straight to the camera, on a touch screen. */
function PhotoButton() {
  if (!HAS_CAMERA) return null;
  return (
    <Button asChild variant="outline" size="icon-sm" className="hidden pointer-coarse:inline-flex">
      <Link href="/new" state={CAMERA_FIRST} aria-label="Take a photo" title="Take a photo">
        <Camera />
      </Link>
    </Button>
  );
}

function Secrets() {
  const secrets = useSecrets();
  const now = useNow();
  if (!secrets.data) return secrets.isError ? <ErrorNote error={secrets.error} /> : <Loading />;
  if (secrets.data.length === 0)
    return (
      <Empty title="Nothing shared yet" action={<Link href="/new">New secret</Link>}>
        Write some text or add files, choose how long they last, and send the link. Your links work while your vault is
        unlocked. After the server restarts, unlock it again.
      </Empty>
    );
  const live = secrets.data.filter((s) => isLive(s, now));
  const gone = secrets.data.filter((s) => !isLive(s, now));
  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-3">
          <h1 className="text-xl font-semibold tracking-tight">Your secrets</h1>
          <div className="flex items-center gap-2">
            <PhotoButton />
            <Button asChild>
              <Link href="/new">
                <Plus /> New secret
              </Link>
            </Button>
          </div>
        </div>
        {live.length > 0 ? (
          <>
            <p className="text-muted-foreground flex items-start gap-2 text-[13px]">
              {/* As tall as a line, so the dot is in the middle of the first one. */}
              <span aria-hidden="true" className="flex h-lh shrink-0 items-center">
                <span className="bg-ok size-2 rounded-full" />
              </span>
              Your links work until you lock your vault or the server restarts.
            </p>
            <List secrets={live} now={now} />
          </>
        ) : (
          <p className="text-muted-foreground rounded-xl border border-dashed px-4 py-8 text-center text-sm">
            Nothing is shared right now.
          </p>
        )}
      </div>
      {gone.length > 0 && (
        <Section title="Destroyed" description="Only the label, dates and log are left. They're kept for 90 days.">
          <List secrets={gone} now={now} />
        </Section>
      )}
    </div>
  );
}

function List({ secrets, now }: { secrets: Secret[]; now: number }) {
  return (
    <ul className="bg-card divide-y overflow-hidden rounded-xl border">
      {secrets.map((s) => {
        const live = isLive(s, now);
        return (
          <li key={s.id}>
            <Link
              href={`/secrets/${s.id}`}
              className="hover:bg-accent/60 focus-visible:ring-ring/50 flex items-center gap-3 px-4 py-3 outline-none focus-visible:ring-[3px] focus-visible:ring-inset sm:px-5"
            >
              <SecretLeaf s={s} now={now} className="size-6 shrink-0" />
              <span className="min-w-0 flex-1">
                <span className={cn("block truncate text-sm font-medium", s.label === null && "text-muted-foreground")}>
                  {s.label ?? "No label"}
                </span>
                <span className="text-muted-foreground block text-[13px] text-pretty">
                  {live
                    ? `${timeLeft(s, now)}, ${viewsText(s)}${s.files > 0 ? `, ${count(s.files, "file")}` : ""}`
                    : endText(s, now)}
                </span>
              </span>
              {live && s.has_password && (
                <KeyRound role="img" aria-label="Has a password" className="text-muted-foreground size-4 shrink-0" />
              )}
              <ChevronRight className="text-muted-foreground size-4 shrink-0" />
            </Link>
          </li>
        );
      })}
    </ul>
  );
}
