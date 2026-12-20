import { ChevronRight, KeyRound, Plus } from "lucide-react";
import { Link } from "wouter";

import { ErrorNote, Loading } from "@/components/Frame";
import { Leaf } from "@/components/Leaf";
import { Button } from "@/components/ui/button";
import { endText, isLive, leafColour, timeLeft, useNow, useSecrets, viewsText } from "@/lib/secrets";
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
      <p className="text-muted-foreground max-w-sm text-sm">{children}</p>
      <Button asChild className="mt-2">
        {action}
      </Button>
    </div>
  );
}

function Secrets() {
  const secrets = useSecrets();
  const now = useNow();
  if (!secrets.data) return secrets.isError ? <ErrorNote error={secrets.error} /> : <Loading />;
  if (secrets.data.length === 0)
    return (
      <Empty title="Nothing shared yet" action={<Link href="/new">New secret</Link>}>
        Write something down or add files, choose how long it lives, and send the link. Your links work while your vault is unlocked:
        after the server restarts, unlock it again.
      </Empty>
    );
  const live = secrets.data.filter((s) => isLive(s, now));
  const gone = secrets.data.filter((s) => !isLive(s, now));
  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-3">
          <h1 className="text-xl font-semibold tracking-tight">Your secrets</h1>
          <Button asChild>
            <Link href="/new">
              <Plus /> New secret
            </Link>
          </Button>
        </div>
        {live.length > 0 ? (
          <>
            <p className="text-muted-foreground flex items-center gap-2 text-[13px]">
              <span aria-hidden="true" className="bg-ok size-2 shrink-0 rounded-full" />
              Your links work, until you lock your vault or the server restarts.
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
        <section aria-labelledby="gone" className="space-y-3">
          <div>
            <h2 id="gone" className="text-[15px] font-semibold tracking-tight">
              Destroyed
            </h2>
            <p className="text-muted-foreground text-[13px]">What's left is the label, dates and log, for 90 days.</p>
          </div>
          <List secrets={gone} now={now} />
        </section>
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
              <Leaf className={cn("size-6 shrink-0", leafColour(s, now), !live && "rotate-[125deg] opacity-60")} />
              <span className="min-w-0 flex-1">
                <span className={cn("block truncate text-sm font-medium", s.label === null && "text-muted-foreground")}>
                  {s.label ?? "No label"}
                </span>
                <span className="text-muted-foreground block text-[13px]">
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
