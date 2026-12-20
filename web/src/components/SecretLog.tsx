// What happened to a secret, for its owner (docs/PLAN.md §9).

import {
  CircleHelp,
  Download,
  Eye,
  Flame,
  KeyRound,
  Leaf,
  Link2,
  Lock,
  type LucideIcon,
  ScrollText,
  SlidersHorizontal,
  Sprout,
  UserX,
} from "lucide-react";
import { useId } from "react";

import { ErrorNote } from "@/components/Frame";
import { Button } from "@/components/ui/button";
import { personName, useSecretLog } from "@/lib/secrets";
import type { FileInfo, LogEvent } from "@/lib/types";
import { atTime, cn, when } from "@/lib/utils";

/** `files` are its files' names, while they're known. */
export function SecretLog({ id, files }: { id: number; files: FileInfo[] }) {
  const log = useSecretLog(id);
  const heading = useId();
  const events = log.data?.pages.flatMap((p) => p.events) ?? [];
  const most = log.data?.pages[0]?.most ?? Infinity;
  return (
    <section aria-labelledby={heading} className="space-y-3">
      <div>
        <h2 id={heading} className="text-[15px] font-semibold tracking-tight">
          Log
        </h2>
        <p className="text-muted-foreground text-[13px]">
          Only you can read it. It's kept for 90 days after the secret is destroyed.
        </p>
      </div>
      <ErrorNote error={log.error} />
      {log.data && events.length === 0 && (
        <p className="text-muted-foreground rounded-xl border border-dashed px-4 py-8 text-center text-sm">
          Nothing is recorded. It was shared before Ironleaf kept a log.
        </p>
      )}
      {events.length > 0 && (
        <ol className="bg-card divide-y rounded-xl border">
          {events.map((e) => (
            <Entry key={e.id} e={e} files={files} />
          ))}
        </ol>
      )}
      {log.hasNextPage && (
        <Button variant="outline" size="sm" disabled={log.isFetchingNextPage} onClick={() => void log.fetchNextPage()}>
          <ScrollText /> {log.isFetchingNextPage ? "Loading…" : "Show older"}
        </Button>
      )}
      {log.data && !log.hasNextPage && events.length >= most && (
        <p className="text-muted-foreground text-[13px]">
          A log has room for {most} events. After that, the oldest openings and failed tries are dropped, but never a
          view or a download.
        </p>
      )}
      {events.some((e) => e.who && !e.who.person) && (
        <p className="text-muted-foreground text-[13px]">
          Visitors who aren't signed in can't be told apart: the same address may be one person or several.
        </p>
      )}
    </section>
  );
}

function Entry({ e, files }: { e: LogEvent; files: FileInfo[] }) {
  const { icon: Icon, colour, text } = describe(e, files);
  return (
    <li className="flex gap-3 px-4 py-3 sm:px-5">
      <Icon aria-hidden="true" className={cn("text-muted-foreground mt-0.5 size-4 shrink-0", colour)} />
      <div className="min-w-0 flex-1 sm:flex sm:gap-4">
        <div className="min-w-0 flex-1">
          <p className="text-sm font-medium wrap-anywhere">
            {text}
            {e.count > 1 && <span className="text-muted-foreground font-normal">, {e.count} times</span>}
          </p>
          {e.who && <p className="text-muted-foreground text-[13px] wrap-anywhere">{whoText(e.who)}</p>}
        </div>
        <p className="text-muted-foreground shrink-0 text-[13px] sm:pt-px sm:text-right">
          <time dateTime={new Date(e.at * 1000).toISOString()}>{when(e.at)}</time>
          {atTime(e.last) !== atTime(e.at) && ` to ${atTime(e.last)}`}
        </p>
      </div>
    </li>
  );
}

function whoText({ you, person, address, device }: NonNullable<LogEvent["who"]>): string {
  let name = "Not signed in";
  if (you) name = "You";
  else if (person) name = person.name && person.email ? `${person.name} (${person.email})` : personName(person);
  return [name, address, device ?? "unknown browser"].filter(Boolean).join(", ");
}

const REASONS = {
  expired: "Destroyed, as its time was up",
  views: "Destroyed after its last view",
  revoked: "Destroyed, as you revoked it",
};

function describe(e: LogEvent, files: FileInfo[]): { icon: LucideIcon; colour?: string; text: string } {
  const file = (n: number) => files[n]?.name ?? `file ${n + 1}`;
  switch (e.event) {
    case "created":
      return { icon: Sprout, colour: "text-leaf-green", text: "Shared" };
    case "opened":
      return { icon: Link2, text: "Link opened" };
    case "locked":
      return { icon: Lock, text: "Link tried while your vault was locked" };
    case "refused":
      return { icon: UserX, colour: "text-destructive", text: "Refused, as it isn't shared with them" };
    case "wrong_password":
      return { icon: KeyRound, colour: "text-destructive", text: "Wrong password" };
    case "revealed":
      return { icon: Eye, colour: "text-brand", text: e.last_view ? "Viewed for the last time" : "Viewed" };
    case "downloaded":
      return { icon: Download, colour: "text-brand", text: `Started downloading ${file(e.file)}` };
    case "changed": {
      const changes = [
        e.expires_at !== null && `expires ${when(e.expires_at)}`,
        e.view_limit !== null && `can be viewed ${e.view_limit === 1 ? "once" : `${e.view_limit} times`} in all`,
      ].filter(Boolean);
      return { icon: SlidersHorizontal, text: `Made stricter: ${changes.join(", ")}` };
    }
    case "owner_opened":
      return {
        icon: e.file === null ? Eye : Download,
        text: `${e.file === null ? "Text shown" : `Started downloading ${file(e.file)}`} here, not counted as a view`,
      };
    case "revoked":
      return { icon: Flame, text: "Revoked" };
    case "destroyed":
      return { icon: Leaf, colour: "text-leaf-brown", text: REASONS[e.reason] };
    case "unreadable":
      return { icon: CircleHelp, text: "Something that can't be read any more" };
  }
}
