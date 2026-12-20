// The page behind a link, `/s` (docs/PLAN.md §6). It works without an account, so it never goes
// through the app's own sign-in, setup or unlock screens.

import { useMutation, useQuery } from "@tanstack/react-query";
import { Eye, KeyRound, Lock, LogOut, TriangleAlert, UserX } from "lucide-react";
import { type FormEvent, useId, useState } from "react";

import { ErrorNote, Foot, Frame, Heading, LinkButton, Loading, ServerDown } from "@/components/Frame";
import { DriftingLeaves, FallenLeaf, Leaf } from "@/components/Leaf";
import { CopyButton, DownloadLink, FileList, SecretText } from "@/components/SecretParts";
import { SignIn } from "@/components/SignIn";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ApiError, api, isNotFound } from "@/lib/api";
import { linkToken, signingInForLink } from "@/lib/link";
import { useMe, useSignOut } from "@/lib/queries";
import { useNow } from "@/lib/secrets";
import type { OpenedLink, RevealedSecret } from "@/lib/types";
import { count, duration, fileSize, when } from "@/lib/utils";

const CHECK_AGAIN = 30_000;

/** With when its downloads end, by this device's clock, which may differ from the server's. */
type Shown = RevealedSecret & { until: number };

export function View() {
  const token = linkToken();
  // Held here, above everything the link's state can swap out: once revealed it may be gone from
  // the server.
  const [revealed, setRevealed] = useState<Shown | null>(null);
  const link = useQuery({
    queryKey: ["link"],
    queryFn: () => api<OpenedLink>("POST", "/api/link/open", { token }),
    enabled: token !== null && revealed === null,
    // Only while the page is visible.
    refetchInterval: (q) => (q.state.data?.status === "locked" ? CHECK_AGAIN : false),
    staleTime: 0,
  });

  if (revealed) return <Revealed secret={revealed} />;
  if (token === null)
    return (
      <Frame>
        <Heading title="Nothing to open">Open the link you were sent again, all of it.</Heading>
      </Frame>
    );
  if (isNotFound(link.error)) return <Gone />;
  if (!link.data)
    return link.isError ? <ServerDown error={link.error} onRetry={() => void link.refetch()} /> : <Loading />;

  switch (link.data.status) {
    case "sign_in":
      return (
        <Frame>
          <Heading icon={<KeyRound />} title="Sign in to open this">
            Someone shared a secret that only people with an account here can view.
          </Heading>
          <SignIn onLeave={signingInForLink} />
        </Frame>
      );
    case "refused":
      return <Refused />;
    case "locked":
      return (
        <Frame>
          <DriftingLeaves />
          <Heading icon={<Lock />} title="This secret is locked right now">
            Ask the person who sent it to unlock Ironleaf. This page checks again every 30 seconds.
          </Heading>
          <Button
            variant="outline"
            className="w-full"
            disabled={link.isFetching}
            onClick={() => void link.refetch()}
          >
            Check now
          </Button>
          {link.data.facts && <Expiry at={link.data.facts.expires_at} />}
        </Frame>
      );
    case "ready":
      return (
        <Ready
          token={token}
          facts={link.data.facts!}
          onRevealed={(r) => setRevealed({ ...r, until: Math.floor(Date.now() / 1000) + (r.download_for ?? 0) })}
          onChanged={() => void link.refetch()}
        />
      );
  }
}

function Expiry({ at }: { at: number }) {
  const now = useNow();
  return (
    <p className="text-muted-foreground mt-4 text-center text-[13px]" title={when(at)}>
      {at > now ? `It destroys itself in ${duration(at - now)}.` : "Its time is up."}
    </p>
  );
}

/** The same for every kind of dead link, as the server doesn't say which it is. */
function Gone() {
  return (
    <Frame>
      <div className="flex flex-col items-center text-center">
        <FallenLeaf className="size-12" />
        <h1 className="mt-4 text-xl font-semibold tracking-tight">There's no secret here</h1>
        <p className="text-muted-foreground mt-1.5 text-sm">
          It may have expired, been viewed for the last time or been taken back, or the link isn't complete. Ask the
          person who sent it for a new one.
        </p>
      </div>
    </Frame>
  );
}

function Refused() {
  const me = useMe();
  const signOut = useSignOut();
  const who = me.data?.email ?? me.data?.name;
  return (
    <Frame>
      <Heading icon={<UserX />} title="This isn't shared with you">
        {who ? (
          <>
            You're signed in as <span className="text-foreground wrap-anywhere">{who}</span>, who isn't one of the people
            it's for.
          </>
        ) : (
          "Your account isn't one of those it's for."
        )}
      </Heading>
      <ErrorNote error={signOut.error} />
      <Button variant="outline" className="w-full" disabled={signOut.isPending} onClick={() => signOut.mutate()}>
        <LogOut /> Use another account
      </Button>
    </Frame>
  );
}

function Ready({
  token,
  facts,
  onRevealed,
  onChanged,
}: {
  token: string;
  facts: NonNullable<OpenedLink["facts"]>;
  onRevealed: (r: RevealedSecret) => void;
  onChanged: () => void;
}) {
  const [password, setPassword] = useState("");
  const id = useId();
  const reveal = useMutation({
    mutationFn: () =>
      api<RevealedSecret>("POST", "/api/link/reveal", { token, password: facts.password ? password : undefined }),
    // The answer must not outlive this page's own state.
    gcTime: 0,
    onSuccess: onRevealed,
    onError: (e) => {
      // Something other than the password is in the way now: show what.
      if (e instanceof ApiError && [401, 403, 404, 423].includes(e.status)) onChanged();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!reveal.isPending && (!facts.password || password)) reveal.mutate();
  };
  return (
    <Frame>
      <Heading title="Someone shared a secret with you">
        {facts.password ? "It has a password, which they should have sent you another way." : "Reveal it when you're ready for it."}
        {facts.files > 0 && ` It has ${count(facts.files, "file")}, ${fileSize(facts.size)} in all.`}
      </Heading>
      <form className="space-y-3" onSubmit={submit}>
        {facts.last_view && (
          <p className="bg-warn/15 flex items-start gap-2.5 rounded-md px-3 py-2 text-[13px]">
            <TriangleAlert className="mt-0.5 size-4 shrink-0" />
            <span>
              {facts.files > 0
                ? "You can reveal it only once, and then have 15 minutes to start downloading. Open it on the device where you want to keep the files."
                : "You can reveal it only once. It's destroyed as soon as you do, so be ready to keep what you need."}
            </span>
          </p>
        )}
        {facts.own && (
          <p className="bg-muted rounded-md px-3 py-2 text-[13px]">
            You shared this yourself. Revealing it here uses a view; looking at it from{" "}
            <a href="/" className="font-medium underline underline-offset-4">
              your secrets
            </a>{" "}
            doesn't.
          </p>
        )}
        <ErrorNote error={reveal.error} id={`${id}-error`} />
        {facts.password && (
          <div className="space-y-1.5">
            <label htmlFor={id} className="block text-sm font-medium">
              Password
            </label>
            <Input
              id={id}
              type="password"
              autoComplete="off"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              aria-invalid={reveal.isError || undefined}
              aria-describedby={reveal.isError ? `${id}-error` : undefined}
              autoFocus
            />
          </div>
        )}
        <Button type="submit" size="lg" className="w-full" disabled={reveal.isPending || (facts.password && !password)}>
          <Eye /> {reveal.isPending ? "Revealing…" : "Reveal the secret"}
        </Button>
      </form>
      <Expiry at={facts.expires_at} />
    </Frame>
  );
}

function Revealed({ secret }: { secret: Shown }) {
  const now = useNow();
  const left = secret.until - now;
  const files = secret.files.length;
  return (
    <main className="mx-auto flex min-h-full w-full max-w-2xl flex-col justify-center p-4 sm:p-6">
      <div className="bg-card rounded-2xl border p-5 sm:p-8">
        <div className="mb-4 flex items-center gap-2.5">
          {secret.last_view && files === 0 ? (
            <FallenLeaf falling className="size-7 shrink-0" />
          ) : (
            <Leaf className={secret.last_view ? "text-leaf-brown size-7" : "text-leaf-green size-7"} />
          )}
          <h1 className="text-lg font-semibold tracking-tight">The secret</h1>
        </div>
        {secret.text !== null && (
          <>
            <SecretText text={secret.text} />
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <CopyButton text={secret.text} primary />
            </div>
          </>
        )}
        {files > 0 && (
          <div className="mt-5 space-y-2 first:mt-0">
            <FileList
              files={secret.files}
              action={(f, n) =>
                left > 0 && <DownloadLink href={`/api/link/views/${secret.view}/files/${n}`} name={f.name} />
              }
            />
            <p className="text-muted-foreground text-[13px]">
              {left > 0
                ? `You can start downloading for another ${duration(left)}.`
                : "The time to download is over."}
              {left <= 0 && !secret.last_view && " Open the link again for more, which uses another view."}
            </p>
          </div>
        )}
        <p role="status" className="text-muted-foreground mt-4 text-[13px]">
          {secret.last_view
            ? files > 0
              ? "That was the last view. You can't get back here once you close or reload this page."
              : "That was the last view, and the secret is destroyed. It's gone when you close or reload this page."
            : "It disappears when you close or reload this page."}
        </p>
      </div>
      <Foot>
        <LinkButton onClick={() => location.reload()}>Done, hide it</LinkButton>
      </Foot>
    </main>
  );
}
