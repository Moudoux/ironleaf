import { ClipboardList, LogOut, Settings as SettingsIcon } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Link, Redirect, Route, Switch, useLocation } from "wouter";

import { ErrorNote, Loading, ServerDown } from "@/components/Frame";
import { Leaf } from "@/components/Leaf";
import { SaveRecoveryCode } from "@/components/VaultParts";
import { Button } from "@/components/ui/button";
import { isUnauthorized } from "@/lib/api";
import { EMPTY_DRAFT } from "@/lib/draft";
import { useMe, useSignOut } from "@/lib/queries";
import type { Me } from "@/lib/types";
import { Clipboard } from "@/routes/Clipboard";
import { Create } from "@/routes/Create";
import { Home } from "@/routes/Home";
import { Login } from "@/routes/Login";
import { Settings } from "@/routes/Settings";
import { SecretPage } from "@/routes/SecretPage";
import { Setup } from "@/routes/Setup";
import { Unlock } from "@/routes/Unlock";
import { View } from "@/routes/View";

/** A link's page comes before everything else: it works signed out, and with one's own vault locked. */
export function App() {
  const [location] = useLocation();
  return location === "/s" ? <View /> : <Main location={location} />;
}

function Main({ location }: { location: string }) {
  const me = useMe();
  // Shown once, so it is held here, above every screen that a refetch or a lost connection could
  // swap out, until it's been saved.
  const [code, setCode] = useState<string | null>(null);
  // What's typed for a new secret, held here for the same reason. Not for whoever signs in next.
  const [draft, setDraft] = useState(EMPTY_DRAFT);
  const signedOut = isUnauthorized(me.error);
  if (signedOut && draft !== EMPTY_DRAFT) setDraft(EMPTY_DRAFT);
  // The same for the clipboard's text.
  const [clip, setClip] = useState("");
  if (signedOut && clip !== "") setClip("");
  if (code !== null) return <SaveRecoveryCode code={code} onDone={() => setCode(null)} />;

  if (signedOut) return <Login />;
  // A failed refetch keeps what is on screen.
  if (!me.data) return me.isError ? <ServerDown error={me.error} onRetry={() => void me.refetch()} /> : <Loading />;

  const { vault } = me.data;
  // Settings stay open while locked, so a lost device can be signed out.
  if (vault === "locked" && location !== "/settings") return <Unlock />;
  return (
    <Switch>
      <Route path="/setup">{vault === "setup" ? <Setup onCode={setCode} /> : <Redirect to="/" replace />}</Route>
      <Route>
        <Page me={me.data}>
          <Switch>
            <Route path="/">
              <Home vault={vault} />
            </Route>
            <Route path="/new">
              {vault === "setup" ? <Redirect to="/setup" replace /> : <Create draft={draft} onChange={setDraft} />}
            </Route>
            <Route path="/clipboard">
              {vault === "setup" ? <Redirect to="/setup" replace /> : <Clipboard draft={clip} onDraft={setClip} />}
            </Route>
            <Route path="/secrets/:id">
              {/* More digits than a number holds exactly aren't an ID either. */}
              {({ id }) =>
                /^\d{1,15}$/.test(id) ? <SecretPage key={id} id={Number(id)} /> : <Redirect to="/" replace />
              }
            </Route>
            <Route path="/settings">
              <Settings vault={vault} onCode={setCode} />
            </Route>
            <Route>
              <Redirect to="/" replace />
            </Route>
          </Switch>
        </Page>
      </Route>
    </Switch>
  );
}

function Page({ me, children }: { me: Me; children: ReactNode }) {
  const signOut = useSignOut();
  return (
    <div className="mx-auto flex min-h-full w-full max-w-2xl flex-col px-4 sm:px-6">
      {/* The last icon, not the button around it, lines up with what's below. */}
      <header className="-mr-2 flex h-16 items-center gap-1 pointer-coarse:-mr-3 pointer-coarse:gap-0">
        <Link
          href="/"
          className="tap-area focus-visible:ring-ring/50 flex items-center gap-2 rounded-md font-semibold tracking-tight outline-none focus-visible:ring-[3px]"
        >
          <Leaf className="text-brand size-6" /> Ironleaf
        </Link>
        <span className="text-muted-foreground min-w-0 flex-1 truncate px-3 text-right text-[13px]">
          {me.name ?? me.email}
        </span>
        <Button asChild variant="ghost" size="icon-sm">
          <Link href="/clipboard" aria-label="Clipboard" title="Clipboard">
            <ClipboardList />
          </Link>
        </Button>
        <Button asChild variant="ghost" size="icon-sm">
          <Link href="/settings" aria-label="Settings" title="Settings">
            <SettingsIcon />
          </Link>
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Sign out"
          title="Sign out"
          disabled={signOut.isPending}
          onClick={() => signOut.mutate()}
        >
          <LogOut />
        </Button>
      </header>
      <ErrorNote error={signOut.error} />
      <main className="flex-1 pt-4 pb-16">{children}</main>
    </div>
  );
}
