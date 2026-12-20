import { LogOut, Settings as SettingsIcon } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Link, Redirect, Route, Switch, useLocation } from "wouter";

import { Loading, ServerDown } from "@/components/Frame";
import { Leaf } from "@/components/Leaf";
import { SaveRecoveryCode } from "@/components/VaultParts";
import { Button } from "@/components/ui/button";
import { isUnauthorized } from "@/lib/api";
import { useMe, useSignOut } from "@/lib/queries";
import type { Me } from "@/lib/types";
import { Home } from "@/routes/Home";
import { Login } from "@/routes/Login";
import { Settings } from "@/routes/Settings";
import { Setup } from "@/routes/Setup";
import { Unlock } from "@/routes/Unlock";

export function App() {
  const me = useMe();
  const [location] = useLocation();
  // Shown once, so it is held here, above every screen that a refetch or a lost connection could
  // swap out, until it's been saved.
  const [code, setCode] = useState<string | null>(null);
  if (code !== null) return <SaveRecoveryCode code={code} onDone={() => setCode(null)} />;

  if (isUnauthorized(me.error)) return <Login />;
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
      <header className="flex h-16 items-center gap-1">
        <Link
          href="/"
          className="focus-visible:ring-ring/50 flex items-center gap-2 rounded-md font-semibold tracking-tight outline-none focus-visible:ring-[3px]"
        >
          <Leaf className="text-brand size-6" /> Ironleaf
        </Link>
        <span className="text-muted-foreground min-w-0 flex-1 truncate px-3 text-right text-[13px]">
          {me.name ?? me.email}
        </span>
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
      <main className="flex-1 pt-4 pb-16">{children}</main>
    </div>
  );
}
