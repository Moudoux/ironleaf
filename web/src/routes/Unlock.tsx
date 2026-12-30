import { ArrowLeft, Fingerprint, KeyRound, LifeBuoy, Lock, LogOut, Settings } from "lucide-react";
import { type FormEvent, useId, useState } from "react";
import { useLocation } from "wouter";

import { ErrorNote, Foot, Frame, Heading, LinkButton, Loading, ServerDown } from "@/components/Frame";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useSignOut } from "@/lib/queries";
import { useVaultAction, useVaultInfo, vaultApi } from "@/lib/vault";
import { passkeysSupported, vaultWithPasskey } from "@/lib/webauthn";

export function Unlock() {
  const info = useVaultInfo();
  const signOut = useSignOut();
  const act = useVaultAction();
  const [, navigate] = useLocation();
  const [recovering, setRecovering] = useState(false);
  const [passphrase, setPassphrase] = useState("");
  const [code, setCode] = useState("");
  const [resetting, setResetting] = useState(false);
  const errorId = useId();

  if (!info.data)
    return info.isError ? <ServerDown error={info.error} onRetry={() => void info.refetch()} /> : <Loading />;
  const hasPasskey = info.data.unlockers.some((u) => u.kind === "prf");
  const hasPassphrase = info.data.unlockers.some((u) => u.kind === "passphrase");
  const busy = (name: string) => act.isPending && act.variables.name === name;
  // A wrong passphrase or code marks its field and points it at the error.
  const invalid = (name: string) =>
    act.isError && act.variables.name === name ? { "aria-invalid": true, "aria-describedby": errorId } : {};
  const submit = (name: string, run: () => Promise<unknown>) => (e: FormEvent) => {
    e.preventDefault();
    if (!act.isPending) act.mutate({ name, run });
  };
  const show = (recovery: boolean) => {
    act.reset();
    setRecovering(recovery);
  };

  return (
    <Frame>
      <Heading icon={<Lock />} title="Unlock your vault">
        It locks when the server restarts or you choose “Lock now”. Until you unlock it, your links don't work.
      </Heading>
      <div className="space-y-3">
        <ErrorNote error={act.error} id={errorId} />
        <ErrorNote error={signOut.error} />
        {recovering ? (
          <form className="space-y-2.5" onSubmit={submit("recovery", () => vaultApi.unlockRecovery(code))}>
            <Input
              className="text-center font-mono"
              placeholder="XXXX-XXXX-XXXX-…"
              aria-label="Recovery code"
              autoComplete="off"
              autoCapitalize="characters"
              autoCorrect="off"
              spellCheck={false}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              autoFocus
              {...invalid("recovery")}
            />
            <Button type="submit" size="lg" className="w-full" disabled={act.isPending || !code.trim()}>
              <LifeBuoy /> {busy("recovery") ? "Unlocking…" : "Unlock with recovery code"}
            </Button>
            <p className="text-muted-foreground text-center text-[13px]">
              Afterwards, add a new passkey or passphrase in Settings.
            </p>
          </form>
        ) : (
          <>
            {hasPasskey && (
              <Button
                size="lg"
                className="w-full"
                disabled={act.isPending || !passkeysSupported()}
                onClick={() => act.mutate({ name: "passkey", run: () => vaultWithPasskey() })}
                autoFocus
              >
                <Fingerprint /> {busy("passkey") ? "Waiting for your device…" : "Unlock with passkey"}
              </Button>
            )}
            {hasPasskey && !passkeysSupported() && (
              <p className="text-muted-foreground text-center text-[13px]">This browser can't use passkeys here.</p>
            )}
            {hasPasskey && hasPassphrase && <p className="text-muted-foreground text-center text-[13px]">or</p>}
            {hasPassphrase && (
              <form className="space-y-2.5" onSubmit={submit("passphrase", () => vaultApi.unlockPassphrase(passphrase))}>
                <Input
                  type="password"
                  autoComplete="current-password"
                  placeholder="Passphrase"
                  aria-label="Passphrase"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  autoFocus={!hasPasskey}
                  {...invalid("passphrase")}
                />
                <Button
                  type="submit"
                  size="lg"
                  variant={hasPasskey ? "outline" : "default"}
                  className="w-full"
                  disabled={act.isPending || !passphrase}
                >
                  <KeyRound /> {busy("passphrase") ? "Unlocking…" : "Unlock with passphrase"}
                </Button>
              </form>
            )}
          </>
        )}
      </div>
      <Foot>
        {recovering ? (
          <LinkButton onClick={() => show(false)}>
            <ArrowLeft /> Back
          </LinkButton>
        ) : (
          <LinkButton onClick={() => show(true)}>Use recovery code</LinkButton>
        )}
        <LinkButton onClick={() => setResetting(true)}>Lost everything?</LinkButton>
        <LinkButton onClick={() => navigate("/settings")}>
          <Settings /> Settings
        </LinkButton>
        <LinkButton onClick={() => signOut.mutate()}>
          <LogOut /> Sign out
        </LinkButton>
      </Foot>
      <Dialog
        open={resetting}
        onOpenChange={setResetting}
        title="Erase and start over?"
        description="Without a passkey, passphrase or recovery code nobody can open your vault, so this is the only way forward. It destroys all your secrets and their logs, clears your clipboard, forgets your notification settings, and every link you've sent stops working for good."
      >
        <Reset phrase={info.data.reset_phrase} />
      </Dialog>
    </Frame>
  );
}

function Reset({ phrase }: { phrase: string }) {
  const [typed, setTyped] = useState("");
  // Once erased, the vault is no longer locked and this screen goes.
  const act = useVaultAction();
  const id = useId();
  const matches = typed.trim().toLowerCase() === phrase.toLowerCase();
  return (
    <form
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (matches && !act.isPending) act.mutate({ name: "reset", run: () => vaultApi.reset(typed) });
      }}
    >
      <div className="space-y-1.5">
        <label htmlFor={id} className="block text-sm">
          Type <strong className="font-medium break-all">{phrase}</strong> to confirm
        </label>
        <Input
          id={id}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          autoComplete="off"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          autoFocus
        />
      </div>
      <ErrorNote error={act.error} />
      <DialogActions>
        <Button type="submit" variant="destructive" disabled={act.isPending || !matches}>
          Erase and start over
        </Button>
      </DialogActions>
    </form>
  );
}
