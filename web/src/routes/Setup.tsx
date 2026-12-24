// Choosing how to unlock the vault, before the first secret is created
// (docs/PLAN.md §4). Someone who only opens links never comes here.

import { ArrowLeft, Fingerprint, KeyRound, ShieldCheck } from "lucide-react";
import { type ReactNode, useState } from "react";
import { useLocation } from "wouter";

import { ErrorNote, Foot, Frame, Heading, LinkButton, Loading, ServerDown } from "@/components/Frame";
import { PassphraseForm } from "@/components/VaultParts";
import { Button } from "@/components/ui/button";
import type { VaultResult } from "@/lib/types";
import { useVaultAction, useVaultInfo, vaultApi } from "@/lib/vault";
import { addUnlockPasskey, passkeysSupported, vaultWithPasskey } from "@/lib/webauthn";

function Method(props: { icon: ReactNode; title: string; children: ReactNode; disabled?: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      disabled={props.disabled}
      onClick={props.onClick}
      className="hover:bg-accent hover:border-ring/40 focus-visible:ring-ring/50 flex w-full items-start gap-3 rounded-xl border p-3.5 text-left transition-colors outline-none focus-visible:ring-[3px] disabled:pointer-events-none disabled:opacity-50 [&>svg]:mt-0.5 [&>svg]:size-5 [&>svg]:shrink-0"
    >
      {props.icon}
      <span>
        <span className="block text-sm font-medium">{props.title}</span>
        <span className="text-muted-foreground mt-0.5 block text-[13px]">{props.children}</span>
      </span>
    </button>
  );
}

/** `onCode` gets the recovery code to show: this screen goes as soon as the vault exists. */
export function Setup({ onCode }: { onCode: (code: string) => void }) {
  const info = useVaultInfo();
  const [, navigate] = useLocation();
  const [step, setStep] = useState<"choose" | "passkey" | "passphrase">("choose");
  const act = useVaultAction<VaultResult>((r) => {
    if (r.recovery_code) onCode(r.recovery_code);
  });
  const go = (to: typeof step) => {
    act.reset();
    setStep(to);
  };
  const passkey = (run: () => Promise<VaultResult>) => act.mutate({ name: "passkey", run });

  if (!info.data)
    return info.isError ? <ServerDown error={info.error} onRetry={() => void info.refetch()} /> : <Loading />;
  const unfinished = info.data.passkeys.filter((p) => !p.unlocks);

  return (
    <Frame>
      <Heading icon={<ShieldCheck />} title="Set up your vault">
        What you share is encrypted with a key only you can unlock. After the server restarts, your links stop working
        until you unlock it again.
      </Heading>
      <div className="space-y-3">
        <ErrorNote error={act.error} />
        {step === "choose" && (
          <>
            <Method
              icon={<Fingerprint />}
              title="Use a passkey"
              disabled={!passkeysSupported()}
              onClick={() => go("passkey")}
            >
              {passkeysSupported()
                ? "Recommended. Your phone, computer or security key unlocks it with a touch."
                : "This browser can't use passkeys here."}
            </Method>
            <Method icon={<KeyRound />} title="Use a passphrase" onClick={() => go("passphrase")}>
              You type it each time. It works in every browser, also where passkeys don't.
            </Method>
            <p className="text-muted-foreground text-center text-[13px]">
              You can add the other later in Settings. Either way you also get a recovery code.
            </p>
          </>
        )}
        {step === "passkey" && (
          <>
            <Button size="lg" className="w-full" disabled={act.isPending} onClick={() => passkey(addUnlockPasskey)}>
              <Fingerprint /> {act.isPending ? "Waiting for your device…" : "Create a passkey"}
            </Button>
            <p className="text-muted-foreground text-center text-[13px]">
              Your device asks twice: once to create the passkey, once to unlock your vault with it. It's separate from the
              passkey you sign in with.
            </p>
            {unfinished.map((p) => (
              <Button
                key={p.id}
                variant="outline"
                className="w-full"
                disabled={act.isPending}
                onClick={() => passkey(() => vaultWithPasskey(p.id))}
              >
                <KeyRound /> Use “{p.name}”, added earlier
              </Button>
            ))}
            {act.isError && (
              <Button variant="ghost" className="w-full" onClick={() => go("passphrase")}>
                Use a passphrase instead
              </Button>
            )}
          </>
        )}
        {step === "passphrase" && (
          <PassphraseForm
            minChars={info.data.min_passphrase_chars}
            submitLabel="Set passphrase"
            busy={act.isPending}
            onSubmit={(p) => act.mutate({ name: "passphrase", run: () => vaultApi.setPassphrase(p) })}
          />
        )}
      </div>
      <Foot>
        <LinkButton onClick={() => (step === "choose" ? navigate("/") : go("choose"))}>
          <ArrowLeft /> {step === "choose" ? "Not now" : "Other options"}
        </LinkButton>
      </Foot>
    </Frame>
  );
}
