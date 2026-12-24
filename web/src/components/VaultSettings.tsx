// "Vault" in Settings: the ways to unlock it, and "Lock now".

import { Fingerprint, KeyRound, LifeBuoy, Lock, Plus, RefreshCw, Trash2 } from "lucide-react";
import { type ReactNode, useState } from "react";

import { ErrorNote } from "@/components/Frame";
import { Section } from "@/components/Section";
import { PassphraseForm } from "@/components/VaultParts";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import type { VaultInfo } from "@/lib/types";
import { ago } from "@/lib/utils";
import { useVaultAction, useVaultInfo, vaultApi } from "@/lib/vault";
import { addUnlockPasskey, passkeysSupported, vaultWithPasskey } from "@/lib/webauthn";

type Row = {
  id: string;
  icon: ReactNode;
  title: string;
  detail: string;
  /** Asks before it goes. */
  question?: string;
  /** What removing it means. */
  loss?: string;
  remove?: () => Promise<void>;
  /** Opens the vault, so the last one of these can't go. */
  unlocks?: boolean;
  /** Set for a passkey that can't unlock yet. */
  enrol?: () => Promise<unknown>;
};

/** `kind`, if the title doesn't say what it is. */
const used = (r: { created_at: number; last_used_at: number | null }, kind?: string) =>
  `${kind ? `${kind}, added` : "Added"} ${ago(r.created_at)}, ${r.last_used_at ? `last used ${ago(r.last_used_at)}` : "not used yet"}`;

function rows(info: VaultInfo): Row[] {
  const unlockers = info.unlockers.map((u): Row => {
    const { id, passkey_id } = u;
    if (passkey_id !== null)
      return {
        id,
        icon: <Fingerprint />,
        title: u.name ?? "Passkey",
        detail: used(u, "Passkey"),
        question: `Remove the passkey “${u.name ?? "Passkey"}”?`,
        unlocks: true,
        remove: () => vaultApi.deletePasskey(passkey_id),
      };
    if (u.kind === "passphrase")
      return {
        id,
        icon: <KeyRound />,
        title: "Passphrase",
        detail: used(u),
        question: "Remove your passphrase?",
        unlocks: true,
        remove: () => vaultApi.deleteUnlocker(id),
      };
    return { id, icon: <LifeBuoy />, title: "Recovery code", detail: used(u) };
  });
  // Created, but the second touch never happened.
  const unfinished = info.passkeys
    .filter((p) => !p.unlocks)
    .map(
      (p): Row => ({
        id: p.id,
        icon: <Fingerprint />,
        title: p.name,
        detail: "Passkey, can't unlock your vault yet",
        question: `Remove the passkey “${p.name}”?`,
        loss: "It was never set up to unlock your vault, so nothing else changes.",
        remove: () => vaultApi.deletePasskey(p.id),
        enrol: () => vaultWithPasskey(p.id),
      }),
    );
  return [...unlockers, ...unfinished];
}

const DESCRIPTION =
  "Your secrets are encrypted with a key only you can unlock. It stays unlocked, even after you sign out, until you lock it or the server restarts. While it's locked, your links don't work.";

/** `onCode` gets a new recovery code to show. */
export function VaultSettings({ onCode }: { onCode: (code: string) => void }) {
  const info = useVaultInfo();
  const act = useVaultAction();
  const [dialog, setDialog] = useState<"passphrase" | "recovery" | null>(null);
  const [removing, setRemoving] = useState<Row | null>(null);
  if (!info.data)
    return (
      <Section title="Vault" description={DESCRIPTION}>
        <ErrorNote error={info.error} />
      </Section>
    );

  const list = rows(info.data);
  const onlyOne = list.filter((r) => r.unlocks).length <= 1;
  const hasPassphrase = info.data.unlockers.some((u) => u.kind === "passphrase");
  const close = (open: boolean) => {
    if (!open) setDialog(null);
  };

  return (
    <Section
      title="Vault"
      action={
        <Button
          size="sm"
          variant="outline"
          disabled={act.isPending}
          onClick={() => act.mutate({ name: "lock", run: vaultApi.lock })}
        >
          <Lock /> Lock now
        </Button>
      }
      description={DESCRIPTION}
    >
      <ErrorNote error={act.error} />
      <ul className="bg-card divide-y rounded-xl border">
        {list.map((r) => (
          <li key={r.id} className="flex items-center gap-3 px-4 py-3 sm:px-5">
            <span className="text-muted-foreground [&_svg]:size-4.5">{r.icon}</span>
            <div className="min-w-0 flex-1">
              <div className="truncate text-sm font-medium">{r.title}</div>
              <div className="text-muted-foreground text-[13px]">{r.detail}</div>
            </div>
            {r.enrol && (
              <Button
                size="sm"
                variant="outline"
                disabled={act.isPending || !passkeysSupported()}
                onClick={() => act.mutate({ name: "passkey", run: r.enrol! })}
              >
                Finish
              </Button>
            )}
            {r.remove && !(r.unlocks && onlyOne) && (
              <Button
                variant="ghost"
                size="icon-sm"
                className="-mr-2 pointer-coarse:-mr-3"
                aria-label={`Remove ${r.title}`}
                title="Remove"
                disabled={act.isPending}
                onClick={() => setRemoving(r)}
              >
                <Trash2 />
              </Button>
            )}
          </li>
        ))}
      </ul>
      {onlyOne && (
        <p className="text-muted-foreground text-[13px]">
          To remove your only passkey or passphrase, add another way to unlock first.
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={act.isPending || !passkeysSupported()}
          onClick={() => act.mutate({ name: "passkey", run: () => addUnlockPasskey() })}
        >
          <Plus /> {act.isPending && act.variables.name === "passkey" ? "Waiting for your device…" : "Add a passkey"}
        </Button>
        <Button size="sm" variant="outline" onClick={() => setDialog("passphrase")}>
          <KeyRound /> {hasPassphrase ? "Change passphrase" : "Set a passphrase"}
        </Button>
        <Button size="sm" variant="outline" onClick={() => setDialog("recovery")}>
          <RefreshCw /> New recovery code
        </Button>
      </div>
      {!passkeysSupported() && (
        <p className="text-muted-foreground text-[13px]">This browser can't use passkeys here.</p>
      )}

      <Dialog
        open={dialog === "passphrase"}
        onOpenChange={close}
        title={hasPassphrase ? "Change your passphrase" : "Set a passphrase"}
        description={
          hasPassphrase
            ? "The new passphrase replaces the old one, which stops working."
            : "It unlocks your vault in any browser, including ones whose passkeys can't."
        }
      >
        <NewPassphrase minChars={info.data.min_passphrase_chars} onDone={() => setDialog(null)} />
      </Dialog>
      <Dialog
        open={dialog === "recovery"}
        onOpenChange={close}
        title="Make a new recovery code?"
        description="Your current one stops working as soon as the new one is made. The new one is shown once."
      >
        <Confirm label="Make a new code" run={vaultApi.newRecoveryCode} onDone={(r) => onCode(r.recovery_code)} />
      </Dialog>
      <Dialog
        open={removing !== null}
        onOpenChange={(open) => !open && setRemoving(null)}
        title={removing?.question ?? ""}
        description={removing?.loss ?? "It won't be able to unlock your vault any more."}
      >
        {removing?.remove && (
          <Confirm label="Remove" destructive run={removing.remove} onDone={() => setRemoving(null)} />
        )}
      </Dialog>
    </Section>
  );
}

function NewPassphrase({ minChars, onDone }: { minChars: number; onDone: () => void }) {
  const set = useVaultAction(onDone);
  return (
    <>
      <ErrorNote error={set.error} />
      <PassphraseForm
        actions={(submit) => <DialogActions>{submit}</DialogActions>}
        minChars={minChars}
        submitLabel="Save passphrase"
        busy={set.isPending}
        onSubmit={(p) => set.mutate({ name: "passphrase", run: () => vaultApi.setPassphrase(p) })}
      />
    </>
  );
}

function Confirm<R>({
  label,
  destructive,
  run,
  onDone,
}: {
  label: string;
  destructive?: boolean;
  run: () => Promise<R>;
  onDone: (r: R) => void;
}) {
  const act = useVaultAction<R>(onDone);
  return (
    <>
      <ErrorNote error={act.error} />
      <DialogActions>
        <Button
          variant={destructive ? "destructive" : "default"}
          disabled={act.isPending}
          onClick={() => act.mutate({ name: "confirm", run })}
        >
          {label}
        </Button>
      </DialogActions>
    </>
  );
}
