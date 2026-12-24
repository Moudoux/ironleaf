// Pieces shared by the setup and unlock screens and the settings.

import { Download, KeyRound, LifeBuoy } from "lucide-react";
import { type ReactNode, useId, useState } from "react";

import { Frame, Heading } from "@/components/Frame";
import { CopyButton } from "@/components/SecretParts";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/choice";
import { Input } from "@/components/ui/input";

/** Shows a new recovery code, once, and makes sure it was saved. */
export function SaveRecoveryCode({ code, onDone }: { code: string; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const download = () => {
    const text = `Ironleaf recovery code\n${location.origin}\n\n${code}\n\nIt unlocks your vault if you lose your passkeys and passphrase. Keep it somewhere safe.\n`;
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "ironleaf-recovery-code.txt";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };
  return (
    <Frame>
      <Heading icon={<LifeBuoy />} title="Save your recovery code">
        If you lose your passkeys and passphrase, only this code opens your vault. Nobody can recover it for you, and
        it's shown only now.
      </Heading>
      <div className="space-y-4">
        <div
          role="group"
          aria-label="Recovery code"
          className="bg-muted/60 rounded-lg border px-3 py-3 text-center font-mono text-[15px] font-medium tracking-wide text-balance select-all"
        >
          {code}
        </div>
        <div className="flex flex-wrap justify-center gap-2">
          <CopyButton text={code} />
          <Button variant="outline" size="sm" onClick={download}>
            <Download /> Download
          </Button>
        </div>
        <Checkbox checked={saved} onChange={setSaved}>
          I've saved it somewhere safe, like in a password manager or on paper.
        </Checkbox>
        <Button size="lg" className="w-full" disabled={!saved} onClick={onDone}>
          Continue
        </Button>
      </div>
    </Frame>
  );
}

/** A new passphrase, typed twice. `actions` puts the button that saves it among others. */
export function PassphraseForm({
  minChars,
  submitLabel,
  busy,
  actions,
  onSubmit,
}: {
  minChars: number;
  submitLabel: string;
  busy: boolean;
  actions?: (submit: ReactNode) => ReactNode;
  onSubmit: (passphrase: string) => void;
}) {
  const [pass, setPass] = useState("");
  const [again, setAgain] = useState("");
  // Counted as the server does: characters, not UTF-16 units.
  const long = [...pass].length >= minChars;
  const differs = again !== "" && pass !== again;
  const id = useId();
  const submit = (
    <Button
      type="submit"
      size={actions ? "default" : "lg"}
      className={actions ? undefined : "w-full"}
      disabled={busy || !long || pass !== again}
    >
      <KeyRound /> {busy ? "Saving…" : submitLabel}
    </Button>
  );
  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (long && pass === again && !busy) onSubmit(pass);
      }}
    >
      <div className="space-y-1.5">
        <label htmlFor={`${id}-pass`} className="block text-sm font-medium">
          Passphrase
        </label>
        <Input
          id={`${id}-pass`}
          type="password"
          autoComplete="new-password"
          value={pass}
          onChange={(e) => setPass(e.target.value)}
          aria-describedby={`${id}-hint`}
          autoFocus
        />
      </div>
      <div className="space-y-1.5">
        <label htmlFor={`${id}-again`} className="block text-sm font-medium">
          Type it again
        </label>
        <Input
          id={`${id}-again`}
          type="password"
          autoComplete="new-password"
          value={again}
          onChange={(e) => setAgain(e.target.value)}
          aria-invalid={differs || undefined}
          aria-describedby={differs ? `${id}-differs` : undefined}
        />
      </div>
      <p id={`${id}-hint`} className="text-muted-foreground text-[13px]">
        At least {minChars} characters. Four or more random words are easy to remember and hard to guess.
      </p>
      {differs && (
        <p id={`${id}-differs`} className="text-destructive text-[13px]">
          The two passphrases don't match.
        </p>
      )}
      {actions ? actions(submit) : submit}
    </form>
  );
}
