import { Link } from "wouter";

import { DeviceSettings } from "@/components/DeviceSettings";
import { NotifySettings } from "@/components/NotifySettings";
import { Section } from "@/components/Section";
import { VaultSettings } from "@/components/VaultSettings";
import { Button } from "@/components/ui/button";
import type { VaultState } from "@/lib/types";

export function Settings({ vault, onCode }: { vault: VaultState; onCode: (code: string) => void }) {
  return (
    <div className="space-y-10">
      <h1 className="text-xl font-semibold tracking-tight">Settings</h1>
      {vault === "unlocked" ? (
        <VaultSettings onCode={onCode} />
      ) : (
        <Section
          title="Vault"
          description={
            vault === "setup"
              ? "You need one to share secrets, not to open them."
              : "It's locked, so your links don't work. Unlock it to change how it opens."
          }
        >
          <Button asChild variant="outline" size="sm">
            <Link href={vault === "setup" ? "/setup" : "/"}>{vault === "setup" ? "Set up" : "Unlock"}</Link>
          </Button>
        </Section>
      )}
      <NotifySettings />
      <DeviceSettings />
    </div>
  );
}
