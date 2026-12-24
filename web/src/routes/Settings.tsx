import { Link } from "wouter";

import { DeviceSettings } from "@/components/DeviceSettings";
import { Back } from "@/components/Frame";
import { NotifySettings } from "@/components/NotifySettings";
import { Section } from "@/components/Section";
import { VaultSettings } from "@/components/VaultSettings";
import { Button } from "@/components/ui/button";
import type { VaultState } from "@/lib/types";

export function Settings({ vault, onCode }: { vault: VaultState; onCode: (code: string) => void }) {
  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <Back />
        <h1 className="text-xl font-semibold tracking-tight">Settings</h1>
      </div>
      {vault === "unlocked" ? (
        <VaultSettings onCode={onCode} />
      ) : (
        <Section
          title="Vault"
          description={
            vault === "setup"
              ? "You need a vault to share secrets, but not to open the ones you're sent."
              : "It's locked, so your links don't work. Unlock it to use them again, or to change how it's unlocked."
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
