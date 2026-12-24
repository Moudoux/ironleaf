import { Monitor } from "lucide-react";

import { ErrorNote } from "@/components/Frame";
import { Section } from "@/components/Section";
import { Button } from "@/components/ui/button";
import { useDevices, useSignOutDevice } from "@/lib/queries";
import { ago } from "@/lib/utils";

/** Where you're signed in. Works while the vault is locked. */
export function DeviceSettings() {
  const devices = useDevices();
  const signOut = useSignOutDevice();
  return (
    <Section
      title="Signed-in devices"
      description="Each one stays signed in for 7 days. Signing a device out doesn't lock your vault."
    >
      <ErrorNote error={signOut.error ?? devices.error} />
      {devices.data && (
        <ul className="bg-card divide-y rounded-xl border">
          {devices.data.map((d) => (
            <li key={d.id} className="flex items-center gap-3 px-4 py-3 sm:px-5">
              <Monitor className="text-muted-foreground size-4.5 shrink-0" />
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium">{d.device_name ?? "Unknown browser"}</div>
                <div className="text-muted-foreground text-[13px]">
                  {d.current ? "This device" : `Last used ${ago(d.last_used_at)}`}, signed in {ago(d.created_at)}
                </div>
              </div>
              {!d.current && (
                <Button size="sm" variant="outline" disabled={signOut.isPending} onClick={() => signOut.mutate(d.id)}>
                  Sign out
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
