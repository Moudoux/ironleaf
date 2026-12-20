import { Link } from "wouter";

import { Leaf } from "@/components/Leaf";
import { Button } from "@/components/ui/button";
import type { VaultState } from "@/lib/types";

/** The list of secrets, once there are any (docs/PLAN.md §14, milestone 3). */
export function Home({ vault }: { vault: VaultState }) {
  return (
    <div className="flex flex-col items-center gap-3 py-16 text-center">
      <Leaf className="text-leaf-green size-12" />
      <h1 className="text-xl font-semibold tracking-tight">Nothing shared yet</h1>
      {vault === "setup" ? (
        <>
          <p className="text-muted-foreground max-w-sm text-sm">
            Before you share your first secret, choose how to unlock the key that protects it.
          </p>
          <Button asChild className="mt-2">
            <Link href="/setup">Set up your vault</Link>
          </Button>
        </>
      ) : (
        <p className="text-muted-foreground max-w-sm text-sm">
          Your vault is unlocked and ready. Creating secrets is the next thing to be built.
        </p>
      )}
    </div>
  );
}
