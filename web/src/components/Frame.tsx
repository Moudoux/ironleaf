import { ArrowLeft } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "wouter";

import { DriftingLeaves, Leaf } from "@/components/Leaf";
import { Button } from "@/components/ui/button";
import { errorText } from "@/lib/utils";

/** A card in the middle of an otherwise empty page. */
export function Frame({ children }: { children: ReactNode }) {
  return (
    <main className="flex min-h-full items-center justify-center p-4 sm:p-6">
      <div className="row-enter bg-card w-full max-w-sm rounded-2xl border p-6 sm:p-8">{children}</div>
    </main>
  );
}

/** `icon` goes in a tile. `leaf` takes the place of the plain Ironleaf mark. */
export function Heading({
  icon,
  leaf = <Leaf className="text-brand size-12" />,
  title,
  children,
}: {
  icon?: ReactNode;
  leaf?: ReactNode;
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col items-center text-center last:mb-0">
      {icon ? (
        <div className="bg-brand-soft text-brand flex size-12 items-center justify-center rounded-2xl [&_svg]:size-5.5">
          {icon}
        </div>
      ) : (
        leaf
      )}
      <h1 className="mt-4 text-xl font-semibold tracking-tight text-balance">{title}</h1>
      {children && <p className="text-muted-foreground mt-1.5 text-sm text-pretty">{children}</p>}
    </div>
  );
}

/** Back to the list, above a page's title. */
export function Back() {
  return (
    <Link
      href="/"
      className="tap-area text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 inline-flex items-center gap-1.5 rounded-sm text-[13px] outline-none focus-visible:ring-2"
    >
      <ArrowLeft className="size-3.5" /> Your secrets
    </Link>
  );
}

/** Small links under a card's content. */
export function Foot({ children }: { children: ReactNode }) {
  return (
    <div className="text-muted-foreground mt-6 flex flex-wrap items-center justify-center gap-x-5 gap-y-4 text-[13px]">
      {children}
    </div>
  );
}

export function LinkButton({ onClick, children }: { onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="tap-area hover:text-foreground focus-visible:ring-ring/50 inline-flex items-center gap-1.5 rounded-sm underline-offset-4 outline-none hover:underline focus-visible:ring-2 [&_svg]:size-3.5"
    >
      {children}
    </button>
  );
}

/** `id` lets a field point at it with `aria-describedby`. */
export function ErrorNote({ error, id }: { error: unknown; id?: string }) {
  if (!error) return null;
  return (
    <p id={id} role="alert" className="bg-destructive/8 text-destructive rounded-md px-3 py-2 text-[13px]">
      {errorText(error)}
    </p>
  );
}

/** Shown only if loading takes a moment. */
export function Loading() {
  return (
    <div role="status" className="late-enter flex h-full flex-1 items-center justify-center p-10">
      <DriftingLeaves late />
      <Leaf className="leaf-sway text-brand size-12" />
      <span className="sr-only">Loading</span>
    </div>
  );
}

export function ServerDown({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  return (
    <Frame>
      <Heading title="Something went wrong">{errorText(error)}</Heading>
      <Button variant="outline" className="w-full" onClick={onRetry}>
        Try again
      </Button>
    </Frame>
  );
}
