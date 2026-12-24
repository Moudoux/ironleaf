import { XIcon } from "lucide-react";
import { Dialog as Primitive } from "radix-ui";
import type { ReactNode } from "react";

import { Button } from "@/components/ui/button";

/**
 * A dialog, in a portal. Clicking outside doesn't close it, since each of them asks for
 * something that would be lost; Escape, × and Cancel do.
 */
export function Dialog({
  open,
  onOpenChange,
  title,
  description,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: ReactNode;
  children: ReactNode;
}) {
  return (
    <Primitive.Root open={open} onOpenChange={onOpenChange}>
      <Primitive.Portal>
        <Primitive.Overlay className="fade-enter fixed inset-0 z-50 bg-black/50" />
        <Primitive.Content
          onInteractOutside={(e) => e.preventDefault()}
          className="fade-enter bg-background fixed top-1/2 left-1/2 z-50 max-h-[calc(100dvh-2rem)] w-[calc(100%-2rem)] max-w-md -translate-x-1/2 -translate-y-1/2 grid gap-4 overflow-y-auto rounded-xl border p-6 shadow-lg outline-none"
        >
          <div className="space-y-2">
            <Primitive.Title className="pr-6 text-lg leading-tight font-semibold">{title}</Primitive.Title>
            <Primitive.Description className="text-muted-foreground text-sm">{description}</Primitive.Description>
          </div>
          {children}
          <Primitive.Close className="focus-visible:ring-ring/50 absolute top-2 right-2 pointer-coarse:top-1.5 pointer-coarse:right-1.5 rounded-md p-2.5 pointer-coarse:p-3 opacity-70 outline-none hover:opacity-100 focus-visible:ring-[3px]">
            <XIcon className="size-4" />
            <span className="sr-only">Close</span>
          </Primitive.Close>
        </Primitive.Content>
      </Primitive.Portal>
    </Primitive.Root>
  );
}

/** The button that confirms, next to Cancel. */
export function DialogActions({ children }: { children: ReactNode }) {
  return (
    <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
      <Primitive.Close asChild>
        <Button variant="outline">Cancel</Button>
      </Primitive.Close>
      {children}
    </div>
  );
}
