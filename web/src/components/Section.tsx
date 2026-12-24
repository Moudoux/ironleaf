import { type ReactNode, useId } from "react";

/** One part of a page, under its title. */
export function Section({
  title,
  description,
  action,
  children,
}: {
  title: string;
  description: string;
  action?: ReactNode;
  children?: ReactNode;
}) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="space-y-4">
      <div className="space-y-1">
        <div className="flex items-center justify-between gap-3">
          <h2 id={id} className="text-[15px] font-semibold tracking-tight">
            {title}
          </h2>
          {action}
        </div>
        <p className="text-muted-foreground text-sm text-pretty">{description}</p>
      </div>
      {children}
    </section>
  );
}
