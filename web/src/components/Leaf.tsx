import { type CSSProperties, useId } from "react";
import { createPortal } from "react-dom";

import { isClosing, isLive, leafColour } from "@/lib/secrets";
import type { Secret } from "@/lib/types";
import { cn } from "@/lib/utils";

function Shape() {
  return (
    <>
      <path
        d="M16 2C9.5 7.5 6 12.5 6 17.5c0 5 4 8.5 10 8.5s10-3.5 10-8.5C26 12.5 22.5 7.5 16 2Z"
        fill="currentColor"
      />
      <path
        d="M16 9v21M16 16l-4.5-3.5M16 16l4.5-3.5M16 21.5l-5.5-3.5M16 21.5l5.5-3.5"
        stroke="var(--background)"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </>
  );
}

/** The Ironleaf mark. Its colour comes from the text colour around it. */
export function Leaf({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true" className={className}>
      <Shape />
    </svg>
  );
}

// Where pieces are missing, and where they lie.
const BITES = [
  [7, 13, 3.4],
  [25.5, 19, 3.8],
  [12, 26, 2.8],
  [17.5, 3.5, 2.6],
];
const CRUMBS = [
  [4.5, 28.5, 1.3],
  [10, 30.5, 0.9],
  [21.5, 30, 1.2],
  [27.5, 28, 0.8],
];

/** On the ground, and in pieces once `crumbled`. `falling` shows how it got there, once. */
export function FallenLeaf({
  crumbled = true,
  falling = false,
  className,
}: {
  crumbled?: boolean;
  falling?: boolean;
  className?: string;
}) {
  const id = useId();
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      data-falling={falling || undefined}
      className={cn("leaf-fallen text-leaf-brown overflow-visible", className)}
    >
      {crumbled && (
        <mask id={id} maskUnits="userSpaceOnUse" x="0" y="0" width="32" height="32">
          <rect width="32" height="32" fill="white" />
          {BITES.map(([x, y, r]) => (
            <circle key={x} cx={x} cy={y} r={r} fill="black" className="leaf-bite" />
          ))}
        </mask>
      )}
      <g className="leaf-body">
        <g mask={crumbled ? `url(#${id})` : undefined}>
          <Shape />
        </g>
      </g>
      {crumbled &&
        CRUMBS.map(([x, y, r]) => <circle key={x} cx={x} cy={y} r={r} fill="currentColor" className="leaf-crumb" />)}
    </svg>
  );
}

/** For this long after its end a secret's leaf is seen falling: a little more than the screens take to notice. */
const JUST_NOW = 35;

/** A secret's leaf: it turns as its time or views run out, falls when its link dies and crumbles with its contents. */
export function SecretLeaf({ s, now, className }: { s: Secret; now: number; className?: string }) {
  if (isLive(s, now)) return <Leaf className={cn("transition-colors duration-1000", leafColour(s, now), className)} />;
  if (isClosing(s, now)) return <FallenLeaf crumbled={false} className={className} />;
  return <FallenLeaf falling={now - (s.destroyed_at ?? s.expires_at) < JUST_NOW} className={className} />;
}

// Left (%), where it hangs when still (%), size (px), seconds to fall and how far into it, colour.
const DRIFTING: [number, number, number, number, number, string][] = [
  [8, 22, 22, 17, 3, "text-leaf-russet"],
  [27, 78, 16, 22, 15, "text-leaf-gold"],
  [46, 8, 14, 19, 9, "text-leaf-brown"],
  [66, 88, 20, 24, 20, "text-leaf-russet"],
  [81, 34, 16, 18, 6, "text-leaf-gold"],
  [93, 64, 24, 21, 12, "text-leaf-russet"],
];

/**
 * A few leaves behind a page where someone has to wait. `late`: only once that takes a while. In
 * the body, as an animated element around them would become the window they're fixed to.
 */
export function DriftingLeaves({ late = false }: { late?: boolean }) {
  return createPortal(
    <div aria-hidden="true" className={cn("leaf-drift", late && "leaf-drift-late")}>
      {DRIFTING.map(([left, top, size, seconds, into, colour]) => (
        <span
          key={left}
          className={colour}
          style={
            {
              left: `${left}%`,
              top: `${top}%`,
              width: size,
              "--turn": `${left * 4}deg`,
              "--fall": `${seconds}s`,
              "--into": `-${into}s`,
            } as CSSProperties
          }
        >
          <Leaf />
        </span>
      ))}
    </div>,
    document.body,
  );
}
