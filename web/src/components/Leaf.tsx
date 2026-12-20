/** The Ironleaf mark. Its colour comes from the text colour around it. */
export function Leaf({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true" className={className}>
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
    </svg>
  );
}
