// A link's token, from `/s#<token>` (docs/PLAN.md §6). main.tsx imports this before anything else:
// the token is moved off the address and into sessionStorage, which survives a sign-in at the
// provider, before any other code can see it or send the address anywhere.

const KEY = "ironleaf:link";
const SIGNING_IN = "ironleaf:signing-in-for-link";

// Storage can be blocked. The link then works until the page is left.
let token: string | null = null;
const store = (change: (s: Storage) => void) => {
  try {
    change(sessionStorage);
  } catch {
    /* see above */
  }
};

function take(): boolean {
  if (location.pathname !== "/s" || location.hash.length < 2) return false;
  const found = location.hash.slice(1);
  token = found;
  history.replaceState(null, "", location.pathname + location.search);
  store((s) => s.setItem(KEY, found));
  return true;
}

store((s) => {
  token = s.getItem(KEY);
  // The server sends a failed sign-in to `/?sign_in=…`: one that began at a link goes back to it.
  const back = s.getItem(SIGNING_IN) !== null;
  s.removeItem(SIGNING_IN);
  if (back && location.pathname === "/" && new URLSearchParams(location.search).has("sign_in"))
    history.replaceState(null, "", `/s${location.search}`);
});
take();

// Another link pasted into the same tab changes only the fragment, which loads nothing by itself.
window.addEventListener("hashchange", () => {
  if (take()) location.reload();
});

export const linkToken = () => token;

/** Call just before leaving for the provider. */
export const signingInForLink = () => store((s) => s.setItem(SIGNING_IN, "1"));
