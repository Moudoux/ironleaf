// First: it takes a link's token off the address.
import "@/lib/link";

import { QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "@/App";
import { makeQueryClient } from "@/lib/queries";
import { applyTheme } from "@/lib/theme";
import "@/index.css";

applyTheme();

// A tab opened before a deploy still runs the old build, whose hashed files
// are gone. When one fails to load, reload once to get the new build; the
// guard stops a loop if the file is missing for another reason.
window.addEventListener("vite:preloadError", (e) => {
  const key = "ironleaf:reloaded-for-chunk";
  if (Date.now() - Number(sessionStorage.getItem(key) ?? 0) < 60_000) return;
  sessionStorage.setItem(key, String(Date.now()));
  e.preventDefault();
  window.location.reload();
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={makeQueryClient()}>
      <App />
    </QueryClientProvider>
  </StrictMode>,
);
