import { MutationCache, QueryCache, QueryClient, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api, isLocked, isNotFound, isUnauthorized } from "./api";
import type { Device, Me } from "./types";

export const keys = { me: ["me"], vault: ["vault"], devices: ["devices"], secrets: ["secrets"], people: ["people"], limits: ["limits"], clips: ["clips"], clipText: ["clip-text"], notify: ["notify"] } as const;

export function makeQueryClient() {
  // The session ended or the vault was locked (in another tab, or by a restart):
  // ask who we are again, which shows the right screen.
  const recheck = (e: unknown) => {
    if (isUnauthorized(e) || isLocked(e)) void client.invalidateQueries({ queryKey: keys.me });
  };
  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({
      onError: (e, query) => {
        if (query.queryKey[0] !== keys.me[0]) recheck(e);
      },
    }),
    mutationCache: new MutationCache({ onError: recheck }),
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        retry: (n, e) => !isUnauthorized(e) && !isLocked(e) && !isNotFound(e) && n < 2,
      },
    },
  });
  return client;
}

export const useMe = () => useQuery({ queryKey: keys.me, queryFn: () => api<Me>("GET", "/api/me") });

export const useDevices = () =>
  useQuery({ queryKey: keys.devices, queryFn: () => api<Device[]>("GET", "/api/sessions") });

export function useSignOutDevice() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: number) => api<void>("DELETE", `/api/sessions/${id}`),
    onSettled: () => void qc.invalidateQueries({ queryKey: keys.devices }),
  });
}

/** Signs in or out. Nothing cached for one user may be shown to the next. */
function useSessionChange(path: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api<void>("POST", path),
    onSuccess: () => qc.resetQueries(),
  });
}

export const useSignOut = () => useSessionChange("/auth/logout");
export const useDevSignIn = () => useSessionChange("/auth/dev-login");
