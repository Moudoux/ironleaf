// Notifications (/api/settings/notifications).

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "./api";
import { keys } from "./queries";
import type { NotifySettings, NotifySwitches } from "./types";

const PATH = "/api/settings/notifications";

export const useNotifySettings = () =>
  useQuery({
    queryKey: keys.notify,
    queryFn: () => api<NotifySettings>("GET", PATH),
    // How the last one went changes without anything happening here.
    staleTime: 0,
  });

/** Saves a token, or forgets it with null. */
export function useNotifyToken(onDone?: () => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (token: string | null) => api<NotifySettings>("PATCH", PATH, { token }),
    onSuccess: (s) => {
      qc.setQueryData(keys.notify, s);
      onDone?.();
    },
  });
}

/** Turns switches on and off. One after the other, and shown at once. */
export function useNotifySwitch() {
  const qc = useQueryClient();
  const mutationKey = ["notify-switch"];
  return useMutation({
    mutationKey,
    scope: { id: mutationKey[0] },
    mutationFn: (switches: Partial<NotifySwitches>) => api<NotifySettings>("PATCH", PATH, { switches }),
    onMutate: async (switches) => {
      await qc.cancelQueries({ queryKey: keys.notify });
      qc.setQueryData<NotifySettings>(
        keys.notify,
        (s) => s && { ...s, switches: { ...s.switches, ...switches } },
      );
    },
    // An answer doesn't know of those still waiting to be sent.
    onSettled: () => {
      if (qc.isMutating({ mutationKey }) === 1) return qc.invalidateQueries({ queryKey: keys.notify });
    },
  });
}

export function useNotifyTest() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api<NotifySettings>("POST", `${PATH}/test`),
    // A failure is the last outcome as well.
    onSettled: () => qc.invalidateQueries({ queryKey: keys.notify }),
  });
}
