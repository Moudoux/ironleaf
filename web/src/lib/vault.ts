// The vault API (/api/vault*).

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "./api";
import { keys } from "./queries";
import type { Ceremony, VaultInfo, VaultResult } from "./types";

const post = <T>(path: string, body?: unknown) => api<T>("POST", `/api/vault/${path}`, body);

export const vaultApi = {
  setPassphrase: (passphrase: string) => post<VaultResult>("passphrase", { passphrase }),
  unlockPassphrase: (passphrase: string) => post<VaultResult>("unlock/passphrase", { passphrase }),
  unlockRecovery: (code: string) => post<VaultResult>("unlock/recovery", { code }),
  newRecoveryCode: () => post<{ recovery_code: string }>("recovery"),
  lock: () => post<VaultResult>("lock"),
  reset: (confirm: string) => post<VaultResult>("reset", { confirm }),
  deleteUnlocker: (id: string) => api<void>("DELETE", `/api/vault/unlockers/${encodeURIComponent(id)}`),
  deletePasskey: (id: string) => api<void>("DELETE", `/api/vault/passkeys/${encodeURIComponent(id)}`),
  registerStart: () => post<Ceremony>("passkeys/register"),
  registerFinish: (body: { challenge_id: string; credential: unknown; name?: string }) =>
    post<{ passkey_id: string }>("passkeys/register/finish", body),
  passkeyStart: (passkey_id?: string) => post<Ceremony>("passkey/start", { passkey_id }),
  passkeyFinish: (body: { challenge_id: string; credential: unknown; prf?: string }) =>
    post<VaultResult>("passkey/finish", body),
};

export const useVaultInfo = () =>
  useQuery({ queryKey: keys.vault, queryFn: () => api<VaultInfo>("GET", "/api/vault") });

/**
 * A vault action, given as a name (to tell which button is busy) and what to do. Who we are and
 * the vault's details are asked again afterwards, which changes the screen when the state changed.
 */
export function useVaultAction<R = unknown>(onDone?: (result: R) => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (a: { name: string; run: () => Promise<R> }) => a.run(),
    onSuccess: onDone,
    onSettled: () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: keys.me }),
        qc.invalidateQueries({ queryKey: keys.vault }),
        // A reset forgets these, and a recovery code is told of.
        qc.invalidateQueries({ queryKey: keys.notify }),
      ]),
  });
}
