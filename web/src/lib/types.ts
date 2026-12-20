// The server's JSON, by hand: change both together. Times are Unix seconds.

export type VaultState = "setup" | "locked" | "unlocked";

/** `GET /api/me` (auth/mod.rs) */
export interface Me {
  email: string | null;
  name: string | null;
  vault: VaultState;
}

/** `GET /api/sessions` (auth/sessions.rs) */
export interface Device {
  id: number;
  /** "Firefox on Linux", if the browser could be told. */
  device_name: string | null;
  created_at: number;
  last_used_at: number;
  expires_at: number;
  current: boolean;
}

// vault/routes.rs

export interface Unlocker {
  id: string;
  kind: "prf" | "passphrase" | "recovery";
  passkey_id: string | null;
  /** The passkey's name, for passkeys. */
  name: string | null;
  created_at: number;
  last_used_at: number | null;
}

export interface VaultPasskey {
  id: string;
  name: string;
  /** False for a passkey that was created but never made to unlock. */
  unlocks: boolean;
  created_at: number;
  last_used_at: number | null;
}

export interface VaultInfo {
  state: VaultState;
  unlockers: Unlocker[];
  passkeys: VaultPasskey[];
  min_passphrase_chars: number;
  /** What to type to confirm "erase and start over". */
  reset_phrase: string;
}

export interface VaultResult {
  state: VaultState;
  /** Only from the call that created the vault: shown once. */
  recovery_code?: string | null;
}

export interface Ceremony {
  challenge_id: string;
  options: { publicKey: unknown };
}
