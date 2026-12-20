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

// secrets/routes.rs

export type Access = "link" | "users" | "chosen";

/** `GET /api/people`, and a secret's chosen people */
export interface Person {
  id: number;
  name: string | null;
  email: string | null;
}

/** One of `GET /api/secrets` */
export interface Secret {
  id: number;
  /** `closing`: its last view is used, but that view's downloads may finish. */
  state: "live" | "closing" | "destroyed";
  label: string | null;
  access: Access;
  has_password: boolean;
  views: number;
  /** Null: only time ends it. */
  view_limit: number | null;
  /** Bytes. */
  size: number;
  published_at: number;
  expires_at: number;
  destroyed_at: number | null;
  reason: "expired" | "views" | "revoked" | null;
}

/** `GET` and `PATCH /api/secrets/{id}` */
export interface SecretDetails extends Secret {
  /** Only while it's live. */
  link: string | null;
  viewers: Person[];
}

/** `POST /api/secrets` */
export interface NewSecret {
  text: string;
  label?: string;
  /** Seconds. */
  lifetime: number;
  access: Access;
  viewers?: number[];
  password?: string;
  view_limit?: number;
}

// secrets/links.rs

/** `POST /api/link/open` */
export interface OpenedLink {
  status: "ready" | "sign_in" | "refused" | "locked";
  /** Only for someone who may view it. */
  facts?: {
    expires_at: number;
    password: boolean;
    last_view: boolean;
    own: boolean;
  };
}

/** `POST /api/link/reveal` */
export interface RevealedSecret {
  text: string;
  /** That was the last view. */
  destroyed: boolean;
}
