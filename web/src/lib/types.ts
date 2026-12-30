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

// notify.rs

/** Which notifications are sent, and `label`: whether they say which secret. */
export interface NotifySwitches {
  waiting: boolean;
  viewed: boolean;
  last_view: boolean;
  wrong_passwords: boolean;
  expired: boolean;
  recovery: boolean;
  label: boolean;
}

/** `GET` and `PATCH /api/settings/notifications` */
export interface NotifySettings {
  /** Where Switchboard is. Null: this server has no notifications. */
  url: string | null;
  /** One is saved. It's never shown again. */
  token: boolean;
  switches: NotifySwitches;
  /** How the last one went. Null if none was sent with this token since the server started. */
  last: { at: number; error: string | null } | null;
}

// secrets/routes.rs

export type Access = "link" | "users" | "chosen";

/** `GET /api/people`, and a secret's chosen people */
export interface Person {
  id: number;
  name: string | null;
  email: string | null;
}

/** A file's place in its list is its number. */
export interface FileInfo {
  name: string;
  /** As the uploader's browser had it; may be empty. */
  type: string;
  size: number;
}

/** `GET /api/limits`, in bytes but for `files` */
export interface Limits {
  text: number;
  files: number;
  secret: number;
  /** What the user still has room for. */
  left: number;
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
  /** Of its text and files together, in bytes. */
  size: number;
  /** How many, while they're there. */
  files: number;
  published_at: number;
  expires_at: number;
  destroyed_at: number | null;
  reason: "expired" | "views" | "revoked" | null;
}

/** `GET` and `PATCH /api/secrets/{id}` */
export interface SecretDetails extends Secret {
  /** Only while it's live. */
  link: string | null;
  /** Only while it's live. Each is at `/api/secrets/{id}/files/{n}`. */
  contents: FileInfo[];
  viewers: Person[];
}

/** What happened to a secret. Files are numbers, as their names are erased with them. */
type LogKind =
  | { event: "created" | "opened" | "locked" | "refused" | "wrong_password" | "revoked" | "unreadable" }
  | { event: "revealed"; last_view: boolean }
  | { event: "downloaded"; file: number }
  | { event: "changed"; expires_at: number | null; view_limit: number | null }
  /** The owner's own look: null for the text. */
  | { event: "owner_opened"; file: number | null }
  | { event: "destroyed"; reason: NonNullable<Secret["reason"]> };

export type LogEvent = LogKind & {
  id: number;
  at: number;
  /** More than 1 for repeats by one visitor, of which `at` was the first and `last` the last. */
  count: number;
  last: number;
  /** Null for what nobody did. */
  who: {
    you: boolean;
    /** Null if they weren't signed in. */
    person: Person | null;
    /** An IP address, or "Tailnet". */
    address: string | null;
    device: string | null;
  } | null;
};

/** `GET /api/secrets/{id}/log?before={event}` */
export interface LogPage {
  /** Newest first. */
  events: LogEvent[];
  /** There are older ones. */
  more: boolean;
  /** How many a log holds before some are dropped. */
  most: number;
}

/** `POST /api/secrets` */
export interface NewSecret {
  text: string;
  /** Sent after it, each to `PUT /api/secrets/{id}/files/{n}`. */
  files: FileInfo[];
  label?: string;
  /** Seconds. */
  lifetime: number;
  access: Access;
  viewers?: number[];
  password?: string;
  view_limit?: number;
}

// clips.rs

/** One of `GET /api/clips` */
export interface Clip {
  id: number;
  /** Null for a text, which is at `/api/clips/{id}/text`. A file is at `/api/clips/{id}/file`. */
  file: Pick<FileInfo, "name" | "type"> | null;
  /** In bytes. */
  size: number;
  added_at: number;
  expires_at: number;
}

/** `POST /api/clips`: a text, or a file that is sent after it. */
export type NewClip = ({ text: string } | { file: FileInfo }) & {
  /** Seconds. */
  lifetime: number;
};

// secrets/links.rs

/** `POST /api/link/open` */
export interface OpenedLink {
  status: "ready" | "sign_in" | "refused" | "locked";
  /** Only for someone who may view it. */
  facts?: {
    expires_at: number;
    password: boolean;
    last_view: boolean;
    files: number;
    /** Of everything in it, in bytes. */
    size: number;
    own: boolean;
  };
}

/** `POST /api/link/reveal` */
export interface RevealedSecret {
  /** Null if it only has files. */
  text: string | null;
  files: FileInfo[];
  /** That was the last view. */
  last_view: boolean;
  /** With files: each is at `/api/link/views/{view}/files/{n}`. */
  view?: string;
  /** With files: for how many seconds downloads can be started. */
  download_for?: number;
}
