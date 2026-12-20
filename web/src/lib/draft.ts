import { DEFAULT_LIFETIME, type Lifetime } from "./lifetime";
import type { Access } from "./types";

/** What has been filled in so far. */
export interface Draft {
  text: string;
  files: File[];
  label: string;
  lifetime: Lifetime;
  access: Access;
  viewers: number[];
  limited: boolean;
  limit: string;
  protect: boolean;
  password: string;
}

export const EMPTY_DRAFT: Draft = {
  text: "",
  files: [],
  label: "",
  lifetime: DEFAULT_LIFETIME,
  access: "link",
  viewers: [],
  limited: false,
  limit: "1",
  protect: false,
  password: "",
};
