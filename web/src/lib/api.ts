// A thin fetch wrapper. Everything but GET carries the header the server requires
// against cross-site requests.

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/** The session is gone. */
export const isUnauthorized = (e: unknown) => e instanceof ApiError && e.status === 401;

/** It isn't there, or not any more. */
export const isNotFound = (e: unknown) => e instanceof ApiError && e.status === 404;

/** The vault is locked or not set up. */
export const isLocked = (e: unknown) => e instanceof ApiError && e.status === 423;

async function request(path: string, init: RequestInit): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(path, init);
  } catch {
    throw new ApiError(0, "Can't reach the Ironleaf server.");
  }
  if (!res.ok) {
    const error = ((await res.json().catch(() => null)) as { error?: unknown } | null)?.error;
    throw new ApiError(res.status, typeof error === "string" ? error : `The server answered with error ${res.status}.`);
  }
  return res;
}

export async function api<T>(method: "GET" | "POST" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { accept: "application/json" };
  if (method !== "GET") headers["x-ironleaf-csrf"] = "1";
  if (body !== undefined) headers["content-type"] = "application/json";
  const res = await request(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  return (res.status === 204 ? undefined : await res.json()) as T;
}

/** A file for the page itself to use. To save one, a link is better. */
export async function download(path: string, signal: AbortSignal): Promise<Blob> {
  const res = await request(path, { signal });
  try {
    return await res.blob();
  } catch {
    throw new ApiError(0, "The file didn't arrive whole. Please try again.");
  }
}

/** Sends a file as it is. Not with `fetch`, which can't say how far it got. */
export function upload(path: string, file: File, onSent: (bytes: number) => void, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(signal.reason as Error);
    const xhr = new XMLHttpRequest();
    const stop = () => xhr.abort();
    signal.addEventListener("abort", stop);
    xhr.onloadend = () => signal.removeEventListener("abort", stop);
    xhr.onabort = () => reject(signal.reason as Error);
    xhr.onerror = () => reject(new ApiError(0, `Sending “${file.name}” didn't work. Is it still there, and the server reachable?`));
    xhr.upload.onprogress = (e) => onSent(e.loaded);
    xhr.onload = () => {
      if (xhr.status < 300) return resolve();
      let error: unknown;
      try {
        error = (JSON.parse(xhr.responseText) as { error?: unknown }).error;
      } catch {
        /* not from Ironleaf itself */
      }
      reject(new ApiError(xhr.status, typeof error === "string" ? error : `The server answered with error ${xhr.status}.`));
    };
    xhr.open("PUT", path);
    xhr.setRequestHeader("x-ironleaf-csrf", "1");
    xhr.setRequestHeader("content-type", "application/octet-stream");
    xhr.send(file);
  });
}

export const loginUrl = () => `/auth/login?return_to=${encodeURIComponent(location.pathname + location.search)}`;

const SIGN_IN_ERRORS: Record<string, string> = {
  denied: "Sign-in was cancelled, or you don't have access to Ironleaf.",
  expired: "That sign-in took too long or was started in another browser. Please try again.",
  failed: "Sign-in didn't work. The sign-in service may be down. Please try again in a moment.",
};

/** Why the last sign-in failed: the server sends the browser back with `?sign_in=`, taken off the address here. */
export const signInError = (() => {
  const url = new URL(location.href);
  const code = url.searchParams.get("sign_in");
  if (code === null) return null;
  url.searchParams.delete("sign_in");
  history.replaceState(null, "", url);
  return Object.hasOwn(SIGN_IN_ERRORS, code) ? SIGN_IN_ERRORS[code] : null;
})();
