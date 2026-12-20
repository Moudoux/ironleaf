// Glue between the server's JSON (base64url binary fields) and the browser's
// WebAuthn API (ArrayBuffers), for passkeys that unlock the vault through the
// PRF extension. Signing in stays with OIDC; these passkeys only unlock.
// From Ferrofluid.

import { vaultApi } from "./vault";
import type { VaultResult } from "./types";

const b64urlToBuf = (s: string): ArrayBuffer => {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
};

const bufToB64url = (buf: ArrayBuffer | ArrayBufferView | null | undefined): string | undefined => {
  if (!buf) return undefined;
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

function toCreationOptions(o: any): PublicKeyCredentialCreationOptions {
  return {
    ...o,
    challenge: b64urlToBuf(o.challenge),
    user: { ...o.user, id: b64urlToBuf(o.user.id) },
    excludeCredentials: (o.excludeCredentials ?? []).map((c: any) => ({ ...c, id: b64urlToBuf(c.id) })),
  };
}

// PRF inputs arrive base64url-encoded; the browser wants buffers. The keys of
// `evalByCredential` stay base64url credential IDs, as the spec says.
function toPrfInputs(prf: any): any {
  if (!prf) return prf;
  const values = (v: any) => ({
    first: b64urlToBuf(v.first),
    ...(v.second ? { second: b64urlToBuf(v.second) } : {}),
  });
  return {
    ...(prf.eval ? { eval: values(prf.eval) } : {}),
    ...(prf.evalByCredential
      ? {
          evalByCredential: Object.fromEntries(
            Object.entries(prf.evalByCredential).map(([k, v]) => [k, values(v)]),
          ),
        }
      : {}),
  };
}

function toRequestOptions(o: any): PublicKeyCredentialRequestOptions {
  const extensions = o.extensions?.prf ? { ...o.extensions, prf: toPrfInputs(o.extensions.prf) } : o.extensions;
  return {
    ...o,
    challenge: b64urlToBuf(o.challenge),
    allowCredentials: (o.allowCredentials ?? []).map((c: any) => ({ ...c, id: b64urlToBuf(c.id) })),
    ...(extensions ? { extensions } : {}),
  };
}

export const passkeysSupported = () =>
  typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;

function friendly(err: unknown): Error {
  if (err instanceof DOMException) {
    if (err.name === "NotAllowedError") return new Error("The passkey prompt was cancelled or timed out.");
    if (err.name === "InvalidStateError") return new Error("This device already has a passkey for Ironleaf.");
    if (err.name === "SecurityError")
      return new Error(
        "Passkeys need a secure origin (https, or localhost) that matches Ironleaf's public URL.",
      );
  }
  return err instanceof Error ? err : new Error(String(err));
}

/** Create a passkey (first touch). It unlocks nothing until enrolled. */
async function registerPasskey(name: string) {
  const { challenge_id, options } = await vaultApi.registerStart();
  let cred: PublicKeyCredential;
  try {
    cred = (await navigator.credentials.create({
      publicKey: toCreationOptions((options as any).publicKey),
    })) as PublicKeyCredential;
  } catch (e) {
    throw friendly(e);
  }
  const r = cred.response as AuthenticatorAttestationResponse;
  const results: any = cred.getClientExtensionResults?.() ?? {};
  const credential = {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    // The server doesn't need the PRF result here; keep the credential plain.
    extensions: {},
    response: {
      attestationObject: bufToB64url(r.attestationObject),
      clientDataJSON: bufToB64url(r.clientDataJSON),
      transports: r.getTransports?.() ?? undefined,
    },
  };
  const { passkey_id } = await vaultApi.registerFinish({ challenge_id, credential, name });
  /** `false` when the authenticator refused PRF; `undefined` if the browser didn't say. */
  const prfEnabled: boolean | undefined = results.prf?.enabled;
  return { passkey_id, prfEnabled };
}

/**
 * Enrol a passkey as a way to unlock (`passkeyId`), which sets up the vault
 * if there is none, or unlock with any passkey that can (no `passkeyId`).
 */
export async function vaultWithPasskey(passkeyId?: string): Promise<VaultResult> {
  const { challenge_id, options } = await vaultApi.passkeyStart(passkeyId);
  let cred: PublicKeyCredential;
  try {
    cred = (await navigator.credentials.get({
      publicKey: toRequestOptions((options as any).publicKey),
    })) as PublicKeyCredential;
  } catch (e) {
    throw friendly(e);
  }
  const r = cred.response as AuthenticatorAssertionResponse;
  const results: any = cred.getClientExtensionResults?.() ?? {};
  const prf = bufToB64url(results.prf?.results?.first);
  const credential = {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    extensions: {},
    response: {
      authenticatorData: bufToB64url(r.authenticatorData),
      clientDataJSON: bufToB64url(r.clientDataJSON),
      signature: bufToB64url(r.signature),
      userHandle: bufToB64url(r.userHandle),
    },
  };
  return vaultApi.passkeyFinish({ challenge_id, credential, prf });
}

/**
 * Create a passkey and make it unlock (two touches). If it can't (no PRF, or
 * the second touch fails), the new passkey is removed again so no useless
 * passkey is left behind.
 */
export async function addUnlockPasskey(name = guessDeviceName()): Promise<VaultResult> {
  const { passkey_id, prfEnabled } = await registerPasskey(name);
  const discard = () => vaultApi.deletePasskey(passkey_id).catch(() => undefined);
  if (prfEnabled === false) {
    await discard();
    throw new Error(
      "This passkey can't unlock your vault: it doesn't support the PRF extension. Use a passphrase instead, or try another browser or security key.",
    );
  }
  try {
    return await vaultWithPasskey(passkey_id);
  } catch (e) {
    await discard();
    throw e;
  }
}

export function guessDeviceName(): string {
  const ua = navigator.userAgent;
  if (/iPhone/.test(ua)) return "iPhone";
  if (/iPad/.test(ua)) return "iPad";
  if (/Android/.test(ua)) return "Android";
  if (/Mac OS X/.test(ua)) return "Mac";
  if (/Windows/.test(ua)) return "Windows PC";
  if (/Linux/.test(ua)) return "Linux";
  return "Passkey";
}
