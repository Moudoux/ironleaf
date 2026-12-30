// The clipboard API (/api/clips*).

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";

import { api, upload } from "./api";
import { keys } from "./queries";
import type { Clip, NewClip } from "./types";

/** What another device added shows up this soon. Not asked while the page is hidden. */
const REFRESH = 4_000;

export const useClips = () =>
  useQuery({
    queryKey: keys.clips,
    queryFn: () => api<Clip[]>("GET", "/api/clips"),
    refetchInterval: REFRESH,
    // So that coming back to the page asks at once.
    staleTime: 0,
  });

/** It never changes, and is forgotten once it's off the screen. */
export const useClipText = (id: number) =>
  useQuery({
    queryKey: [...keys.clipText, id],
    queryFn: () => api<{ text: string }>("GET", `/api/clips/${id}/text`),
    staleTime: Infinity,
    gcTime: 0,
  });

const add = (clip: NewClip) => api<{ id: number }>("POST", "/api/clips", clip);
const remove = (id: number) => api<void>("DELETE", `/api/clips/${id}`);

/** A change to the clipboard, which is asked for again whether it worked or not. */
function useChange<T>(change: (t: T) => Promise<unknown>, onDone?: (t: T) => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: change,
    // Mutations are kept for a while after they finish, with the text they were given.
    gcTime: 0,
    onSuccess: (_, t) => onDone?.(t),
    onSettled: () => qc.invalidateQueries({ queryKey: keys.clips }),
  });
}

export const useAddText = (onDone: (clip: { text: string }) => void) =>
  useChange((clip: { text: string; lifetime: number }) => add(clip), onDone);
export const useRemoveClip = () => useChange(remove);
export const useClearClips = () => useChange(() => api<void>("DELETE", "/api/clips"));

/**
 * Sends files one after the other, each an entry of its own. More can be added while some are on
 * their way. The first that fails stops the rest, and so does leaving the screen.
 */
export function useSendFiles() {
  const qc = useQueryClient();
  const queue = useRef<{ file: File; lifetime: number }[]>([]);
  const running = useRef<AbortController | null>(null);
  /** In bytes, of all that were added since nothing was on its way. */
  const [progress, setProgress] = useState<{ sent: number; total: number } | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const cancel = () => {
    queue.current = [];
    running.current?.abort();
  };
  useEffect(() => cancel, []);

  const run = async () => {
    const control = new AbortController();
    running.current = control;
    setProgress({ sent: 0, total: queue.current.reduce((sum, { file }) => sum + file.size, 0) });
    let before = 0;
    let now: (typeof queue.current)[number] | undefined;
    try {
      while ((now = queue.current.shift())) {
        const { file, lifetime } = now;
        const { name, type, size } = file;
        const { id } = await add({ file: { name, type, size }, lifetime });
        try {
          const start = before;
          // What's counted includes a little besides the file.
          const onSent = (bytes: number) =>
            setProgress((p) => p && { ...p, sent: start + Math.min(bytes, size) });
          await upload(`/api/clips/${id}/file`, file, onSent, control.signal);
        } catch (e) {
          // Makes room again at once, rather than in an hour.
          await remove(id).catch(() => undefined);
          throw e;
        }
        before += size;
        void qc.invalidateQueries({ queryKey: keys.clips });
      }
    } catch (e) {
      // After cancelling, what's in the queue was added since.
      if (!control.signal.aborted) {
        const others = queue.current.length;
        queue.current = [];
        const rest = others === 0 ? "" : others === 1 ? " The file after it wasn't sent either." : ` The ${others} files after it weren't sent either.`;
        setError(new Error(`“${now?.file.name}” wasn't saved. ${e instanceof Error ? e.message : String(e)}${rest}`));
      }
    } finally {
      running.current = null;
      setProgress(null);
    }
    if (queue.current.length > 0) void run();
  };

  const send = (files: File[], lifetime: number) => {
    if (files.length === 0) return;
    setError(null);
    queue.current.push(...files.map((file) => ({ file, lifetime })));
    if (!running.current) return void run();
    const more = files.reduce((sum, f) => sum + f.size, 0);
    setProgress((p) => p && { ...p, total: p.total + more });
  };
  return { send, cancel, progress, error };
}

const LIFETIME = "ironleaf.clip-lifetime";
export const CLIP_LIFETIMES = [
  { value: "3600", label: "1 hour" },
  { value: "86400", label: "1 day" },
  { value: "604800", label: "7 days" },
];

/** How long new entries stay, in seconds. This browser remembers the last choice. */
export function useClipLifetime() {
  const [value, setValue] = useState(() => {
    let saved: string | null = null;
    try {
      saved = localStorage.getItem(LIFETIME);
    } catch {
      /* storage may be off */
    }
    return CLIP_LIFETIMES.some((l) => l.value === saved) ? saved! : "86400";
  });
  const change = (next: string) => {
    setValue(next);
    try {
      localStorage.setItem(LIFETIME, next);
    } catch {
      /* then only for now */
    }
  };
  return [value, change] as const;
}
