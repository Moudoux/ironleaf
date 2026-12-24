// The secrets API (/api/secrets*), and how a secret's leaf ages.

import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";

import { api, upload } from "./api";
import { keys } from "./queries";
import type { Limits, LogPage, NewSecret, Person, Secret, SecretDetails } from "./types";
import { ago, count, duration } from "./utils";

/** Views by others and expiry show up without a reload. */
const REFRESH = 30_000;

export const useSecrets = () =>
  useQuery({
    queryKey: keys.secrets,
    queryFn: () => api<Secret[]>("GET", "/api/secrets"),
    refetchInterval: REFRESH,
  });

export const useSecret = (id: number) =>
  useQuery({
    queryKey: [...keys.secrets, id],
    queryFn: () => api<SecretDetails>("GET", `/api/secrets/${id}`),
    refetchInterval: REFRESH,
  });

/** Its newest events first, and older ones a page at a time. */
export const useSecretLog = (id: number) =>
  useInfiniteQuery({
    queryKey: [...keys.secrets, id, "log"],
    queryFn: ({ pageParam }) =>
      api<LogPage>("GET", `/api/secrets/${id}/log${pageParam === null ? "" : `?before=${pageParam}`}`),
    initialPageParam: null as number | null,
    getNextPageParam: (page) => (page.more ? page.events.at(-1)?.id : undefined),
    refetchInterval: REFRESH,
  });

export const usePeople = (enabled: boolean) =>
  useQuery({ queryKey: keys.people, queryFn: () => api<Person[]>("GET", "/api/people"), enabled });

/** What still fits. Asked for again each time, as it changes with every secret. */
export const useLimits = () =>
  useQuery({ queryKey: keys.limits, queryFn: () => api<Limits>("GET", "/api/limits"), staleTime: 0 });

/** Creates a secret, sends its files and publishes it; gives its ID. Leaving the screen cancels it. */
export function useCreateSecret(onDone: (id: number) => void) {
  const qc = useQueryClient();
  // Bytes of files sent so far; null when none are on their way.
  const [sent, setSent] = useState<number | null>(null);
  const running = useRef<AbortController | null>(null);
  const cancel = () => running.current?.abort();
  useEffect(() => () => running.current?.abort(), []);
  const create = useMutation({
    mutationFn: async ({ secret, files }: { secret: Omit<NewSecret, "files">; files: File[] }) => {
      const control = new AbortController();
      running.current = control;
      const list = files.map(({ name, type, size }) => ({ name, type, size }));
      const { id } = await api<{ id: number }>("POST", "/api/secrets", { ...secret, files: list } satisfies NewSecret);
      try {
        let before = 0;
        for (const [n, file] of files.entries()) {
          setSent(before);
          // What's counted includes a little besides the file.
          const onSent = (bytes: number) => setSent(before + Math.min(bytes, file.size));
          await upload(`/api/secrets/${id}/files/${n}`, file, onSent, control.signal);
          before += file.size;
        }
        control.signal.throwIfAborted();
        await api<unknown>("POST", `/api/secrets/${id}/publish`);
      } catch (e) {
        // Makes room again at once, rather than in an hour.
        await revoke(id).catch(() => undefined);
        throw e;
      }
      return id;
    },
    // Mutations are kept for a while after they finish, with the text they were given.
    gcTime: 0,
    onSuccess: (id) => {
      void qc.invalidateQueries({ queryKey: keys.secrets });
      onDone(id);
    },
    onSettled: () => {
      setSent(null);
      void qc.invalidateQueries({ queryKey: keys.limits });
    },
  });
  const cancelled = create.error instanceof DOMException && create.error.name === "AbortError";
  return { ...create, error: cancelled ? null : create.error, sent, cancel };
}

/** A change to one secret. What's on screen is asked for again, whether it worked or not. */
export function useSecretAction<R = unknown>(onDone?: (r: R) => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (run: () => Promise<R>) => run(),
    onSuccess: onDone,
    onSettled: () => qc.invalidateQueries({ queryKey: keys.secrets }),
  });
}

export const tighten = (id: number, change: { expires_at?: number; view_limit?: number }) =>
  api<SecretDetails>("PATCH", `/api/secrets/${id}`, change);
export const revoke = (id: number) => api<void>("DELETE", `/api/secrets/${id}`);
export const openOwn = (id: number) => api<{ text: string | null }>("POST", `/api/secrets/${id}/open`);

/** Unix seconds, moving on every few seconds. */
export function useNow(): number {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    const timer = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 5_000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

export const isLive = (s: Secret, now: number) => s.state === "live" && s.expires_at > now;

/** Its last view is used, and whoever had it may still be downloading its files. */
export const isClosing = (s: Secret, now: number) => s.state === "closing" && s.expires_at > now;

/** The colour of a secret's leaf: how much of its time or views is left, whichever is less. */
export function leafColour(s: Secret, now: number): string {
  if (!isLive(s, now)) return "text-leaf-brown";
  const time = (s.expires_at - now) / (s.expires_at - s.published_at);
  const views = s.view_limit === null ? 1 : (s.view_limit - s.views) / s.view_limit;
  const left = Math.min(time, views);
  if (left > 0.5) return "text-leaf-green";
  if (left > 0.25) return "text-leaf-gold";
  if (left > 0.08) return "text-leaf-russet";
  return "text-leaf-brown";
}

const REASONS = { expired: "Expired", views: "Viewed for the last time", revoked: "Destroyed by you" };
const reasonText = (s: Secret) => REASONS[s.reason ?? (s.state === "closing" ? "views" : "expired")];
/** "Expired 2 hours ago" */
export const endText = (s: Secret, now: number) =>
  isClosing(s, now) ? `${reasonText(s)}, files going soon` : `${reasonText(s)} ${ago(s.destroyed_at ?? s.expires_at)}`;

export const viewsText = (s: Secret) =>
  s.view_limit === null ? count(s.views, "view") : `${s.views} of ${count(s.view_limit, "view")} used`;

export const timeLeft = (s: Secret, now: number) => `${duration(s.expires_at - now)} left`;

export const personName = (p: Person) => p.name ?? p.email ?? `User ${p.id}`;
