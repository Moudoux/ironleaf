// The secrets API (/api/secrets*), and how a secret's leaf ages.

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { api } from "./api";
import { keys } from "./queries";
import type { NewSecret, Person, Secret, SecretDetails } from "./types";
import { count, duration } from "./utils";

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

export const usePeople = (enabled: boolean) =>
  useQuery({ queryKey: keys.people, queryFn: () => api<Person[]>("GET", "/api/people"), enabled });

/** Creates and publishes a secret; gives its ID. */
export function useCreateSecret(onDone: (id: number) => void) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (s: NewSecret) => {
      const { id } = await api<{ id: number }>("POST", "/api/secrets", s);
      await api<unknown>("POST", `/api/secrets/${id}/publish`);
      return id;
    },
    // Mutations are kept for a while after they finish, with the text they were given.
    gcTime: 0,
    onSuccess: (id) => {
      void qc.invalidateQueries({ queryKey: keys.secrets });
      onDone(id);
    },
  });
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
export const openOwn = (id: number) => api<{ text: string }>("POST", `/api/secrets/${id}/open`);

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

const REASONS = { expired: "Expired", views: "Viewed for the last time", revoked: "Revoked" };
export const reasonText = (s: Secret) => REASONS[s.reason ?? "expired"];

export const viewsText = (s: Secret) =>
  s.view_limit === null ? count(s.views, "view") : `${s.views} of ${count(s.view_limit, "view")}`;

export const timeLeft = (s: Secret, now: number) => `${duration(s.expires_at - now)} left`;

export const personName = (p: Person) => p.name ?? p.email ?? `User ${p.id}`;
