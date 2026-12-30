// Taking photos for a secret (docs/PLAN.md §7). The camera is read by the page itself, not through
// `<input capture>`: that hands over to the phone's camera app, which writes the photo to its storage.

import { Camera as CameraIcon, Check, Plus, RotateCcw, XIcon } from "lucide-react";
import { Dialog as Primitive } from "radix-ui";
import { useEffect, useRef, useState } from "react";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/** The back camera, at the most it gives up to 12 megapixels, which every phone's canvas can hold. */
const WANTED: MediaStreamConstraints = {
  video: { facingMode: { ideal: "environment" }, width: { ideal: 4032 }, height: { ideal: 3024 } },
  audio: false,
};

const PROBLEMS: Record<string, string> = {
  NotAllowedError: "Ironleaf isn't allowed to use the camera. Allow it in your browser's settings for this site.",
  NotFoundError: "This device doesn't seem to have a camera.",
  NotReadableError: "The camera didn't start. Another app may be using it.",
};
const problem = (e: unknown) =>
  (e instanceof DOMException && PROBLEMS[e.name]) || "The camera didn't start. Please try again.";

/** The whole screen. Nothing is kept until a photo is accepted, and then only in this page's memory. */
export function Camera({ onPhoto, onClose }: { onPhoto: (photo: Blob) => void; onClose: () => void }) {
  return (
    <Primitive.Root open onOpenChange={onClose}>
      <Primitive.Portal>
        <Primitive.Content
          aria-describedby={undefined}
          className="dark text-foreground fixed inset-0 z-50 flex flex-col bg-black outline-none"
        >
          <Primitive.Title className="sr-only">Take a photo</Primitive.Title>
          <Viewfinder onPhoto={onPhoto} onClose={onClose} />
          <Primitive.Close asChild>
            <Button variant="outline" size="icon-sm" aria-label="Close the camera" className="absolute top-3 right-3">
              <XIcon />
            </Button>
          </Primitive.Close>
        </Primitive.Content>
      </Primitive.Portal>
    </Primitive.Root>
  );
}

function Viewfinder({ onPhoto, onClose }: { onPhoto: (photo: Blob) => void; onClose: () => void }) {
  const video = useRef<HTMLVideoElement>(null);
  const still = useRef<HTMLCanvasElement>(null);
  const [visible, setVisible] = useState(!document.hidden);
  const [attempt, setAttempt] = useState(0);
  const [ready, setReady] = useState(false);
  const [taken, setTaken] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Off while the page is hidden. Phones stop it then anyway, and not all of them start it again.
  useEffect(() => {
    const changed = () => setVisible(!document.hidden);
    document.addEventListener("visibilitychange", changed);
    return () => document.removeEventListener("visibilitychange", changed);
  }, []);

  useEffect(() => {
    if (!visible) return;
    let over = false;
    let stream: MediaStream | null = null;
    const stop = (s: MediaStream | null) => s?.getTracks().forEach((t) => t.stop());
    const failed = (e: unknown) => {
      if (over) return;
      setReady(false);
      setError(problem(e));
    };
    navigator.mediaDevices.getUserMedia(WANTED).then((s) => {
      // Closed while the browser was still asking.
      if (over) return stop(s);
      stream = s;
      setError(null);
      // Taken away, such as by another app. Not fired by our own `stop`.
      s.getVideoTracks()[0]?.addEventListener("ended", failed);
      if (video.current) video.current.srcObject = s;
    }, failed);
    return () => {
      over = true;
      stop(stream);
      setReady(false);
    };
  }, [visible, attempt]);

  const take = () => {
    const from = video.current;
    const to = still.current;
    if (!from || !to || from.videoWidth === 0) return;
    to.width = from.videoWidth;
    to.height = from.videoHeight;
    // In ordinary memory, as it is only read back.
    to.getContext("2d", { willReadFrequently: true })?.drawImage(from, 0, 0);
    setTaken(true);
  };

  // Drawn anew, so the JPEG holds the picture alone: no place, time or phone model.
  const keep = (then: () => void) => {
    setSaving(true);
    still.current?.toBlob(
      (photo) => {
        setSaving(false);
        if (!photo) return setError("That photo couldn't be saved. Please take it again.");
        onPhoto(photo);
        then();
      },
      "image/jpeg",
      0.9,
    );
  };
  const again = () => {
    setError(null);
    setTaken(false);
  };

  return (
    <>
      <div className="relative min-h-0 flex-1">
        <video
          ref={video}
          autoPlay
          playsInline
          muted
          aria-label="What the camera sees"
          onLoadedData={() => setReady(true)}
          className={cn("absolute inset-0 size-full object-contain", (taken || !ready) && "invisible")}
        />
        <canvas
          ref={still}
          role="img"
          aria-label="The photo you took"
          className={cn("absolute inset-0 size-full object-contain", !taken && "invisible")}
        />
        {error ? (
          <div className="absolute inset-0 flex flex-col items-center justify-center gap-4 p-8 text-center">
            <p role="alert" className="max-w-xs rounded-md bg-black/80 px-3 py-2 text-sm text-pretty">
              {error}
            </p>
            {!taken && (
              <Button
                variant="outline"
                onClick={() => {
                  setError(null);
                  setAttempt((n) => n + 1);
                }}
              >
                Try again
              </Button>
            )}
          </div>
        ) : (
          !ready &&
          !taken && (
            <p role="status" className="late-enter absolute inset-0 flex items-center justify-center text-sm">
              Starting the camera…
            </p>
          )
        )}
      </div>
      <div className="flex min-h-28 flex-wrap items-center justify-center gap-2 px-2 py-4">
        {taken ? (
          <>
            <Button variant="outline" disabled={saving} onClick={again}>
              <RotateCcw /> Retake
            </Button>
            <Button variant="outline" disabled={saving} onClick={() => keep(again)}>
              <Plus /> Add another
            </Button>
            <Button disabled={saving} onClick={() => keep(onClose)}>
              <Check /> Use it
            </Button>
          </>
        ) : (
          <button
            type="button"
            aria-label="Take the photo"
            disabled={!ready}
            onClick={take}
            className="focus-visible:ring-ring flex size-18 items-center justify-center rounded-full border-4 border-white bg-white/20 text-white transition-transform outline-none focus-visible:ring-[3px] active:scale-95 disabled:opacity-40"
          >
            <CameraIcon className="size-7" />
          </button>
        )}
      </div>
    </>
  );
}
