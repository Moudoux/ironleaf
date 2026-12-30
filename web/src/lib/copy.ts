// Files from the server to the device's own clipboard.

import { useEffect, useRef, useState } from "react";

import { ApiError, download } from "./api";
import type { FileInfo } from "./types";

/** What browsers can decode from a file. Not SVG, which can hold more than a picture. */
const PICTURE = /^image\/(png|jpeg|webp|gif|avif|bmp)$/;
const TEXT = /^(text\/.+|application\/json)$/;
const MAX_TEXT = 1024 * 1024;

/** Not there on a plain http address. */
const HAS_CLIPBOARD = "clipboard" in navigator && "ClipboardItem" in window;

/** Pictures and texts. A web page can't put any other file on a clipboard. */
export const canCopy = ({ type, size }: Pick<FileInfo, "type" | "size">) =>
  HAS_CLIPBOARD && (PICTURE.test(type) || (TEXT.test(type) && size <= MAX_TEXT));

/** PNG is the only kind of picture that a clipboard takes. It's never put in the page. */
async function toPng(file: Blob): Promise<Blob> {
  const picture = await createImageBitmap(file);
  try {
    const canvas = new OffscreenCanvas(picture.width, picture.height);
    canvas.getContext("2d")!.drawImage(picture, 0, 0);
    return await canvas.convertToBlob({ type: "image/png" });
  } finally {
    picture.close();
  }
}

async function contents(path: string, type: string, signal: AbortSignal): Promise<Blob> {
  const file = await download(path, signal);
  let data: Blob;
  try {
    if (type === "image/png") data = new Blob([file], { type });
    else if (PICTURE.test(type)) data = await toPng(file);
    else {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      data = new Blob([text], { type: "text/plain" });
    }
  } catch {
    throw new Error("This file can't be read, so it wasn't copied. Download it instead.");
  }
  signal.throwIfAborted();
  // On Linux the desktop may ignore a window that isn't in front, and Chrome wouldn't notice.
  if (!document.hasFocus()) throw new Error("It wasn't copied, as you left this window. Try again and stay here.");
  return data;
}

/** Copies a file. Leaving the screen stops it, so that it can't replace what's copied later. */
export function useCopyFile(path: string, type: string) {
  const [state, setState] = useState<"" | "copying" | "done">("");
  const [error, setError] = useState<Error | null>(null);
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);
  // The clipboard may soon hold something else.
  useEffect(() => {
    if (state !== "done") return;
    const timer = setTimeout(() => setState(""), 2_500);
    return () => clearTimeout(timer);
  }, [state]);

  const copy = async () => {
    const control = new AbortController();
    running.current = control;
    setError(null);
    setState("copying");
    const data = contents(path, type, control.signal);
    // If the browser refuses, nobody else waits for it.
    data.catch(() => undefined);
    try {
      // At once, with a promise: browsers only allow it right after the click, and a file takes a while.
      await navigator.clipboard.write([new ClipboardItem({ [PICTURE.test(type) ? "image/png" : "text/plain"]: data })]);
      setState("done");
    } catch (e) {
      const stopped = control.signal.aborted;
      control.abort();
      if (stopped) return;
      setState("");
      // The browser's own errors say nothing to a user.
      const ours = e instanceof ApiError || (e instanceof Error && !(e instanceof DOMException));
      setError(ours ? e : new Error("The browser didn't copy it. Download it instead."));
    }
  };
  return { copy, state, error };
}
