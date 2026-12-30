// Files on their way in.

import { useEffect, useEffectEvent, useState } from "react";

/**
 * Files dropped anywhere on the window; gives whether some are held over it. On all of it, as a file
 * dropped beside a target would replace the page, and lose what was typed. `folder`: there was one,
 * which can't be read as a file.
 */
export function useFileDrop(onDrop: (dropped: { files: File[]; folder: boolean }) => void): boolean {
  const [over, setOver] = useState(false);
  const dropped = useEffectEvent((data: DataTransfer) => {
    // A folder comes as a file that can't be read.
    const items = [...data.items].filter((i) => i.kind === "file");
    const real = items.filter((i) => !i.webkitGetAsEntry()?.isDirectory);
    const files = real.map((i) => i.getAsFile()).filter((f) => f !== null);
    onDrop({ files, folder: real.length < items.length });
  });
  useEffect(() => {
    const hasFiles = (e: DragEvent) => e.dataTransfer?.types.includes("Files") ?? false;
    const onOver = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      setOver(true);
    };
    const onLeave = (e: DragEvent) => {
      if (e.relatedTarget === null) setOver(false);
    };
    const onDropped = (e: DragEvent) => {
      setOver(false);
      if (!hasFiles(e)) return;
      e.preventDefault();
      dropped(e.dataTransfer!);
    };
    window.addEventListener("dragover", onOver);
    window.addEventListener("dragleave", onLeave);
    window.addEventListener("drop", onDropped);
    return () => {
      window.removeEventListener("dragover", onOver);
      window.removeEventListener("dragleave", onLeave);
      window.removeEventListener("drop", onDropped);
    };
  }, []);
  return over;
}

/** Asks before the tab is closed while files are being sent, which would cancel it without a word. */
export function useKeepOpen(sending: boolean) {
  useEffect(() => {
    if (!sending) return;
    const ask = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, [sending]);
}
