// Whether there is a camera, and opening it straight from the list.

/** Not there on a plain http address. */
export const HAS_CAMERA = "mediaDevices" in navigator;

/** On the history entry of `/new`: open the camera at once. */
export const CAMERA_FIRST = { camera: true };
export const cameraFirst = () => (history.state as { camera?: unknown } | null)?.camera === true;

/** "photo-2.jpg", the first that is free. Not named after the time, which a viewer would see. */
export function photoName(files: { name: string }[]): string {
  const taken = new Set(files.map((f) => f.name));
  let n = 1;
  while (taken.has(`photo-${n}.jpg`)) n++;
  return `photo-${n}.jpg`;
}
