// Whether there is a camera, and opening it straight from the list.

/** Not there on a plain http address. */
export const HAS_CAMERA = "mediaDevices" in navigator;

/** On the history entry of `/new`: open the camera at once. */
export const CAMERA_FIRST = { camera: true };
export const cameraFirst = () => (history.state as { camera?: unknown } | null)?.camera === true;
