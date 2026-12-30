// Photos taken in the page on a phone: refused, retaken, sent, and saved again by their owner. Run it
// with `just e2e`.

import { mkdtemp, readFile, rm } from "node:fs/promises";

import { APP, check, openPage } from "./cdp.mjs";

const dir = await mkdtemp(`${process.cwd()}/scratch/camera.`);
const phone = await openPage({ width: 360, height: 740 });
// A finger, which is what shows the camera's buttons.
await phone.send("Emulation.setTouchEmulationEnabled", { enabled: true });
await phone.goto(APP);
check("the owner is signed in", await phone.signInAs("owner", "correct horse battery staple"));
// Every camera the page starts, to see that none is left on.
await phone.send("Page.addScriptToEvaluateOnNewDocument", {
  source: `window.__tracks = [];
    const real = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
    navigator.mediaDevices.getUserMedia = async (c) => {
      const s = await real(c);
      window.__tracks.push(...s.getTracks());
      return s;
    };`,
});
const running = () => phone.run(`window.__tracks.filter((t) => t.readyState === "live").length`);
const shutter = `document.querySelector("[aria-label='Take the photo']")`;

await phone.allowCamera(false);
await phone.goto(`${APP}/new`);
await phone.click("Take a photo");
await phone.see("isn't allowed to use the camera");
await phone.allowCamera(true);
await phone.click("Try again");
await phone.until("the camera", () => phone.run(`${shutter}?.disabled === false`));
check("it runs while it's open", (await running()) === 1);
await phone.click("Take the photo");
await phone.click("Retake");
await phone.click("Take the photo");
await phone.until("the still", () => phone.run(`!!document.querySelector("canvas")?.width`));
const row = `new Set([...document.querySelectorAll("[role=dialog] button")].slice(0, 3).map((b) => b.offsetTop)).size`;
check("what to do with it fits on one row", (await phone.run(row)) === 1);
await phone.click("Add another");
await phone.click("Take the photo");
await phone.click("Use it");
await phone.see("photo-2.jpg");
check("both photos are there, and not the retaken one", !(await phone.text()).includes("photo-3.jpg"));
check("the camera is off again", (await running()) === 0);

await phone.click("Create the link");
await phone.see("Copy the link", 60);

const saved = await phone.saveDownloadsIn(dir);
await phone.click("Download photo-1.jpg");
const [id] = await phone.until("the photo to be saved", async () =>
  [...saved].find(([, d]) => d.state === "completed"),
);
const photo = await readFile(`${dir}/${id}`);
check("it's a whole JPEG", photo.readUInt16BE(0) === 0xffd8 && photo.readUInt16BE(photo.length - 2) === 0xffd9);
check("without Exif, which can hold where it was taken", !photo.includes("Exif"));

// From the list, one tap to the camera, and closing it leaves the form.
await phone.goto(APP);
await phone.see("Your secrets");
await phone.click("Take a photo");
await phone.until("the camera at once", () => phone.run(`${shutter}?.disabled === false`));
await phone.click("Close the camera");
await phone.until("the camera to go", () => phone.run(`!${shutter}`));
check("the camera is off after closing", (await running()) === 0);
await phone.reload();
await phone.see("New secret");
check("a reload doesn't open it again", !(await phone.run(`!!${shutter}`)));

const desktop = await openPage();
await desktop.goto(APP);
await desktop.signInAs("owner", "correct horse battery staple");
await desktop.goto(`${APP}/new`);
await desktop.see("Add files");
check("with a mouse there's no camera button", !(await desktop.text()).includes("Take a photo"));

check("no page reported an error", phone.errors.length === 0 && desktop.errors.length === 0);
phone.close();
desktop.close();
await rm(dir, { recursive: true });
console.log("passed");
process.exit(0);
