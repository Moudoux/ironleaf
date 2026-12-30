// The clipboard between two devices of one user: pasted, typed, dropped and photographed on one, and
// there on the other without a reload. Run it with `just e2e`. With a directory as its argument, it
// also saves pictures of the page there.

import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";

import { APP, check, openPage } from "./cdp.mjs";

const dir = await mkdtemp(`${process.cwd()}/scratch/clipboard.`);
const pictures = process.argv[2];
const make = async (name, size) => {
  const data = randomBytes(size);
  await writeFile(`${dir}/${name}`, data);
  return { path: `${dir}/${name}`, name, data };
};
const small = await make("notes.bin", 100_000);
const other = await make("other.bin", 10);
const big = await make("big.bin", 8 * 1024 * 1024);
const huge = await make("huge.bin", 41 * 1024 * 1024);

const PASS = "correct horse battery staple";
const pc = await openPage();
const phone = await openPage({ width: 320, height: 640, dark: true });
await phone.send("Emulation.setTouchEmulationEnabled", { enabled: true });
for (const page of [pc, phone]) {
  await page.goto(APP);
  check("a device is signed in", await page.signInAs("owner", PASS));
  await page.goto(APP);
  await page.click("Clipboard");
  await page.see("Nothing here right now");
}

/** As the browser does it: `to` is a selector, `data` the types, `file` a picture's name. */
const paste = (page, to, data, file = null) =>
  page.run(`(() => {
    const t = new DataTransfer();
    for (const [type, value] of Object.entries(${JSON.stringify(data)})) t.setData(type, value);
    if (${JSON.stringify(file)}) t.items.add(new File(["png"], ${JSON.stringify(file)}, { type: "image/png" }));
    const e = new ClipboardEvent("paste", { clipboardData: t, bubbles: true, cancelable: true });
    return document.querySelector(${JSON.stringify(to)}).dispatchEvent(e);
  })()`);
const box = () => pc.run(`document.querySelector("textarea").value`);
const entries = (page) => page.run(`document.querySelectorAll("section li.bg-card").length`);

await paste(pc, "textarea", { "text/plain": "pasted into the box" });
await phone.see("pasted into the box", 8);
check("the box is empty again", (await box()) === "");
await paste(pc, "body", { "text/plain": "pasted beside it" });
await phone.see("pasted beside it", 8);
await pc.type("Text to save", "typed <b>here</b>");
check("a paste into other text isn't taken away", await paste(pc, "textarea", { "text/plain": "more" }));
check("and that text stays", (await box()) === "typed <b>here</b>");
await pc.click("Save text");
await phone.see("typed <b>here</b>", 8);
await paste(pc, "body", { "text/plain": "from a table", "text/html": "<td>from a table</td>" }, "image.png");
await pc.see("from a table");
check("a program's picture of its text isn't saved", !(await pc.text()).includes("image.png"));
await paste(pc, "textarea", {}, "screenshot.png");
await phone.see("screenshot.png", 8);

await pc.drop([small.path, other.path], 5, 5);
await phone.see("notes.bin", 8);
await phone.see("other.bin", 8);
const saved = await phone.saveDownloadsIn(dir);
await phone.click("Download notes.bin");
const [id, d] = await phone.until("the file to be saved", async () =>
  [...saved].find(([, d]) => d.state !== "inProgress"),
);
check("a dropped file arrives whole", d.state === "completed" && (await readFile(`${dir}/${id}`)).equals(small.data));
await pc.drop([dir], 5, 5);
await pc.see("Folders can't be added");

await phone.allowCamera(true);
await phone.click("Take a photo");
await phone.click("Take the photo");
await phone.click("Use it");
await pc.see("photo-1.jpg", 20);
if (pictures) {
  await pc.screenshot(`${pictures}/pc.png`);
  await phone.screenshot(`${pictures}/phone.png`);
}
const wide = await phone.run("document.documentElement.scrollWidth");
check("it fits a narrow phone", wide <= 320);

// Refused, with what came after it, and cancelled.
await pc.pick("input[type=file]", [huge.path, other.path]);
await pc.see("“huge.bin” wasn't saved. That's too much: the most is 40 MB. The file after it wasn't sent either.");
const before = await entries(pc);
await pc.send("Network.emulateNetworkConditions", {
  offline: false,
  latency: 0,
  downloadThroughput: -1,
  uploadThroughput: 1024 * 1024,
});
const left = () => pc.run(`fetch("/api/limits").then((r) => r.json()).then((l) => l.left)`);
const room = await left();
await pc.pick("input[type=file]", [big.path]);
await pc.see("Sent ");
await pc.click("Cancel");
await pc.until("the upload to go", async () => !(await pc.text()).includes("Sent "));
await pc.until("the room to be given back", async () => (await left()) === room);
check("cancelling leaves nothing", (await entries(pc)) === before && !(await pc.text()).includes("big.bin"));

// How long entries stay is remembered.
await pc.click("1 hour");
await paste(pc, "body", { "text/plain": "a short one" });
await pc.see("a short one");
await pc.see("59 minutes left", 8);
await pc.reload();
await pc.see("a short one");
check("the lifetime is remembered", await pc.run(`document.querySelector("input[type=radio]").checked`));

await phone.click("Delete notes.bin");
await pc.until("it to go here too", async () => !(await pc.text()).includes("notes.bin"), 8);

// Locked on one device: gone from both, and what was typed is still there after.
await pc.type("Text to save", "not saved yet");
await phone.api("POST", "/api/vault/lock");
await pc.see("Unlock", 8);
check("nothing is shown while it's locked", !(await pc.text()).includes("pasted into the box"));
await pc.type("css:input[type=password]", PASS);
await pc.click("Unlock with passphrase");
await pc.see("pasted into the box", 10);
check("what was typed is still there", (await box()) === "not saved yet");

await pc.click("Clear all");
await pc.see("Clear the clipboard?");
await pc.click("Delete everything");
await pc.see("Nothing here right now");
await phone.goto(`${APP}/clipboard`);
await phone.see("Nothing here right now", 8);

check("no page reported an error", pc.errors.length === 0 && phone.errors.length === 0);
pc.close();
phone.close();
await rm(dir, { recursive: true });
console.log("passed");
process.exit(0);
