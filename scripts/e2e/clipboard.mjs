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

// Copied from the page to the device's own clipboard. Half red and half blue, so that a picture that
// comes out empty or turned around is noticed.
await pc.allowReadingClipboard();
await pc.focus(true);
const pasteMade = (name, type, size = [60, 40]) =>
  pc.run(`(async () => {
    const [name, type, [w, h]] = ${JSON.stringify([name, type, size])};
    const c = new OffscreenCanvas(w, h);
    const g = c.getContext("2d");
    g.fillStyle = "#f00";
    g.fillRect(0, 0, w / 2, h);
    g.fillStyle = "#00f";
    g.fillRect(w / 2, 0, w / 2, h);
    const t = new DataTransfer();
    t.items.add(new File([await c.convertToBlob({ type })], name, { type }));
    document.body.dispatchEvent(new ClipboardEvent("paste", { clipboardData: t, bubbles: true, cancelable: true }));
  })()`);
const pasteText = (name, type, bytes) =>
  pc.run(`(() => {
    const t = new DataTransfer();
    t.items.add(new File([new Uint8Array(${JSON.stringify([...bytes])})], ${JSON.stringify(name)}, { type: ${JSON.stringify(type)} }));
    document.body.dispatchEvent(new ClipboardEvent("paste", { clipboardData: t, bubbles: true, cancelable: true }));
  })()`);
const empty = () => pc.run(`navigator.clipboard.writeText("nothing yet")`);
const copied = () =>
  pc.run(`(async () => {
    const [item] = await navigator.clipboard.read();
    if (!item.types.includes("image/png")) return (await item.getType("text/plain")).text();
    const b = await createImageBitmap(await item.getType("image/png"));
    const g = new OffscreenCanvas(b.width, b.height).getContext("2d");
    g.drawImage(b, 0, 0);
    const colour = (x) => {
      const [r, , bl] = g.getImageData(x, b.height / 2, 1, 1).data;
      return r > 200 && bl < 50 ? "red" : bl > 200 && r < 50 ? "blue" : "?";
    };
    return [b.width, b.height, colour(5), colour(b.width - 5)].join(" ");
  })()`);
const button = (label) => pc.until(label, () => pc.run(`!!document.querySelector(${JSON.stringify(`[aria-label="${label}"]`)})`), 20);
for (const type of ["png", "jpeg", "webp"]) {
  await pasteMade(`made.${type}`, `image/${type}`);
  await empty();
  await pc.click(`Copy made.${type}`);
  await button(`Copied made.${type}`);
  check(`a ${type} is copied as a picture`, (await copied()) === "60 40 red blue");
}
await pasteText("words.csv", "text/csv", Buffer.from("één,<b>twee</b>\n"));
await pc.click("Copy words.csv");
await button("Copied words.csv");
check("a text file is copied as text", (await copied()) === "één,<b>twee</b>\n");
check("other files have no such button", !(await pc.run(`!!document.querySelector('[aria-label="Copy notes.bin"]')`)));

// What can't be copied says so, and leaves the clipboard alone.
await empty();
await pasteText("latin.txt", "text/plain", [0x63, 0x61, 0x66, 0xe9]);
await pasteText("broken.jpg", "image/jpeg", [1, 2, 3]);
for (const name of ["latin.txt", "broken.jpg"]) {
  await pc.click(`Copy ${name}`);
  await pc.see("This file can't be read, so it wasn't copied.");
  await pc.click(`Delete ${name}`);
  await pc.until("it to go", async () => !(await pc.text()).includes(name));
}
await pasteText("broken.png", "image/png", [1, 2, 3]);
await pc.click("Copy broken.png");
await pc.see("The browser didn't copy it. Download it instead.");
await pc.click("Delete broken.png");
check("the clipboard still has what it had", (await copied()) === "nothing yet");

// Chrome allows a copy for 5 seconds after a click, and a big file takes longer than that.
await pasteMade("slow.jpeg", "image/jpeg", [4000, 3000]);
await button("Copy slow.jpeg");
await pc.send("Network.emulateNetworkConditions", {
  offline: false,
  latency: 7000,
  downloadThroughput: -1,
  uploadThroughput: -1,
});
await pc.click("Copy slow.jpeg");
await button("Copying… slow.jpeg");
await button("Copied slow.jpeg");
check("a slow one is copied too", (await copied()) === "4000 3000 red blue");
// The desktop may ignore a window that was left meanwhile, so it must not say "Copied".
await empty();
await button("Copy slow.jpeg");
await pc.click("Copy slow.jpeg");
await button("Copying… slow.jpeg");
await pc.run("document.hasFocus = () => false");
await pc.see("It wasn't copied, as you left this window.", 20);
await pc.run("delete document.hasFocus");
check("nothing is copied after leaving the window", (await copied()) === "nothing yet");
await pc.send("Network.emulateNetworkConditions", {
  offline: false,
  latency: 0,
  downloadThroughput: -1,
  uploadThroughput: -1,
});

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
