// Files through the real screens: picked, dropped, sent, and saved by the browser from a link, byte
// for byte. Pictures are copied too. Run it with `just e2e`. With a directory as its argument, it also saves a
// picture of the viewer's page there.

import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";

import { APP, check, openPage } from "./cdp.mjs";

// In the repository, where the sandboxed node may write and Chrome can read.
const dir = await mkdtemp(`${process.cwd()}/scratch/files.`);
const make = async (name, size) => {
  const data = randomBytes(size);
  await writeFile(`${dir}/${name}`, data);
  return { path: `${dir}/${name}`, name, data };
};
const big = await make("höst 🍂 \"1\".bin", 30 * 1024 * 1024 + 7);
const small = await make("notes.txt", 100);
const empty = await make("empty.txt", 0);
const huge = await make("huge.bin", 11 * 1024 * 1024);

const owner = await openPage();
await owner.goto(APP);
check("the owner is signed in", await owner.signInAs("owner", "correct horse battery staple"));
const jpeg = await owner.run(`(async () => {
  const c = new OffscreenCanvas(60, 40);
  const g = c.getContext("2d");
  g.fillStyle = "#f00";
  g.fillRect(0, 0, 30, 40);
  g.fillStyle = "#00f";
  g.fillRect(30, 0, 30, 40);
  const bytes = await (await c.convertToBlob({ type: "image/jpeg" })).arrayBuffer();
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
})()`);
const photo = { path: `${dir}/photo.jpg`, name: "photo.jpg", data: Buffer.from(jpeg, "base64") };
await writeFile(photo.path, photo.data);
await owner.goto(`${APP}/new`);
await owner.see("New secret");
const submit = `[...document.querySelectorAll("button")].find((b) => b.type === "submit")`;
check("nothing can't be shared", await owner.run(`${submit}.disabled`));

await owner.pick("input[type=file]", [big.path, small.path, photo.path]);
await owner.see("notes.txt");
check("files need no text", !(await owner.run(`${submit}.disabled`)));
await owner.pick("input[type=file]", [huge.path]);
await owner.see("the most is 40 MB");
check("too much can't be sent", await owner.run(`${submit}.disabled`));
await owner.click("Remove huge.bin");
await owner.until("the file to go", async () => !(await owner.text()).includes("huge.bin"));
// Beside the target, and the page must stay.
await owner.drop([empty.path], 5, 5);
await owner.see("empty.txt");
await owner.drop([dir], 5, 5);
await owner.see("Folders can't be shared");
check("a drop doesn't leave the page", (await owner.path()) === "/new");

// Slow enough to see it, and to stop it.
const network = (bytes) =>
  owner.send("Network.emulateNetworkConditions", { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: bytes });
await network(4 * 1024 * 1024);
await owner.click("Create the link");
await owner.see("Sent ");
await owner.click("Cancel");
await owner.until("the form again", () => owner.run(`!${submit}.disabled`));
check("cancelling keeps what was chosen", (await owner.text()).includes("notes.txt"));
check("and says nothing is wrong", !(await owner.run(`document.querySelector("form [role=alert].bg-destructive\\\\/8")`)));
const left = () => owner.run(`fetch("/api/limits").then((r) => r.json()).then((l) => l.left)`);
await owner.until("the room to be given back", async () => (await left()) === 1024 ** 3);
await network(-1);

await owner.click("Limit how often it can be viewed");
await owner.click("Create the link");
// A debug build seals slowly.
await owner.see("Copy the link", 60);
const link = await owner.run(`document.querySelector("p.select-all").textContent`);
check("the owner sees the files", (await owner.text()).includes(big.name));

const save = async (page, files) => {
  const saved = await page.saveDownloadsIn(dir);
  for (const f of files) {
    await page.click(`Download ${f.name}`);
    const [id, d] = await page.until(`${f.name} to be saved`, async () =>
      [...saved].find(([, d]) => d.state !== "inProgress"),
      60,
    );
    check(`${f.name} arrived whole`, d.state === "completed" && (await readFile(`${dir}/${id}`)).equals(f.data));
    // Chrome replaces what a file system might not take.
    check("under its own name", d.name.replaceAll("_", '"') === f.name);
    saved.delete(id);
  }
};
await save(owner, [big]);

/** A picture in a secret, to the device's own clipboard. */
const copy = async (page) => {
  await page.allowReadingClipboard();
  await page.focus(true);
  await page.run(`navigator.clipboard.writeText("nothing yet")`);
  await page.click("Copy photo.jpg");
  await page.until("it to be copied", () => page.run(`!!document.querySelector('[aria-label="Copied photo.jpg"]')`));
  check("a picture is copied", (await page.copied()) === "60 40 red blue");
  // Random bytes, so not a text.
  await page.click("Copy notes.txt");
  await page.see("This file can't be read, so it wasn't copied.");
};
await copy(owner);

const visitor = await openPage({ width: 390, height: 800 });
await visitor.goto(link);
await visitor.see("It has 4 files, 30 MB in all.");
await visitor.see("You can reveal it only once");
await visitor.click("Reveal the secret");
await visitor.see("You can start downloading for another");
await save(visitor, [big, small, empty, small]);
await copy(visitor);
const wide = await visitor.run("document.documentElement.scrollWidth");
check("it fits a phone", wide <= 390);
if (process.argv[2]) await visitor.screenshot(`${process.argv[2]}/view.png`);
const cookies = await visitor.run("document.cookie");
check("scripts can't see the grant", !cookies.includes("ironleaf_view"));

// The link is dead, for this visitor too, and the owner sees how it ended.
await visitor.reload();
await visitor.see("There's no secret here");
await owner.reload();
await owner.see("its files go once that viewer has had time");

check("no page reported an error", visitor.errors.length === 0 && owner.errors.length === 0);
owner.close();
visitor.close();
await rm(dir, { recursive: true });
console.log("passed");
process.exit(0);
