// A small driver for a Chrome started with --remote-debugging-port, without dependencies. Clicks and
// typing are real input events, so they hit whatever is really there.

// As in run.sh. Not from the environment, which the sandbox around node clears.
export const APP = "http://localhost:8099";
export const PROVIDER_PORT = 8098;
const CHROME_PORT = 9333;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** A new window with its own cookies and storage. */
export async function openPage({ width = 1280, height = 900, dark = false } = {}) {
  const version = await (await fetch(`http://127.0.0.1:${CHROME_PORT}/json/version`)).json();
  const ws = new WebSocket(version.webSocketDebuggerUrl);
  await new Promise((ok, no) => {
    ws.onopen = ok;
    ws.onerror = () => no(new Error("can't reach Chrome"));
  });
  let next = 1;
  const waiting = new Map();
  const handlers = [];
  ws.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    if (m.id === undefined) return handlers.forEach((h) => h(m));
    const { ok, no, method } = waiting.get(m.id);
    waiting.delete(m.id);
    if (m.error) no(new Error(`${method}: ${m.error.message}`));
    else ok(m.result);
  };
  const call = (method, params = {}, sessionId) =>
    new Promise((ok, no) => {
      const id = next++;
      waiting.set(id, { ok, no, method });
      ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
  const { browserContextId } = await call("Target.createBrowserContext");
  const { targetId } = await call("Target.createTarget", { url: "about:blank", browserContextId });
  const { sessionId } = await call("Target.attachToTarget", { targetId, flatten: true });
  const send = (method, params) => call(method, params, sessionId);

  /** Every request's URL and headers, and every error a page reports. */
  const requests = [];
  const errors = [];
  const downloads = new Map();
  handlers.push((m) => {
    if (m.method === "Browser.downloadWillBegin")
      downloads.set(m.params.guid, { name: m.params.suggestedFilename, state: "inProgress" });
    if (m.method === "Browser.downloadProgress" && downloads.has(m.params.guid))
      downloads.get(m.params.guid).state = m.params.state;
    if (m.sessionId !== sessionId) return;
    if (m.method === "Network.requestWillBeSent") requests.push(m.params.request);
    if (m.method === "Runtime.exceptionThrown") errors.push(m.params.exceptionDetails.exception?.description);
  });
  await Promise.all([send("Page.enable"), send("Runtime.enable"), send("Network.enable")]);
  await send("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: width < 600,
  });
  await send("Emulation.setEmulatedMedia", {
    features: [{ name: "prefers-color-scheme", value: dark ? "dark" : "light" }],
  });

  const run = async (expression) => {
    const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? "evaluation failed");
    return r.result.value;
  };
  const until = async (what, check, seconds = 5) => {
    for (let i = 0; i < seconds * 20; i++) {
      // A page that is just being replaced can't be asked.
      const found = await check().catch(() => null);
      if (found) return found;
      await sleep(50);
    }
    const on = await run("location.pathname + '\\n' + document.body.innerText").catch(() => "?");
    throw new Error(`timed out waiting for ${what}. On screen:\n${on}`);
  };
  const text = () => run("document.body.innerText");
  const see = (wanted, seconds) => until(`“${wanted}”`, async () => (await text()).includes(wanted), seconds);

  // A control by its label, accessible name or text; `css:` for a selector.
  const find = (name) => `(() => {
    const name = ${JSON.stringify(name)};
    if (name.startsWith("css:")) return document.querySelector(name.slice(4));
    const scope = document.querySelector("[role=dialog]") ?? document;
    const is = (s) => s?.replace(/\\s+/g, " ").trim() === name;
    const starts = (s) => s?.replace(/\\s+/g, " ").trim().startsWith(name);
    const all = [...scope.querySelectorAll("a, button, input, textarea, select, label")];
    const by = (test) => all.find((e) => test(e.ariaLabel) || (e.tagName !== "SELECT" && test(e.textContent)));
    const e = by(is) ?? by(starts);
    return e?.htmlFor ? document.getElementById(e.htmlFor) : e;
  })()`;
  const mouse = async (x, y) => {
    for (const type of ["mouseMoved", "mousePressed", "mouseReleased"])
      await send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 });
  };
  const click = async (name) => {
    const at = await until(`a control “${name}” to click`, () =>
      run(`(() => {
        const e = ${find(name)};
        if (!e || e.disabled) return null;
        e.scrollIntoView({ block: "center", behavior: "instant" });
        const r = e.getBoundingClientRect();
        const [x, y] = [r.x + r.width / 2, r.y + r.height / 2];
        const hit = document.elementFromPoint(x, y);
        return hit && (e.contains(hit) || hit.contains(e)) ? { x, y } : null;
      })()`),
    );
    await mouse(at.x, at.y);
  };
  /** Replaces what a field holds. */
  const type = async (name, value) => {
    await click(name);
    await run(`${find(name)}.select?.()`);
    await send("Input.insertText", { text: value });
  };

  return {
    send,
    run,
    text,
    see,
    until,
    click,
    type,
    requests,
    errors,
    path: () => run("location.pathname + location.search + location.hash"),
    goto: async (url) => {
      await send("Page.navigate", { url });
      await until(`${url} to load`, () => run("document.readyState === 'complete'"));
    },
    reload: async () => {
      await run("window.__old = true");
      await send("Page.reload");
      await until("the reload", () => run("!window.__old && document.readyState === 'complete'"));
    },
    key: async (key, code) => {
      for (const t of ["keyDown", "keyUp"])
        await send("Input.dispatchKeyEvent", { type: t, key, code: key, windowsVirtualKeyCode: code });
    },
    /** Lets the page use the camera, or not. Chrome's is a made-up one (run.sh). */
    allowCamera: (allow) =>
      call("Browser.setPermission", {
        permission: { name: "camera" },
        setting: allow ? "granted" : "denied",
        origin: APP,
        browserContextId,
      }),
    /** Lets the page read the clipboard, which it needs only to check what was copied. */
    allowReadingClipboard: () =>
      call("Browser.setPermission", {
        permission: { name: "clipboard-read" },
        setting: "granted",
        origin: APP,
        browserContextId,
      }),
    /** What's on the clipboard: its text, or for a picture its size and the colours at its left and right. */
    copied: () =>
      run(`(async () => {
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
      })()`),
    /** Makes the page believe its window is in front, or not. */
    focus: (on) => send("Emulation.setFocusEmulationEnabled", { enabled: on }),
    /** Picks files for an `<input type=file>`, by selector and absolute paths. */
    pick: async (selector, files) => {
      const { root } = await send("DOM.getDocument");
      const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector });
      await send("DOM.setFileInputFiles", { nodeId, files });
    },
    /** Drags files in from outside and drops them at a point. */
    drop: async (files, x, y) => {
      const data = { items: [], files, dragOperationsMask: 1 };
      for (const type of ["dragEnter", "dragOver", "drop"])
        await send("Input.dispatchDragEvent", { type, x, y, data });
    },
    /** Saves downloads in `dir`, named by their IDs: `{ name, state }` by ID, as they go. */
    saveDownloadsIn: async (dir) => {
      const behavior = { behavior: "allowAndName", browserContextId, downloadPath: dir, eventsEnabled: true };
      await call("Browser.setDownloadBehavior", behavior);
      return downloads;
    },
    /** A signed-in user with a passphrase, through the API. Dev mode only. */
    signInAs: (user, passphrase) =>
      run(`(async () => {
        const post = (path, body) => fetch(path, { method: "POST", body: body && JSON.stringify(body),
          headers: { "x-ironleaf-csrf": "1", "content-type": "application/json" } });
        const ok = [(await post("/auth/dev-login?user=" + ${JSON.stringify(user)})).ok];
        const passphrase = ${JSON.stringify(passphrase ?? null)};
        if (passphrase) {
          const { vault } = await (await fetch("/api/me")).json();
          if (vault === "setup") ok.push((await post("/api/vault/passphrase", { passphrase })).ok);
          if (vault === "locked") ok.push((await post("/api/vault/unlock/passphrase", { passphrase })).ok);
        }
        return ok.every(Boolean);
      })()`),
    /** An API call from the page; its JSON. */
    api: (method, path, body) =>
      run(`(async () => {
        const body = ${JSON.stringify(body ?? null)};
        const r = await fetch(${JSON.stringify(path)}, { method: ${JSON.stringify(method)},
          headers: { "x-ironleaf-csrf": "1", "content-type": "application/json" },
          body: body === null ? undefined : JSON.stringify(body) });
        return r.status === 204 ? null : r.json();
      })()`),
    screenshot: async (file, full = true) => {
      const { writeFile } = await import("node:fs/promises");
      const { data } = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: full });
      await writeFile(file, Buffer.from(data, "base64"));
    },
    close: () => {
      ws.close();
    },
  };
}

export function check(what, ok) {
  if (!ok) throw new Error(`not so: ${what}`);
  console.log(`ok  ${what}`);
}
