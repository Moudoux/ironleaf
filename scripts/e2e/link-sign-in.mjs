// PLAN §14: the link survives a full sign-in through a mock provider, in a real browser, and never
// reaches a URL that the server or the provider sees. Run it with `just e2e`.

import { APP, PROVIDER_PORT, check, openPage } from "./cdp.mjs";
import { startProvider } from "./provider.mjs";

const provider = await startProvider(PROVIDER_PORT);

const owner = await openPage();
await owner.goto(APP);
check("the owner is signed in", await owner.signInAs("owner", "correct horse battery staple"));
const share = async (text) => {
  const { id } = await owner.api("POST", "/api/secrets", { text, lifetime: 3600, access: "users", view_limit: 1 });
  return (await owner.api("POST", `/api/secrets/${id}/publish`)).link;
};

const visitor = await openPage({ width: 390, height: 800 });
const secret = "meet me under the old oak";
const link = await share(secret);
const token = link.split("#")[1];
await visitor.goto(link);
await visitor.see("Sign in to open this");
check("the token is off the address at once", (await visitor.path()) === "/s");

await visitor.click("Sign in");
await visitor.see("Mock provider");
await visitor.click("Deny");
await visitor.see("Sign-in was cancelled");
check("a failed sign-in comes back to the link", (await visitor.path()) === "/s");

await visitor.click("Sign in");
await visitor.see("Mock provider");
await visitor.click("Allow");
await visitor.see("You can reveal it only once");
check("so does one that works, signed in", (await visitor.api("GET", "/api/me")).email === "vera@example.test");
await visitor.click("Reveal the secret");
await visitor.see(secret);
check("the secret is shown", true);
await visitor.see("the secret is destroyed");

await visitor.reload();
await visitor.see("There's no secret here");
check("and it's gone after a reload", !(await visitor.text()).includes(secret));

// Another link in the same tab, where only the fragment changes.
const second = await share("a second one");
await visitor.run(`location.href = ${JSON.stringify(second)}`);
await visitor.see("You can reveal it only once");
await visitor.click("Reveal the secret");
await visitor.see("a second one");
check("a link pasted into the same tab opens", (await visitor.path()) === "/s");

// A failed sign-in that has nothing to do with a link stays on the app's own sign-in.
await visitor.api("POST", "/auth/logout");
await visitor.goto(`${APP}/`);
await visitor.click("Sign in");
await visitor.see("Mock provider");
await visitor.click("Deny");
await visitor.see("Sign-in was cancelled");
check("an ordinary failed sign-in doesn't go to the old link", (await visitor.path()) === "/");

const tokens = [token, second.split("#")[1]];
const urls = visitor.requests.flatMap((r) => [r.url, ...Object.values(r.headers)]);
check("requests were recorded", urls.length > 20);
check("no request had the token in its address or headers", !urls.some((u) => tokens.some((t) => u.includes(t))));
check("the provider never saw it", provider.seen.length > 5 && !provider.seen.some((s) => tokens.some((t) => s.includes(t))));
check("no page reported an error", visitor.errors.length === 0 && owner.errors.length === 0);

owner.close();
visitor.close();
provider.stop();
console.log("passed");
process.exit(0);
