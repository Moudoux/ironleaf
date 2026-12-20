// A mock OpenID Connect provider for link-sign-in.mjs: one page with a button for each way a
// sign-in can end. It signs real ID tokens, which the server checks as it would any other.

import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { createServer } from "node:http";

export function startProvider(port) {
  const issuer = `http://localhost:${port}`;
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const b64 = (v) => Buffer.from(v).toString("base64url");
  const codes = new Map();
  /** Everything the provider was sent, to look for what it shouldn't have been. */
  const seen = [];

  const idToken = ({ client_id, nonce }) => {
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: issuer,
      aud: client_id,
      sub: "visitor",
      name: "Vera Visitor",
      email: "vera@example.test",
      nonce,
      iat: now,
      exp: now + 300,
    };
    const head = b64(JSON.stringify({ alg: "ES256", kid: "k1", typ: "JWT" }));
    const signed = `${head}.${b64(JSON.stringify(claims))}`;
    return `${signed}.${b64(sign("sha256", Buffer.from(signed), { key: privateKey, dsaEncoding: "ieee-p1363" }))}`;
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, issuer);
    let body = "";
    for await (const chunk of req) body += chunk;
    seen.push(`${req.method} ${req.url} ${JSON.stringify(req.headers)} ${body}`);
    const json = (v, status = 200) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(v));
    };
    switch (url.pathname) {
      case "/.well-known/openid-configuration":
        return json({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
          id_token_signing_alg_values_supported: ["ES256"],
        });
      case "/jwks":
        return json({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "ES256", use: "sig" }] });
      case "/authorize": {
        const q = Object.fromEntries(url.searchParams);
        const code = randomUUID();
        codes.set(code, q);
        const back = (p) => `${q.redirect_uri}?${new URLSearchParams({ ...p, state: q.state })}`.replaceAll("&", "&amp;");
        res.writeHead(200, { "content-type": "text/html" });
        return res.end(`<!doctype html><title>Mock provider</title><h1>Mock provider</h1>
          <p><a href="${back({ code })}">Allow</a></p><p><a href="${back({ error: "access_denied" })}">Deny</a></p>`);
      }
      case "/token": {
        const form = new URLSearchParams(body);
        const q = codes.get(form.get("code"));
        codes.delete(form.get("code"));
        const challenge = createHash("sha256").update(form.get("code_verifier") ?? "").digest("base64url");
        if (!q || challenge !== q.code_challenge) return json({ error: "invalid_grant" }, 400);
        return json({ token_type: "Bearer", access_token: randomUUID(), id_token: idToken(q) });
      }
      default:
        return json({ error: "not found" }, 404);
    }
  });
  return new Promise((ok) => server.listen(port, "127.0.0.1", () => ok({ seen, stop: () => server.close() })));
}
