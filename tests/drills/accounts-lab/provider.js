// A made-up OpenID Connect provider for the lab: signs in whoever /set named last, with exactly those claims.
const http = require("http"), c = require("crypto");
const iss = "http://kiwilab-oidc:8080", {privateKey, publicKey} = c.generateKeyPairSync("ec", {namedCurve: "P-256"});
const jwk = {...publicKey.export({format: "jwk"}), kid: "k1", alg: "ES256", use: "sig"}, b = x => Buffer.from(x).toString("base64url");
let who = {}, nonces = {}, n = 0;
const jwt = p => { const h = b(JSON.stringify({alg: "ES256", kid: "k1", typ: "JWT"})) + "." + b(JSON.stringify(p));
  return h + "." + c.sign("sha256", Buffer.from(h), {key: privateKey, dsaEncoding: "ieee-p1363"}).toString("base64url"); };
http.createServer((q, r) => { const u = new URL(q.url, iss), j = o => { r.setHeader("content-type", "application/json"); r.end(JSON.stringify(o)); };
  let body = ""; q.on("data", d => body += d).on("end", () => {
    if (u.pathname.endsWith("/openid-configuration")) return j({issuer: iss, authorization_endpoint: iss + "/authorize", token_endpoint: iss + "/token",
      userinfo_endpoint: iss + "/userinfo", jwks_uri: iss + "/jwks", response_types_supported: ["code"], subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["ES256"], code_challenge_methods_supported: ["S256"], token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"]});
    if (u.pathname === "/jwks") return j({keys: [jwk]});
    if (u.pathname === "/set") { who = JSON.parse(body); return j(who); }
    if (u.pathname === "/authorize") { const k = "code" + ++n; nonces[k] = u.searchParams.get("nonce"); const t = new URL(u.searchParams.get("redirect_uri"));
      t.searchParams.set("code", k); t.searchParams.set("state", u.searchParams.get("state")); r.writeHead(302, {location: t.href}); return r.end(); }
    if (u.pathname === "/token") { const now = Math.floor(Date.now() / 1000), k = new URLSearchParams(body).get("code"), no = nonces[k];
      return j({access_token: "a", token_type: "Bearer", expires_in: 900, id_token: jwt({iss, aud: "lab", azp: "lab", iat: now, exp: now + 900, ...(no ? {nonce: no} : {}), ...who})}); }
    if (u.pathname === "/userinfo") return j(who);
    r.writeHead(404); r.end(); }); }).listen(8080);
