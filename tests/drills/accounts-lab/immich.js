// Signs the made-up person in to Immich over its API, as its page does, and says what Immich made of them.
const api = "http://127.0.0.1:2283/api", J = {"content-type": "application/json"};
const login = async (what, claims) => {
  await fetch("http://kiwilab-oidc:8080/set", {method: "POST", body: JSON.stringify(claims)});
  const a = await fetch(api + "/oauth/authorize", {method: "POST", headers: J, body: JSON.stringify({redirectUri: "http://kiwilab-immich:2283/auth/login"})});
  if (!a.ok) return console.log(what, "authorize", a.status, (await a.text()).slice(0, 200));
  const cookie = a.headers.getSetCookie().map(x => x.split(";")[0]).join("; "), to = (await a.json()).url;
  const back = (await fetch(to, {redirect: "manual"})).headers.get("location");
  const r = await fetch(api + "/oauth/callback", {method: "POST", headers: {...J, cookie}, body: JSON.stringify({url: back})}), t = await r.text();
  let o = {}; try { o = JSON.parse(t); } catch {}
  console.log(what + ":", r.status, r.ok ? `${o.userEmail} admin=${o.isAdmin}` : t.slice(0, 200));
};
(async () => {
  const p = {sub: "11111111-aaaa", email: "mira@id.lab", name: "Mira", preferred_username: "mira"};
  const s = await fetch(api + "/auth/admin-sign-up", {method: "POST", headers: J, body: JSON.stringify({email: "x@x.lab", password: "lab-visitor-1", name: "X"})});
  console.log("a visitor signs up as the admin:", s.status);
  await login("in admins", {...p, immich_role: "admin"});
  await login("taken out, no role said (as before the fix)", p);
  await login("taken out, told user (kiwi_not_admin)", {...p, immich_role: "user"});
  await login("in admins again", {...p, immich_role: "admin"});
  await login("somebody new, told user", {sub: "2222", email: "bob@id.lab", name: "Bob", preferred_username: "bob", immich_role: "user"});
})();
