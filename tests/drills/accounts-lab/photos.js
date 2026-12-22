// photos.js fill | look | cleanup (inside Immich's container, run.sh immich-upgrade): a made-up second person, photos and an album
// shared with her; what is there now, each original against its checksum; as her, Immich's own cleanup of who was erased.
const fs = require("fs"), c = require("crypto"), api = "http://127.0.0.1:2283/api", J = {"content-type": "application/json"};
const ADMIN = {email: "admin@immich.lab", password: fs.readFileSync("/tmp/pw", "utf8").trim()}, BEA = {email: "bea@id.lab", password: "lab-bea-1"};
const ask = async (path, headers, body) => {
  const r = await fetch(api + path, body ? {method: "POST", headers: body instanceof FormData ? headers : {...J, ...headers}, body: body instanceof FormData ? body : JSON.stringify(body)} : {headers});
  const t = await r.text(); if (!r.ok) throw new Error(path + " " + r.status + " " + t.slice(0, 200));
  return t ? JSON.parse(t) : null;
};
const as = async who => ({authorization: "Bearer " + (await ask("/auth/login", {}, who)).accessToken});
const does = {
  fill: async () => {
    const sharp = require(require.resolve("sharp", {paths: ["/usr/src/app/server"]})), A = await as(ADMIN), ids = [];
    const bea = await ask("/admin/users", A, {...BEA, name: "Bea"});
    for (let i = 0; i < 12; i++) {
      const f = new FormData(), day = `2025-0${1 + i % 9}-03T10:00:00.000Z`;
      f.set("assetData", new Blob([await sharp({create: {width: 1600, height: 1200, channels: 3, background: {r: i * 20, g: 255 - i * 20, b: 90}}}).jpeg().toBuffer()]), `lab-${i}.jpg`);
      for (const [k, v] of Object.entries({deviceAssetId: "lab-" + i, deviceId: "lab", fileCreatedAt: day, fileModifiedAt: day})) f.set(k, v);
      ids.push((await ask("/assets", A, f)).id);
    }
    await ask("/albums", A, {albumName: "Lab album", assetIds: ids.slice(0, 5), albumUsers: [{userId: bea.id, role: "editor"}]});
  },
  look: async () => {
    const A = await as(ADMIN), v = await ask("/server/version", {}), items = (await ask("/search/metadata", A, {size: 100})).assets.items; let ok = 0;
    for (const a of items) ok += c.createHash("sha1").update(Buffer.from(await (await fetch(`${api}/assets/${a.id}/original`, {headers: A})).arrayBuffer())).digest("base64") === a.checksum;
    const albums = await ask("/albums?shared=true", await as(BEA));
    console.log(`Immich ${v.major}.${v.minor}.${v.patch}: ${items.length} photos, ${ok} originals right; Bea sees ${albums.map(a => a.albumName + " with " + a.assetCount)}`);
  },
  cleanup: async () => {
    const B = await as(BEA), before = (await ask("/albums?shared=true", B)).length; await ask("/jobs", B, {name: "user-cleanup"});
    await new Promise(r => setTimeout(r, 10000));
    const files = fs.readdirSync("/data/upload", {recursive: true}).filter(f => /\.jpe?g$/.test(f)).length;
    console.log(`erased: Bea sees ${before} albums; after Immich's cleanup ${(await ask("/admin/users?withDeleted=true", B)).map(u => u.email)}, ${files} photos`);
  },
};
does[process.argv[2]]().catch(e => { console.log(process.argv[2], "failed:", e.message); process.exit(1); });
