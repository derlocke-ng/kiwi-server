# Lab walk: Settings, Documents for audits, Download (engine-lab.sh walk FILE LANG): the zip as the page gives it,
# looked through inside the control node's container: its files, and that no address or secret is in them.
import io, zipfile
lang = sys.argv[1] if len(sys.argv) > 1 else "de"
r = op.open(urllib.request.Request(B + "/settings/documents.zip?lang=" + lang, headers={"Origin": "null", "Cookie": cookie}), timeout=300)
data = r.read()
print(r.status, r.headers.get("content-type"), r.headers.get("content-disposition"), len(data), "bytes")
z = zipfile.ZipFile(io.BytesIO(data))
text = ""
for n in z.namelist():
    t = z.read(n).decode(errors="replace")
    text += t
    print(" ", n, len(t.split()), "words")
ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
print("addresses:", ips or "none")
print("long keys:", len(re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", text)), "| AGE-SECRET:", text.count("AGE-SECRET"), "| BEGIN:", text.count("BEGIN "))
print("lab passwords:", sum(text.count(p) for p in ("kiwilab1", "kiwilab-control1")))
