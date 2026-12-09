# Lab walk: Controllers, SSH CA, Create…, as a person clicks it (engine-lab.sh walk FILE): what the page says then.
tok = csrf("/controllers")
st, h, body = ask("/controllers/sshca-init", {"csrf": tok}, cookie)
print(st, h.get("location") or "")
st, h, body = ask("/controllers", None, cookie)
m = re.search(r"Fingerprint ([A-Za-z0-9:+/=]+)", re.sub(r"<[^>]+>", " ", body))
print("SSH CA:", m.group(1) if m else "none shown")
