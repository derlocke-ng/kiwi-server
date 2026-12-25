# Lab walk: Controllers, SSH CA, as a person reads it (engine-lab.sh walk FILE): the fingerprint the page shows.
st, h, body = ask("/controllers", None, cookie)
m = re.search(r"Fingerprint ([A-Za-z0-9:+/=]+)", re.sub(r"<[^>]+>", " ", body))
print("SSH CA:", m.group(1) if m else "none shown")
