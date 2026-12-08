# Lab walk: a page's text around a word (engine-lab.sh walk FILE PATH WORD): what a person reads there.
path, word = sys.argv[1], sys.argv[2]
st, h, body = ask(path, None, cookie)
text = re.sub(r"[ \t]+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", "", body, flags=re.S)))
lines = [l.strip() for l in text.splitlines() if l.strip()]
hits = [i for i, l in enumerate(lines) if word.lower() in l.lower()]
print(st, "%d lines with %r" % (len(hits), word))
for i in hits[:8]:
    print(" | ".join(lines[max(0, i - 1):i + 2])[:300])
