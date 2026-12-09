# Lab walk: a machine's page every 10 s (engine-lab.sh walk FILE NAME [SECONDS], 80 s without): what it says of how
# it stands to its pieces, restarts held for its window among it. Run right after an apply (apply.py): nothing held
# may show that the apply restarted (9 Dec 2026: ctl's page named them for a minute after it applied itself).
name = sys.argv[1]
until = time.time() + (int(sys.argv[2]) if len(sys.argv) > 2 else 80)
while True:
    st, h, body = ask("/hosts/" + name, None, cookie)
    text = re.sub(r"[ \t]+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", "", body, flags=re.S)))
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    said = [l for l in lines if "Keeps itself" in l or re.search(r"\brestarts? in its maintenance window", l)
            or "fetching" in l or "did not apply here" in l or "sets itself up" in l]
    print(time.strftime("%H:%M:%S"), st, said[:2] or "nothing of its pieces")
    if time.time() >= until:
        break
    time.sleep(10)
