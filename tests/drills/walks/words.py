# Lab walk: the words a person reads (engine-lab.sh walk FILE [PATH...]): every page the menu links to (or the
# paths given) and each machine's page, searched for words the word list of 8 Dec 2026 retired (docs/words.md)
# and for shell commands in page text. Prints each hit with the words around it.
import html
text = lambda b: re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style|pre|code)[^>]*>.*?</\1>", "", b, flags=re.S))))  # noqa: E731
OLD = [r"VPN peer", r"its place on the VPN", r"unlock rings?\b", r"\brings?\b(?! the)", r"Join a Network", r"Add a computer",
       r"from the command line", r"\bkiwi-server [a-z]", r"\bsudo\b", r"Who is it for", r"one-time key\b", r"\bdisk'?s? key\b",
       r"\bhub\b", r"\bfleet\b", r"auto-unlock", r"kill switch: network\b"]
st, h, home = ask("/", None, cookie)
paths = sys.argv[1:] or sorted(set(re.findall(r'<a [^>]*href="(/[a-z][a-z0-9/?=&;_-]*)"', home)) - {"/logout"})
paths += ["/hosts/" + n for n in sorted(set(re.findall(r'href="/hosts/([a-z0-9-]+)"', ask("/machines", None, cookie)[2])))]
paths += ["/add?kind=phone", "/add?kind=pc"]
seen = 0
for p in dict.fromkeys(paths):
    st, h, body = ask(p.replace("&amp;", "&"), None, cookie)
    t = text(body)
    hits = [(w, m.start()) for w in OLD for m in re.finditer(w, t, re.I)]
    seen += 1
    print("%-28s %s %5d words%s" % (p[:28], st, len(t.split()), "" if hits else "  clean"))
    for w, i in hits[:6]:
        print("    %-24s ...%s..." % (w[:24], t[max(0, i - 70):i + 70].strip()))
print(seen, "pages")
