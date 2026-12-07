# Lab walk: what goes through a device's VPN, the other way, as Devices' Change does (engine-lab.sh walk FILE NAME).
name = sys.argv[1]
tok = csrf("/devices")
st, h, body = ask("/devices/through", {"name": name, "csrf": tok}, cookie)
m = re.search(r'class="banner (ok|bad)">(.*?)</', body, re.S)
print(m.group(2).strip()[:200] if m else "no answer: %s" % st)
