"""An action that names its machine or its network acts on that one (backlog 578). In Kiwi Server a `machine:KEY:NAME` of the
shared places (Find's Reboot B, a problem row's Update…) was looked up in the menu of the machine on show: it acted on that
one, and on Overview it had no button. Here every key from every place, with a stand-in window; the real one, with its
questions: tests/drills/app-walk.py. The command line's question for the default network: tests/test_cli_front.py."""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_app_changes import window_part  # noqa: E402
from test_ui import made_up_net  # noqa: E402
from kiwiserver import areas, facts, ui  # noqa: E402

FLEET = ":fleet"
# what the window has to act on a machine with: the machine is an argument of each
ASKS = ("power_ask", "confirm_apply", "vps_restart_ask", "master_use_ask", "master_back_ask", "show_luks", "luks_new_ask", "netboot_ask",
        "remove_host_dialog", "boot_key_ask", "new_address_ask", "update_ticked", "spawn")
OWN = ("boot-key", "new-address")           # (of a problem or a banner alone: no entry of a machine's menu)


class Window:
    """What ui_action, machine_ways and machine_menu read of the window, and what was called with which machine."""
    ui_local = {}

    def __init__(self, machines, scope):
        self.machines, self.current_scope, self.did = {m["name"]: m for m in machines}, scope, []
        self.doc = types.SimpleNamespace(path="/n/fleet.yaml", hosts=lambda: [n for n, m in self.machines.items() if not m["standby_of"]])
        self.status = {n: {"standby_of": m["standby_of"]} for n, m in self.machines.items()}

    def __getattr__(self, name):
        if name in ASKS:
            return lambda *a, **_k: self.did.append((name, a))
        raise AttributeError(name)

    def is_host(self):
        return self.current_scope in self.machines

    def ui_machine(self, name):
        return self.machines[name]

    def clients_of(self):
        return {}                   # (no managed computer among them)


def dialog(name):
    class Dialog:
        def __init__(self, win, host):
            win.did.append((name, (host,)))

        def present(self, _win):
            pass
    return Dialog


for _name in ("ui_action", "machine_ways", "machine_menu"):
    setattr(Window, _name, window_part(_name, {"areasmod": areas, "uimod": ui, "FLEET": FLEET, "RebuildDialog": dialog("RebuildDialog"),
                                              "ServerDialog": dialog("ServerDialog")}))


def named(call):
    """The machines a recorded call names."""
    return [n for a in call[1] for n in (a if isinstance(a, list) else [a]) if n in MACHINES]


def machines():
    """The made-up network's, and one that has every entry there is; one new, one a second master in use, one a standby."""
    out = {m["name"]: m for m in made_up_net()["machines"]}
    out["papaya"].update(provider="netcup", luks_kept=True, second_of="sorbet", ok=True)
    out["kumquat"].update(new=True, luks_disk=True, ok=False)
    out["lychee"].update(standby_of="sorbet")
    return list(out.values())


MACHINES = [m["name"] for m in machines()]
PLACES = [FLEET, "defaults", None] + [":" + k for k, _t, _p, _g in areas.keys()] + MACHINES


class TestTheNamedMachine(unittest.TestCase):
    def test_every_action_of_every_machine_from_every_place(self):
        """The same from every place, on the machine it names alone, and there wherever that machine's menu has it."""
        seen = set()
        for m in machines():
            menu = [e[0] for e in ui.machine_menu(m)]
            for key in [e[0] for e in areas.MACHINE_MENU] + list(OWN):
                got = {}
                for place in PLACES:
                    win = Window(machines(), place)
                    then = win.ui_action("machine:%s:%s" % (key, m["name"]))
                    if then is None:
                        got[place] = None
                        continue
                    then()
                    self.assertEqual([named(c) for c in win.did], [[m["name"]]], "machine:%s:%s at %s: %s" % (key, m["name"], place, win.did))
                    got[place] = win.did[0][0]
                    seen.add(key)
                self.assertEqual(len(set(got.values())), 1, "machine:%s:%s is not the same everywhere: %s" % (key, m["name"], got))
                if key not in menu + list(OWN):
                    self.assertEqual(set(got.values()), {None}, key)
        self.assertEqual(seen, {e[0] for e in areas.MACHINE_MENU} | set(OWN))

    def test_a_problems_button_is_there_on_overview(self):
        """facts.ACTIONS: Reboot…, Update…, Remove… of a machine that answers."""
        dos = {x["do"] for acts in facts.ACTIONS.values() for x in acts if x.get("do", "").startswith("machine:")}
        self.assertTrue({"machine:reboot:{host}", "machine:update:{host}", "machine:remove:{host}"} <= dos, dos)
        for do in sorted(dos):
            self.assertIsNotNone(Window(machines(), FLEET).ui_action(do.replace("{host}", "papaya")), do)

    def test_a_machine_that_is_gone_has_none(self):
        for place in PLACES:
            self.assertIsNone(Window(machines(), place).ui_action("machine:reboot:nobody"), place)


if __name__ == "__main__":
    unittest.main()
