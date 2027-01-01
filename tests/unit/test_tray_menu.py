"""
1.55: the tray menu matches WinScope's item for item: Start with Windows
(ticked while the logon task exists, missing in demo mode), Restart as
administrator only when this copy isn't elevated, and a Start with Windows
switch that elevates just itself when the app isn't elevated.
"""
import os, sys, types
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", ".."))
import netscope_tray as T

fails = []
def check(n, c, extra=""):
    print(("PASS  " if c else "FAIL  ") + n + (("  -- " + str(extra)) if extra and not c else ""))
    if not c: fails.append(n)

# A stand-in pystray that records the menu instead of showing it.
class Item:
    def __init__(self, text, action=None, default=False, checked=None):
        self.text, self.action, self.checked = text, action, checked
    def label(self):
        return self.text(None) if callable(self.text) else self.text
SEP = Item("---")
class Menu:
    SEPARATOR = SEP
    def __init__(self, *items):
        self.items = items
class Icon:
    def __init__(self, name, icon, title, menu):
        self.menu, self.icon, self.title = menu, icon, title
    def run(self):
        pass
    def update_menu(self):
        pass
fake = types.SimpleNamespace(MenuItem=Item, Menu=Menu, Icon=Icon)

def labels(**kw):
    tr = T.Tray(url="http://x", on_quit=lambda: None, **kw)
    with mock.patch.object(T, "pystray", fake, create=True), \
         mock.patch.object(T, "TRAY_OK", True), \
         mock.patch.object(T.threading, "Thread"):
        tr.run()
    return tr, [i.label() for i in tr.icon.menu.items]

tr, got = labels()
check("the menu is WinScope's, in its order",
      got == ["Open dashboard", "Pause capture", "Start with Windows", "Show console",
              "---", "Quit"], got)
start = [i for i in tr.icon.menu.items if i.label() == "Start with Windows"][0]
with mock.patch.object(T, "task_status", return_value={"exists": True}):
    check("Start with Windows is ticked while the task exists", start.checked(None) is True)
with mock.patch.object(T, "task_status", return_value={"exists": False}):
    check("...and not when it doesn't", start.checked(None) is False)
tr.state = "off"
check("paused, the item says Resume capture", tr.icon.menu.items[1].label() == "Resume capture")

_, got = labels(on_elevate=lambda: True)
check("not elevated: Restart as administrator follows Start with Windows",
      got[2:4] == ["Start with Windows", "Restart as administrator"], got)
_, got = labels(autostart=False)
check("demo mode has no Start with Windows", "Start with Windows" not in got, got)

# Pause flips the icon's state at once, without asking status_fn.
asked = []
tr = T.Tray(url="http://x", on_quit=lambda: None, on_toggle=lambda: None,
            status_fn=lambda: asked.append(1) or {})
tr._toggle()
check("Pause flips the state at once", tr.state == "off")
check("...without calling status_fn", asked == [])

# The switch itself.
def toggle(elevated, exists, elevated_run=(True, 0)):
    calls = []
    with mock.patch.object(T, "task_exists", return_value=exists), \
         mock.patch.object(T, "install_task", side_effect=lambda: calls.append("install") or (True, "x")), \
         mock.patch.object(T, "remove_task", side_effect=lambda: calls.append("remove") or (True, "")), \
         mock.patch.object(T, "disable_autostart", side_effect=lambda: calls.append("runkey") or (True, "")), \
         mock.patch.object(T, "run_elevated", side_effect=lambda a: calls.append(a) or elevated_run):
        return T.toggle_start_with_windows(elevated), calls

r, c = toggle(True, False)
check("elevated, off: installs here and clears a Run entry", r[0] and c == ["install", "runkey"], c)
r, c = toggle(True, True)
check("elevated, on: removes here", r[0] and c == ["remove"], c)
r, c = toggle(False, False)
check("not elevated: one elevated --install-task, nothing restarted",
      r[0] and c == [["--install-task"], "runkey"], c)
r, c = toggle(False, True)
check("not elevated, on: one elevated --remove-task", r[0] and c == [["--remove-task"]], c)
r, c = toggle(False, False, elevated_run=(False, None))
check("a declined UAC prompt changes nothing and says nothing",
      r == (True, "") and c == [["--install-task"]], (r, c))
r, c = toggle(False, False, elevated_run=(True, 1))
check("a failed elevated run is reported", not r[0] and "logon task" in r[1], r)

print()
print(f"{'FAILED' if fails else 'ALL PASSED'}: {len(fails)} failure(s)")
sys.exit(1 if fails else 0)
