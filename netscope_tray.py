# -*- coding: utf-8 -*-
"""
Tray mode and start-on-login — what turns NetScope from a tool you open into
something that just runs.

The tray icon is drawn at runtime rather than shipped as a file, so there is
no asset to bundle. It is static and only reflects whether capture is
running: the dashboard's waveform in blue while active, grey while stopped.
An alert-colored and a throughput-animated version were both tried and
dropped -- see git history if picking this up again.

Start with Windows is an elevated logon task (see below), switched from the
tray menu or with --install-task; the HKCU Run entry is a fallback for a
build without the administrator manifest. The menu matches WinScope's item
for item (1.55): both apps ask for administrator rights only for what needs
them. NetScope's manifest asks at launch because capture does; WinScope's
doesn't, and offers Restart as administrator. Either app, not elevated,
elevates the Start with Windows switch alone (run_elevated), not itself.
"""

from __future__ import annotations

import ctypes
import os
import sys
import threading
import webbrowser

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "NetScope"
TASK_NAME = "NetScope"

# Imported separately: pystray picks a GUI backend at import time and can fail
# where Pillow is perfectly fine (a headless Linux box, for instance). Keeping
# them apart means a missing tray backend doesn't also cost us icon drawing.
try:
    from PIL import Image, ImageDraw
    PIL_OK = True
except Exception as exc:  # pragma: no cover
    PIL_OK = False
    PIL_ERROR = str(exc)

try:
    import pystray
    if not PIL_OK:
        raise ImportError(PIL_ERROR)
    TRAY_OK = True
    TRAY_ERROR = None
except Exception as exc:  # pragma: no cover
    TRAY_OK = False
    TRAY_ERROR = str(exc)


# ---------------------------------------------------------------------------
# Console window
# ---------------------------------------------------------------------------


def owns_console():
    """
    Is the attached console ours, or did we inherit somebody's terminal?

    GetConsoleWindow() returns whatever console this process is attached to.
    Launched from an existing PowerShell or cmd prompt, that is the user's own
    window — hiding it would make their shell vanish. GetConsoleProcessList
    reporting a single attached process means the console was created for us
    and is ours to hide.
    """
    if os.name != "nt":
        return False
    try:
        arr = (ctypes.c_uint * 4)()
        n = ctypes.windll.kernel32.GetConsoleProcessList(arr, 4)
        return n == 1
    except Exception:
        return False


def hide_console():
    """Tuck our own console away in tray mode; never someone else's."""
    if os.name != "nt":
        return False
    if not owns_console():
        return False
    try:
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 0)   # SW_HIDE
            return True
    except Exception:
        pass
    return False


def show_console():
    if os.name != "nt":
        return False
    try:
        hwnd = ctypes.windll.kernel32.GetConsoleWindow()
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 5)   # SW_SHOW
            ctypes.windll.user32.SetForegroundWindow(hwnd)
            return True
    except Exception:
        pass
    return False


def fatal_message(title, text):
    """
    A message box for a startup failure in tray mode.

    NetScopeTray.exe has no console at all, and even `python --tray` hides
    its own console once it owns one — print() before that point can land
    somewhere nobody is looking. A failure that stops NetScope from starting
    has to be seen, so this puts it in front of the user instead.
    """
    if os.name != "nt":
        return False
    try:
        MB_ICONERROR, MB_TOPMOST = 0x10, 0x40000
        ctypes.windll.user32.MessageBoxW(0, text, title, MB_ICONERROR | MB_TOPMOST)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Start on login
# ---------------------------------------------------------------------------


def _launch_command(extra_args=("--tray",)):
    if getattr(sys, "frozen", False):
        base = f'"{sys.executable}"'
    else:
        base = f'"{sys.executable}" "{os.path.abspath(sys.argv[0])}"'
    return base + "".join(" " + a for a in extra_args)


def autostart_status():
    if os.name != "nt":
        return {"supported": False, "enabled": False, "command": ""}
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            value, _ = winreg.QueryValueEx(k, RUN_VALUE)
            return {"supported": True, "enabled": True, "command": value}
    except FileNotFoundError:
        return {"supported": True, "enabled": False, "command": ""}
    except Exception as exc:
        return {"supported": True, "enabled": False, "command": "",
                "error": str(exc)}


def enable_autostart(extra_args=("--tray",)):
    if os.name != "nt":
        return False, "Windows only"
    try:
        import winreg
        cmd = _launch_command(extra_args)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, cmd)
        return True, cmd
    except Exception as exc:
        return False, str(exc)


def disable_autostart():
    if os.name != "nt":
        return False, "Windows only"
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0,
                            winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, RUN_VALUE)
        return True, ""
    except FileNotFoundError:
        return True, ""
    except Exception as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# Start on login, the way an elevated program actually has to do it
#
# NetScope's manifest requests administrator, and Windows will not silently
# elevate anything launched from the Run key — you get a UAC consent prompt at
# every logon, or nothing starts at all. A scheduled task registered with
# HighestAvailable is the supported route: it launches with a full token and no
# prompt. The task is written from XML rather than schtasks flags so the
# execution time limit can be removed (the flag form defaults to killing the
# task after 72 hours) and the battery rules disabled. It starts at logon with
# no delay (1.42.2; it was 20 s, for the network and Npcap to come up). An
# adapter that comes up later is picked up anyway, since adapters are
# re-enumerated, so waiting only lost the first seconds of traffic.
# ---------------------------------------------------------------------------

TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>{user}</Author>
    <Description>Starts NetScope in the notification area at logon.</Description>
    <URI>\\{task}</URI>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{workdir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _current_user():
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    return f"{domain}\\{user}" if domain and user else (user or "")


def tray_twin():
    """
    (path, exists) for the no-console build that should own a logon start.

    _exe_and_args() falls back to the console build without comment when the
    twin is missing, which registers a task that pops a console window at every
    logon and gives no hint why. This lets the caller say so. Returns
    (None, False) when running from source, where there is no twin to look for.
    """
    if not getattr(sys, "frozen", False):
        return None, False
    exe = sys.executable
    if os.path.basename(exe).lower() == "netscopetray.exe":
        return exe, True
    twin = os.path.join(os.path.dirname(exe), "NetScopeTray.exe")
    return twin, os.path.exists(twin)


def is_console_command(cmd):
    """True when a registered task command is the console build."""
    return bool(cmd) and "netscopetray.exe" not in str(cmd).lower()


def _exe_and_args(extra_args=("--tray",)):
    """
    (command, arguments, workdir) for the task action.

    Prefers NetScopeTray.exe when it is sitting next to us: it is built for the
    windows subsystem, so a logon launch never flashes a console.
    """
    if getattr(sys, "frozen", False):
        exe = sys.executable
        twin = os.path.join(os.path.dirname(exe), "NetScopeTray.exe")
        if os.path.basename(exe).lower() != "netscopetray.exe" and os.path.exists(twin):
            exe = twin
        args = list(extra_args)
    else:
        exe = sys.executable
        args = [os.path.abspath(sys.argv[0])] + list(extra_args)
    workdir = os.path.dirname(exe if getattr(sys, "frozen", False)
                              else os.path.abspath(sys.argv[0]))
    return exe, " ".join(f'"{a}"' if " " in a else a for a in args), workdir


def _is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _run(cmd):
    import subprocess
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = (p.stdout or b"").decode("utf-8", "replace") + \
              (p.stderr or b"").decode("utf-8", "replace")
        return p.returncode, out.strip()
    except Exception as exc:
        return -1, str(exc)


_status_cache = {"at": 0.0, "value": None}
_STATUS_TTL = 30.0


def task_status(max_age=_STATUS_TTL):
    """
    Is the logon task registered, and what does it run?

    Cached: this shells out to schtasks, and the dashboard asks for status
    several times a second.
    """
    import time
    if (_status_cache["value"] is not None
            and time.time() - _status_cache["at"] < max_age):
        return _status_cache["value"]
    value = _task_status_uncached()
    _status_cache.update(at=time.time(), value=value)
    return value


def _command_from_xml():
    """
    What the task runs, read from its XML definition.

    The /V listing's field names are translated on a non-English Windows
    ("Task To Run" is not what a German or French one calls it), which left the
    command empty there and so hid the console-build warning. The XML element
    names are the same everywhere.
    """
    import html
    import re
    code, out = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/XML"])
    if code != 0:
        return ""
    cmd = re.search(r"<Command>(.*?)</Command>", out, re.S)
    args = re.search(r"<Arguments>(.*?)</Arguments>", out, re.S)
    if not cmd:
        return ""
    return html.unescape((cmd.group(1) + " " + (args.group(1) if args else "")).strip())


def _task_status_uncached():
    if os.name != "nt":
        return {"supported": False, "exists": False, "command": ""}
    code, out = _run(["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"])
    if code != 0:
        return {"supported": True, "exists": False, "command": ""}
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip().lower()] = v.strip()
    return {
        "supported": True,
        "exists": True,
        "command": info.get("task to run", "") or _command_from_xml(),
        "state": info.get("scheduled task state", info.get("status", "")),
        "last_run": info.get("last run time", ""),
        "last_result": info.get("last result", ""),
        "run_as": info.get("run as user", ""),
    }


def _admin_only_roots():
    roots = []
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"):
        v = os.environ.get(var)
        if v:
            roots.append(os.path.normcase(os.path.abspath(v)))
    return roots


def user_writable_task_paths(extra_args=("--tray",)):
    """
    The files the logon task will run that someone without administrator
    rights could replace.

    The task starts them elevated at every logon with no prompt, so a file in
    a folder the user can write to is a way for anything running as that user
    to get itself run as an administrator. Only a location that needs
    elevation to change (Program Files, the Windows folder) is exempt.
    """
    exe, args, _workdir = _exe_and_args(extra_args)
    paths = [exe]
    if not getattr(sys, "frozen", False):
        paths.append(os.path.abspath(sys.argv[0]))          # the script itself
    roots = _admin_only_roots()
    out = []
    for p in paths:
        n = os.path.normcase(os.path.abspath(p))
        if not any(n == r or n.startswith(r + os.sep) for r in roots):
            out.append(p)
    return out


def _make_xml_file():
    """
    (fd, path) for the task definition, written before schtasks reads it.

    Not the user's temp folder: any program running as the user can change a
    file there between our writing it and the elevated schtasks reading it,
    and would then be registering its own task with administrator rights. The
    Windows temp folder takes an elevated process to modify, and this one is
    elevated by the time it gets here. If it cannot be created there (os.access
    cannot be trusted to say, on Windows: it ignores permissions), fall back to
    the default rather than fail.
    """
    import tempfile
    d = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp")
    try:
        return tempfile.mkstemp(suffix=".xml", dir=d)
    except OSError:
        return tempfile.mkstemp(suffix=".xml")


def install_task(extra_args=("--tray",)):
    """Register the logon task. Needs an elevated process."""
    from xml.sax.saxutils import escape

    if os.name != "nt":
        return False, "Windows only"
    if not _is_admin():
        return False, ("creating a task that runs with highest privileges "
                       "needs an elevated prompt — right-click Command Prompt "
                       "and choose 'Run as administrator', then run this again")

    exe, args, workdir = _exe_and_args(extra_args)
    user = _current_user()
    if not user:
        return False, "could not determine the current user"

    xml = TASK_XML.format(task=escape(TASK_NAME), user=escape(user),
                          command=escape(exe), arguments=escape(args),
                          workdir=escape(workdir))
    path = None
    try:
        # schtasks /XML insists on UTF-16.
        fd, path = _make_xml_file()
        with os.fdopen(fd, "wb") as fh:
            fh.write(xml.encode("utf-16"))
        code, out = _run(["schtasks", "/Create", "/TN", TASK_NAME,
                          "/XML", path, "/F"])
        if code != 0:
            return False, out or f"schtasks exited {code}"
        _status_cache["value"] = None          # force a re-read
        return True, f'{exe} {args}'
    except Exception as exc:
        return False, str(exc)
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def remove_task():
    if os.name != "nt":
        return False, "Windows only"
    code, out = _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
    _status_cache["value"] = None
    if code != 0 and "cannot find" not in out.lower():
        if not _is_admin():
            return False, "deleting the task needs an elevated prompt"
        return False, out or f"schtasks exited {code}"
    return True, ""


def task_exists():
    """For the tray's Start with Windows tick: task_status() is cached, and
    the menu asks each time it opens."""
    return bool(task_status().get("exists"))


def run_elevated(extra_args, timeout=120):
    """
    Run this program again as administrator with `extra_args`, hidden, and
    wait for it: (started, exit_code). started is False when the UAC prompt
    was declined. The tray uses it to switch Start with Windows without
    restarting the whole app elevated: only the one action that needs
    administrator rights gets them.
    """
    if os.name != "nt":
        return False, None
    from ctypes import wintypes

    class SEI(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong),
                    ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR),
                    ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int),
                    ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
                    ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE),
                    ("hProcess", wintypes.HANDLE)]

    if getattr(sys, "frozen", False):
        exe, args = sys.executable, list(extra_args)
    else:
        exe, args = sys.executable, [os.path.abspath(sys.argv[0])] + list(extra_args)
    SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOASYNC, SW_HIDE = 0x40, 0x100, 0
    sei = SEI(cbSize=ctypes.sizeof(SEI), fMask=SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
              lpVerb="runas", lpFile=exe,
              lpParameters=" ".join(f'"{a}"' for a in args), nShow=SW_HIDE)
    try:
        if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(sei)) or not sei.hProcess:
            return False, None
        k32 = ctypes.windll.kernel32
        k32.WaitForSingleObject(sei.hProcess, int(timeout * 1000))
        code = wintypes.DWORD()
        k32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        k32.CloseHandle(sei.hProcess)
        return True, code.value
    except Exception:
        return False, None


def toggle_start_with_windows(elevated):
    """
    Switch the logon task, from the tray: in this process when it is
    elevated, otherwise through one elevated run of --install-task or
    --remove-task. (ok, message); a declined UAC prompt is (True, "") and
    changes nothing.
    """
    on = task_exists()
    if elevated:
        ok, msg = remove_task() if on else install_task()
        if ok and not on:
            disable_autostart()          # never both a task and a Run entry
        return ok, msg
    started, code = run_elevated(["--remove-task" if on else "--install-task"])
    _status_cache["value"] = None
    if not started:
        return True, ""
    if code != 0:
        return False, ("Windows would not " + ("remove" if on else "create") +
                       " the NetScope logon task. Run NetScope.exe --install-task "
                       "from an administrator prompt to see why.")
    if not on:
        disable_autostart()
    return True, ""


def run_task_now():
    if os.name != "nt":
        return False, "Windows only"
    code, out = _run(["schtasks", "/Run", "/TN", TASK_NAME])
    return code == 0, out


# ---------------------------------------------------------------------------
# The icon
# ---------------------------------------------------------------------------

PALETTE = {
    "idle": ((22, 27, 34), (77, 163, 255)),
    "off":  ((22, 27, 34), (110, 118, 129)),
}


def make_icon(state="idle", size=64):
    """The dashboard wordmark's waveform on a rounded tile: blue while
    capturing, grey while stopped. Static -- no alert coloring, no
    throughput animation; both were tried and didn't earn their keep."""
    if not PIL_OK:
        return None
    bg, fg = PALETTE.get(state, PALETTE["idle"])
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([1, 1, size - 2, size - 2], radius=size // 5,
                        fill=bg + (255,))
    # Same glyph as the dashboard's wordmark: a flat line, a spike, a dip.
    m = size / 24.0
    pts = [(3 * m, 12 * m), (7 * m, 12 * m), (10 * m, 4 * m),
           (14 * m, 20 * m), (17 * m, 12 * m), (21 * m, 12 * m)]
    d.line(pts, fill=fg + (255,), width=max(2, int(size / 16)), joint="curve")
    return img


class Tray:
    """Wraps pystray so the rest of the app does not care whether it loaded."""

    def __init__(self, url, on_quit, on_toggle=None, status_fn=None,
                 on_elevate=None, autostart=True):
        self.url = url
        self.on_quit = on_quit
        self.on_toggle = on_toggle
        # Given only when this copy is not elevated: starts an elevated one
        # and returns True, then this one quits. WinScope's menu does the same.
        self.on_elevate = on_elevate
        # False in demo mode, which never touches this machine's real state.
        self.autostart = autostart
        self.status_fn = status_fn or (lambda: {})
        self.icon = None
        self.state = "idle"
        self._stop = threading.Event()

    # -- menu actions -------------------------------------------------------

    def _open(self, *_):
        webbrowser.open(self.url)

    def _toggle(self, *_):
        if self.on_toggle:
            self.on_toggle()
            # Flip now, so the icon and the menu's Pause/Resume agree at once.
            # Not by asking status_fn(): its rate is a delta since the last
            # call, and _refresh() owns that (see _title).
            self.state = "off" if self.state == "idle" else "idle"
            if self.icon:
                self.icon.icon = make_icon(self.state)

    def _console(self, *_):
        show_console()

    def _autostart(self, *_):
        # Off the menu's thread: a UAC prompt can sit there for a while.
        def go():
            ok, msg = toggle_start_with_windows(_is_admin())
            if not ok:
                fatal_message("NetScope", msg)
            if self.icon:
                self.icon.update_menu()
        threading.Thread(target=go, daemon=True, name="tray-autostart").start()

    def _elevate(self, *_):
        if self.on_elevate and self.on_elevate():
            self._quit()

    def _quit(self, *_):
        self._stop.set()
        if self.icon:
            self.icon.visible = False
            self.icon.stop()
        self.on_quit()

    def _title(self, s=None):
        # s is passed in by _refresh(), which already paid for one call to
        # status_fn() this tick. status_fn()'s rate is a stateful delta since
        # the *previous* call, so calling it again here would immediately
        # see ~0 bytes and ~0 elapsed time and report 0 B/s forever.
        if s is None:
            s = self.status_fn() or {}
        bits = ["NetScope"]
        if s.get("rate"):
            bits.append(s["rate"])
        if s.get("packets"):
            bits.append(f"{s['packets']:,} packets")
        a = s.get("alerts") or {}
        if a.get("high"):
            bits.append(f"{a['high']} high alerts")
        elif a.get("total"):
            bits.append(f"{a['total']} alerts")
        if not s.get("running", True):
            bits.append("paused")
        return "  ·  ".join(bits)

    # -- lifecycle ----------------------------------------------------------

    def run(self):
        """Blocks on the tray event loop. Must be called from the main thread."""
        if not TRAY_OK:
            return False
        # The same items, in the same order, as WinScope's tray.
        items = [
            pystray.MenuItem("Open dashboard", self._open, default=True),
            pystray.MenuItem(lambda _: "Resume capture" if self.state == "off"
                             else "Pause capture", self._toggle),
        ]
        if self.autostart:
            items.append(pystray.MenuItem("Start with Windows", self._autostart,
                                          checked=lambda _: task_exists()))
        if self.on_elevate:
            items.append(pystray.MenuItem("Restart as administrator", self._elevate))
        items += [pystray.MenuItem("Show console", self._console),
                  pystray.Menu.SEPARATOR,
                  pystray.MenuItem("Quit", self._quit)]
        self.icon = pystray.Icon("netscope", make_icon("idle"), "NetScope",
                                 pystray.Menu(*items))
        threading.Thread(target=self._refresh, daemon=True,
                         name="tray-refresh").start()
        self.icon.run()
        return True

    def _refresh(self):
        while not self._stop.wait(4.0):
            try:
                s = self.status_fn() or {}
                state = "idle" if s.get("running", True) else "off"
                if self.icon:
                    self.icon.title = self._title(s)
                    if state != self.state:
                        self.state = state
                        self.icon.icon = make_icon(state)
            except Exception:
                pass
