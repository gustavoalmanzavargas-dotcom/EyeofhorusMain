#!/usr/bin/env python3
"""Eyeofhorus agent tray (Linux desktop, user session).

The Horus logo sits in the system tray / status area with a status
dot on the logo: green = Protected, amber = Attention, red =
Offline (agent status service unreachable). The menu shows the real
device state from the agent loopback API
(http://127.0.0.1:8917/api/status) and offers Scan now
(POST /api/scan), Open console, View alerts and the local status
page. Items disable honestly when unavailable. It cannot stop or
uninstall the agent (tamper lock: console only); closing the tray
icon leaves the agent daemon running.

Uses AyatanaAppIndicator3/AppIndicator3 when available, else
Gtk.StatusIcon. If PyGObject is missing entirely this exits quietly
and the Eyeofhorus Agent Status launcher (Horus icon) still opens
the status page. Started at login via the autostart .desktop entry
installed with the agent packages.

HONEST STATUS: syntax-checked on Linux; tray GUI not live-tested on
a real desktop session in the build sandbox.
"""
import json
import os
import sys
import threading
import urllib.request
import webbrowser

PORT = os.environ.get("EOH_STATUS_PORT", "8917")
BASE = f"http://127.0.0.1:{PORT}"
ICON_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icons")

try:
    import gi

    gi.require_version("Gtk", "3.0")
    from gi.repository import GLib, Gtk
except Exception:
    sys.exit(0)  # no GUI toolkit: launcher icon still works

Indicator = None
for _name in ("AyatanaAppIndicator3", "AppIndicator3"):
    try:
        gi.require_version(_name, "0.1")
        Indicator = __import__("gi.repository", fromlist=[_name])
        Indicator = getattr(Indicator, _name)
        break
    except Exception:
        Indicator = None


def icon_path(state):
    for name in (f"eyeofhorus-{state}-64.png", "eyeofhorus-64.png",
                 f"eyeofhorus-{state}.png", "eyeofhorus.png"):
        path = os.path.join(ICON_DIR, name)
        if os.path.exists(path):
            return path
    return ""


def fetch_status():
    try:
        with urllib.request.urlopen(BASE + "/api/status", timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


class Tray:
    def __init__(self):
        self.state = "offline"
        self.status = None
        self.menu = Gtk.Menu()
        self.items = {}
        for key, label in [
            ("title", "Horus Sentinel - Offline"),
            ("device", ""),
            ("heartbeat", ""),
            ("scan_info", ""),
            ("alerts_info", ""),
        ]:
            item = Gtk.MenuItem(label=label)
            item.set_sensitive(False)
            self.menu.append(item)
            self.items[key] = item
        self.menu.append(Gtk.SeparatorMenuItem())
        for key, label, handler in [
            ("scan", "Scan now", self.on_scan),
            ("console", "Open console", self.on_console),
            ("alerts", "View alerts", self.on_console),
            ("status_page", "Agent status page", self.on_status_page),
        ]:
            item = Gtk.MenuItem(label=label)
            item.connect("activate", handler)
            self.menu.append(item)
            self.items[key] = item
        self.menu.append(Gtk.SeparatorMenuItem())
        close = Gtk.MenuItem(label="Close tray icon (agent keeps running)")
        close.connect("activate", lambda *_: Gtk.main_quit())
        self.menu.append(close)
        self.menu.show_all()

        if Indicator is not None:
            self.indicator = Indicator.Indicator.new(
                "eyeofhorus-agent", icon_path("offline") or "eyeofhorus",
                Indicator.IndicatorCategory.APPLICATION_STATUS)
            self.indicator.set_status(Indicator.IndicatorStatus.ACTIVE)
            self.indicator.set_menu(self.menu)
            self.status_icon = None
        else:
            self.indicator = None
            self.status_icon = Gtk.StatusIcon()
            self.status_icon.set_visible(True)
            self.status_icon.connect(
                "popup-menu",
                lambda icon, button, time: self.menu.popup(
                    None, None, Gtk.StatusIcon.position_menu,
                    icon, button, time))
            self.status_icon.connect(
                "activate", lambda *_: self.on_status_page())
        self.poll()
        GLib.timeout_add_seconds(15, self.poll)

    def console_url(self):
        if not self.status:
            return ""
        url = self.status.get("consoleUrl") or self.status.get("server") or ""
        return url if url.startswith(("http://", "https://")) else ""

    def poll(self):
        def work():
            status = fetch_status()
            GLib.idle_add(self.apply, status)
        threading.Thread(target=work, daemon=True).start()
        return True  # keep the GLib timer

    def apply(self, status):
        self.status = status
        if not status:
            self.state = "offline"
        elif status.get("state") in ("protected", "attention"):
            self.state = status["state"]
        elif (status.get("protection", {}).get("isolated")
              or status.get("signatures", {}).get("stale")):
            self.state = "attention"
        else:
            self.state = "protected"
        label = self.state.capitalize()
        path = icon_path(self.state)
        if self.indicator is not None:
            if path:
                self.indicator.set_icon_full(path, f"Horus Sentinel - {label}")
            self.indicator.set_title(f"Horus Sentinel - {label}")
        elif self.status_icon is not None:
            if path:
                self.status_icon.set_from_file(path)
            self.status_icon.set_tooltip_text(f"Horus Sentinel - {label}")
        self.items["title"].set_label(f"Horus Sentinel - {label}")
        if status:
            self.items["device"].set_label(
                f"Device: {status.get('hostname', 'unknown')} "
                f"(agent {status.get('version', 'unknown')})")
            self.items["heartbeat"].set_label(
                f"Last heartbeat: {status.get('lastHeartbeatAt') or 'never'}")
            last = status.get("lastScan") or {}
            self.items["scan_info"].set_label(
                "Last scan: " + (
                    f"{last.get('finishedAt')} "
                    f"({last.get('detections', 0)} detection(s))"
                    if last.get("finishedAt") else "never"))
            alerts = [a for a in status.get("alerts", []) if a.get("message")]
            self.items["alerts_info"].set_label(
                "Alerts: " + ("; ".join(a["message"] for a in alerts)
                              if alerts else "none"))
        else:
            self.items["device"].set_label("Agent status service unreachable")
            self.items["heartbeat"].set_label("")
            self.items["scan_info"].set_label("")
            self.items["alerts_info"].set_label("")
            alerts = []
        online = self.state != "offline"
        self.items["scan"].set_sensitive(online)
        self.items["status_page"].set_sensitive(online)
        self.items["console"].set_sensitive(bool(self.console_url()))
        self.items["alerts"].set_sensitive(
            bool(self.console_url()) and bool(alerts))
        return False

    def on_scan(self, *_):
        def work():
            try:
                req = urllib.request.Request(
                    BASE + "/api/scan", data=b"", method="POST",
                    headers={"X-Eyeofhorus-Status": "1"})
                urllib.request.urlopen(req, timeout=10).read()
            except Exception:
                pass
            GLib.idle_add(lambda: self.poll() and False)
        threading.Thread(target=work, daemon=True).start()

    def on_console(self, *_):
        url = self.console_url()
        if url:
            webbrowser.open(url)

    def on_status_page(self, *_):
        webbrowser.open(BASE + "/")


if __name__ == "__main__":
    Tray()
    Gtk.main()
