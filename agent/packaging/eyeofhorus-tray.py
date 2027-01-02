#!/usr/bin/env python3
"""Horus Sentinel desktop app + tray (Linux desktop, user session).

Phase 57: a regular resizable Horus Sentinel window (1120x760,
minimum 900x600, minimize/maximize, taskbar presence) with the same
pages as Windows/macOS -- Status, Protection, Scan, Signatures,
Alerts, Settings, Advanced Settings, About -- in the Horus logo
colors with dark/light/system themes. Closing the window hides it to
the tray; the agent daemon keeps running. Settings toggles POST to
the header-guarded loopback API and a failed control does not flip.
No System Optimizer; no local uninstall/stop (console-only removal).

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
and the Cyverax Horus Shield Agent Status launcher (Horus icon) still opens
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


def post_json(path, payload=None):
    try:
        data = json.dumps(payload).encode() if payload is not None else b""
        req = urllib.request.Request(
            BASE + path, data=data, method="POST",
            headers={"X-Eyeofhorus-Status": "1",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except Exception as exc:
        return {"error": str(exc)}


def theme_pref_path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "horus-sentinel", "theme")


def load_theme():
    try:
        with open(theme_pref_path()) as fh:
            value = fh.read().strip()
        return value if value in ("dark", "light", "system") else "system"
    except Exception:
        return "system"


def save_theme(value):
    try:
        os.makedirs(os.path.dirname(theme_pref_path()), exist_ok=True)
        with open(theme_pref_path(), "w") as fh:
            fh.write(value)
    except Exception:
        pass


def apply_theme(value):
    settings = Gtk.Settings.get_default()
    if settings is not None:
        settings.set_property("gtk-application-prefer-dark-theme",
                              value == "dark")


class SentinelWindow(Gtk.Window):
    """Resizable Horus Sentinel window mirroring Windows/macOS pages."""

    PAGES = ["Status", "Protection", "Scan", "Signatures", "Alerts",
             "Settings", "Advanced Settings", "About"]

    def __init__(self, tray):
        super().__init__(title="Horus Sentinel")
        self.tray = tray
        self._updating = False
        self.set_default_size(1120, 760)
        self.set_size_request(900, 600)
        self.set_resizable(True)
        icon = icon_path("protected") or icon_path("offline")
        if icon:
            try:
                self.set_icon_from_file(icon)
            except Exception:
                pass
        self.connect("delete-event", self._on_close)
        notebook = Gtk.Notebook()
        notebook.set_tab_pos(Gtk.PositionType.LEFT)
        self.labels = {}
        self.switches = {}
        for page in self.PAGES:
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
            box.set_margin_top(18); box.set_margin_bottom(18)
            box.set_margin_start(22); box.set_margin_end(22)
            heading = Gtk.Label(label=page, xalign=0)
            heading.set_markup(f"<span size='x-large' weight='bold'>{page}</span>")
            box.pack_start(heading, False, False, 0)
            label = Gtk.Label(label="", xalign=0, yalign=0)
            label.set_line_wrap(True)
            label.set_selectable(True)
            self.labels[page] = label
            box.pack_start(label, False, False, 0)
            if page == "Scan":
                btn = Gtk.Button(label="Scan now")
                btn.connect("clicked", lambda *_: tray.on_scan())
                box.pack_start(btn, False, False, 0)
            if page == "Signatures":
                btn = Gtk.Button(label="Update signatures now")
                btn.connect("clicked", lambda *_: self._update_signatures())
                box.pack_start(btn, False, False, 0)
            if page == "Alerts":
                btn = Gtk.Button(label="View alerts in console")
                btn.connect("clicked", lambda *_: tray.on_console())
                box.pack_start(btn, False, False, 0)
            if page == "Settings":
                combo = Gtk.ComboBoxText()
                for value in ("system", "dark", "light"):
                    combo.append(value, value.capitalize())
                combo.set_active_id(load_theme())
                combo.connect("changed", self._on_theme)
                row = Gtk.Box(spacing=10)
                row.pack_start(Gtk.Label(label="Theme"), False, False, 0)
                row.pack_start(combo, False, False, 0)
                box.pack_start(row, False, False, 0)
            if page == "Advanced Settings":
                for key, text in [("firewall", "Firewall"),
                                  ("webShield", "WebShield"),
                                  ("realtime", "Realtime protection")]:
                    row = Gtk.Box(spacing=10)
                    row.pack_start(Gtk.Label(label=text, xalign=0), True, True, 0)
                    switch = Gtk.Switch()
                    switch.connect("notify::active", self._on_toggle, key, text)
                    self.switches[key] = switch
                    row.pack_start(switch, False, False, 0)
                    box.pack_start(row, False, False, 0)
                note = Gtk.Label(
                    label="A control that cannot be applied on this host "
                          "reports its real error and does not flip.",
                    xalign=0)
                note.set_line_wrap(True)
                box.pack_start(note, False, False, 0)
            self.message = Gtk.Label(label="", xalign=0)
            self.message.set_line_wrap(True)
            box.pack_start(self.message, False, False, 0)
            notebook.append_page(box, Gtk.Label(label=page))
        self.add(notebook)
        apply_theme(load_theme())

    def _on_close(self, *_):
        self.hide()  # minimize to tray; agent keeps running
        return True

    def _on_theme(self, combo):
        value = combo.get_active_id() or "system"
        save_theme(value)
        apply_theme(value)

    def _update_signatures(self):
        def work():
            result = post_json("/api/signatures/update")
            text = ("A signature update is already running."
                    if result.get("alreadyRunning")
                    else "Signature update started." if result.get("started")
                    else f"Update failed: {result.get('error', 'unknown')}")
            GLib.idle_add(self.message.set_text, text)
            GLib.idle_add(lambda: self.tray.poll() and False)
        threading.Thread(target=work, daemon=True).start()

    def _on_toggle(self, switch, _param, key, text):
        if self._updating:
            return
        want = switch.get_active()
        if not want:
            dialog = Gtk.MessageDialog(
                transient_for=self, modal=True,
                message_type=Gtk.MessageType.WARNING,
                buttons=Gtk.ButtonsType.YES_NO,
                text=f"Turn off {text}? This device will be less protected.")
            answer = dialog.run()
            dialog.destroy()
            if answer != Gtk.ResponseType.YES:
                self._updating = True
                switch.set_active(True)
                self._updating = False
                return

        def work():
            result = post_json("/api/settings", {key: want})
            applied = (result.get("applied") or {}).get(key) or {}
            text_out = (applied.get("detail") or "Applied.") if applied.get("ok") \
                else f"Not changed: {applied.get('error') or result.get('error', 'agent unreachable')}"
            GLib.idle_add(self.message.set_text, text_out)
            GLib.idle_add(lambda: self.tray.poll() and False)
        threading.Thread(target=work, daemon=True).start()

    def refresh(self, status, state):
        label = state.capitalize()
        if not status:
            text = ("Offline\n\nThe Horus Sentinel agent service is not "
                    "answering on this device. Protection state is "
                    "unknown -- not assumed.")
            for page in self.PAGES:
                self.labels[page].set_text(text)
            return
        sig = status.get("signatures") or {}
        sent = status.get("sentinel") or {}
        settings = sent.get("settings") or {}
        alerts = [a.get("message", "") for a in status.get("alerts", [])
                  if a.get("message")]
        last = status.get("lastScan") or {}
        sources = sig.get("sources") or []
        source_lines = "\n".join(
            f"{src.get('name')}: "
            f"{src.get('count') if src.get('count') is not None else 'unknown'} "
            f"{src.get('unit', '')} · updated {src.get('updatedAt') or '—'} "
            f"· {src.get('state', '')}" for src in sources) or "No source data reported."
        if sig.get("hashIoc") and not sig["hashIoc"].get("configured"):
            source_lines += ("\n\nabuse.ch hash feeds need a free Auth-Key "
                             "(ABUSE_CH_AUTH_KEY); not configured.")
        self.labels["Status"].set_text(
            f"{label}\n\n" + ("\n".join(alerts) or "All protections are on.")
            + f"\n\nDevice: {status.get('hostname', 'unknown')} "
              f"(agent {status.get('version', 'unknown')})"
            + f"\nLast heartbeat: {status.get('lastHeartbeatAt') or 'never'}"
            + f"\nConsole: {status.get('consoleUrl') or 'not enrolled'}")
        self.labels["Protection"].set_text(
            f"Realtime protection: {'On' if settings.get('realtime') else 'Off'}\n"
            f"Firewall: {'On' if settings.get('firewall') else 'Off'}\n"
            f"WebShield: {'On' if settings.get('webShield') else 'Off'}\n"
            f"ClamAV: {'installed' if (sig.get('clamav') or {}).get('installed') else 'not installed'}\n"
            f"YARA: {'installed' if (sig.get('yara') or {}).get('installed') else 'not installed'}\n"
            f"Tamper lock: enabled -- removal only from the web console/SOC\n"
            f"Isolated: {'YES' if (status.get('protection') or {}).get('isolated') else 'No'}")
        self.labels["Scan"].set_text(
            f"Last scan: {last.get('finishedAt') or 'never'}\n"
            f"Files scanned: {last.get('filesScanned', '—')}\n"
            f"Detections: {last.get('detections', '—')}\n"
            f"Quarantined files: {status.get('quarantineCount', 0)}")
        self.labels["Signatures"].set_text(source_lines)
        self.labels["Alerts"].set_text(
            "\n".join(alerts) or "No alerts on this device.")
        self.labels["Settings"].set_text(
            "Theme applies to this window. Notifications and "
            "start-at-login are managed by the tray app.")
        self.labels["Advanced Settings"].set_text(
            "Applied by the agent service; persisted in agent config.")
        self.labels["About"].set_text(
            f"Horus Sentinel\nAgent version: {status.get('version', 'unknown')}\n"
            f"Device: {status.get('hostname', 'unknown')}\n"
            f"Operating system: {status.get('os', 'unknown')}\n"
            "Removal: only from the web console/SOC (tamper-locked)\n"
            "License: proprietary -- paid per endpoint; see console "
            "Terms & Conditions.")
        self._updating = True
        for key, switch in self.switches.items():
            switch.set_active(bool(settings.get(key)))
        self._updating = False


class Tray:
    def __init__(self):
        self.state = "offline"
        self.status = None
        self.window = SentinelWindow(self)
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
            ("open", "Open Horus Sentinel", self.on_open_window),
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
                "activate", lambda *_: self.on_open_window())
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
        self.window.refresh(status, self.state)
        self.items["scan"].set_sensitive(online)
        self.items["status_page"].set_sensitive(online)
        self.items["console"].set_sensitive(bool(self.console_url()))
        self.items["alerts"].set_sensitive(
            bool(self.console_url()) and bool(alerts))
        return False

    def on_open_window(self, *_):
        self.window.refresh(self.status, self.state)
        self.window.show_all()
        self.window.present()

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
    tray = Tray()
    if "--window" in sys.argv:
        tray.on_open_window()
    Gtk.main()
