// Cyverax Horus Shield agent menu-bar app (macOS, JavaScript for Automation).
//
// The Horus logo sits in the menu bar with a status dot on the logo:
// green = Protected, amber = Attention, red = Offline (agent status
// service unreachable). The menu shows the real device state from the
// agent loopback API (http://127.0.0.1:8917/api/status) and offers
// Scan now (POST /api/scan), Open console, View alerts and the local
// status page. Items disable honestly when unavailable. It cannot
// stop or uninstall the agent (tamper lock: console only).
//
// Phase 57: "Open Horus Sentinel" opens a regular resizable window
// (1120x760, minimum 900x600) hosting the agent's loopback Sentinel
// app -- same pages/themes/logo colors as Windows/Linux (Status,
// Protection, Scan, Signatures, Alerts, Settings, Advanced
// Settings, About; no System Optimizer; removal console-only).
// Closing the window hides it back to the menu bar; the agent daemon
// keeps running.
//
// Run by eyeofhorus-tray.sh under the com.eyeofhorus.agent.tray
// LaunchAgent (starts at login). No compiled binary / Xcode needed:
//   osascript -l JavaScript eyeofhorus-menubar.js
// HONEST STATUS: inspected on Linux, NOT live-tested on a real Mac;
// unsigned/un-notarized.
ObjC.import('AppKit');
ObjC.import('Foundation');
ObjC.import('WebKit');

var app = Application.currentApplication();
app.includeStandardAdditions = true;

var PORT = $.NSProcessInfo.processInfo.environment.objectForKey('EOH_STATUS_PORT');
PORT = PORT ? ObjC.unwrap(PORT) : '8917';
var BASE = 'http://127.0.0.1:' + PORT;
var envDir = $.NSProcessInfo.processInfo.environment.objectForKey('EOH_TRAY_DIR');
var scriptDir = envDir ? ObjC.unwrap(envDir) : '/opt/eyeofhorus-agent';
var iconDir = scriptDir + '/icons';

var state = 'offline';
var status = null;
var lastNotified = '';

function sh(cmd) {
  try { return app.doShellScript(cmd); } catch (e) { return null; }
}
function fetchStatus() {
  var out = sh('/usr/bin/curl -fsS --max-time 5 ' + BASE + '/api/status');
  if (!out) return null;
  try { return JSON.parse(out); } catch (e) { return null; }
}
function stateLabel(s) {
  return s === 'protected' ? 'Protected' : s === 'attention' ? 'Attention' : 'Offline';
}
function consoleUrl() {
  if (!status) return '';
  var url = status.consoleUrl || status.server || '';
  return /^https?:\/\/[^\s'"]+$/.test(url) ? url : '';
}

var nsApp = $.NSApplication.sharedApplication;
nsApp.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
var statusItem = $.NSStatusBar.systemStatusBar.statusItemWithLength($.NSVariableStatusItemLength);
var menu = $.NSMenu.alloc.init;
statusItem.menu = menu;

function setIcon() {
  var path = iconDir + '/eyeofhorus-menubar-' + state + '.png';
  var image = $.NSImage.alloc.initWithContentsOfFile(path);
  if (!image || image.isNil()) {
    image = $.NSImage.alloc.initWithContentsOfFile(iconDir + '/eyeofhorus-menubar.png');
  }
  if (image && !image.isNil()) {
    image.size = $.NSMakeSize(18, 18);
    statusItem.button.image = image;
    statusItem.button.title = '';
  } else {
    // Broken install fallback: text only, never a fake logo.
    statusItem.button.title = 'Horus Sentinel: ' + stateLabel(state);
  }
  statusItem.button.toolTip = 'Horus Sentinel - ' + stateLabel(state) +
    (status && status.hostname ? ' - ' + status.hostname : '');
}

function addItem(title, action, enabled) {
  var item = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(title, action || '', '');
  item.enabled = !!enabled;
  if (action) item.target = target;
  menu.addItem(item);
  return item;
}

function rebuildMenu() {
  menu.removeAllItems;
  addItem('Horus Sentinel - ' + stateLabel(state), null, false);
  if (status) {
    addItem('Device: ' + (status.hostname || 'unknown'), null, false);
    addItem('Agent version: ' + (status.version || 'unknown'), null, false);
    addItem('Last heartbeat: ' + (status.lastHeartbeatAt || 'never'), null, false);
    addItem('Last scan: ' + (status.lastScan && status.lastScan.finishedAt
      ? status.lastScan.finishedAt + ' (' + status.lastScan.detections + ' detection(s))'
      : 'never'), null, false);
    var alerts = (status.alerts || []).filter(function (a) { return a && a.message; });
    if (alerts.length) {
      menu.addItem($.NSMenuItem.separatorItem);
      alerts.forEach(function (a) { addItem('! ' + a.message, null, false); });
    }
  } else {
    addItem('Agent status service unreachable', null, false);
  }
  menu.addItem($.NSMenuItem.separatorItem);
  addItem('Open Horus Sentinel', 'openSentinel:', true);
  addItem('Scan now', 'scanNow:', state !== 'offline');
  addItem('Open console', 'openConsole:', !!consoleUrl());
  var hasAlerts = !!(status && (status.alerts || []).length);
  addItem('View alerts', 'openConsole:', !!consoleUrl() && hasAlerts);
  addItem('Agent status page', 'openStatus:', state !== 'offline');
}

function poll() {
  status = fetchStatus();
  if (!status) {
    state = 'offline';
  } else if (status.state === 'protected' || status.state === 'attention') {
    state = status.state;
  } else if ((status.protection && status.protection.isolated) ||
             (status.signatures && status.signatures.stale)) {
    state = 'attention';
  } else {
    state = 'protected';
  }
  setIcon();
  rebuildMenu();
  if (state !== lastNotified) {
    if (state === 'attention' && status) {
      var first = (status.alerts || [])[0];
      app.displayNotification(first ? first.message : 'This device needs attention.',
        { withTitle: 'Horus Sentinel - Attention' });
    } else if (state === 'offline' && lastNotified) {
      app.displayNotification('Agent status service unreachable on this device.',
        { withTitle: 'Horus Sentinel - Offline' });
    } else if (state === 'protected' && lastNotified) {
      app.displayNotification('This device is protected again.',
        { withTitle: 'Horus Sentinel - Protected' });
    }
    lastNotified = state;
  }
}


// --- Horus Sentinel desktop window (phase 57) ---
var sentinelWindow = null;
var sentinelWebView = null;
function openSentinelWindow() {
  if (!sentinelWindow) {
    var rect = $.NSMakeRect(0, 0, 1120, 760);
    // titled | closable | miniaturizable | resizable
    var style = $.NSWindowStyleMaskTitled | $.NSWindowStyleMaskClosable |
      $.NSWindowStyleMaskMiniaturizable | $.NSWindowStyleMaskResizable;
    sentinelWindow = $.NSWindow.alloc.initWithContentRectStyleMaskBackingDefer(
      rect, style, $.NSBackingStoreBuffered, false);
    sentinelWindow.title = 'Horus Sentinel';
    sentinelWindow.minSize = $.NSMakeSize(900, 600);
    sentinelWindow.releasedWhenClosed = false;
    sentinelWindow.delegate = target;
    var config = $.WKWebViewConfiguration.alloc.init;
    sentinelWebView = $.WKWebView.alloc.initWithFrameConfiguration(
      rect, config);
    sentinelWebView.autoresizingMask =
      $.NSViewWidthSizable | $.NSViewHeightSizable;
    sentinelWindow.contentView = sentinelWebView;
    sentinelWindow.center;
  }
  var url = $.NSURL.URLWithString(BASE + '/');
  sentinelWebView.loadRequest($.NSURLRequest.requestWithURL(url));
  nsApp.setActivationPolicy($.NSApplicationActivationPolicyRegular);
  sentinelWindow.makeKeyAndOrderFront(null);
  nsApp.activateIgnoringOtherApps(true);
}

ObjC.registerSubclass({
  name: 'EOHMenuTarget',
  methods: {
    'scanNow:': {
      types: ['void', ['id']],
      implementation: function (sender) {
        var ok = sh('/usr/bin/curl -fsS --max-time 10 -X POST -H "X-Eyeofhorus-Status: 1" ' + BASE + '/api/scan');
        app.displayNotification(
          ok !== null ? 'Scan started; results go to the console.'
                      : 'Agent status service unreachable.',
          { withTitle: 'Horus Sentinel' });
        poll();
      }
    },
    'openConsole:': {
      types: ['void', ['id']],
      implementation: function (sender) {
        var url = consoleUrl();
        if (url) sh('/usr/bin/open ' + "'" + url.replace(/'/g, "'\\''") + "'");
      }
    },
    'openStatus:': {
      types: ['void', ['id']],
      implementation: function (sender) { sh('/usr/bin/open ' + BASE + '/'); }
    },
    'openSentinel:': {
      types: ['void', ['id']],
      implementation: function (sender) { openSentinelWindow(); }
    },
    'windowShouldClose:': {
      types: ['bool', ['id']],
      implementation: function (sender) {
        // Close hides to the menu bar; agent keeps running.
        if (sentinelWindow) sentinelWindow.orderOut(null);
        nsApp.setActivationPolicy($.NSApplicationActivationPolicyAccessory);
        return false;
      }
    },
    'poll:': {
      types: ['void', ['id']],
      implementation: function (sender) { poll(); }
    }
  }
});
var target = $.EOHMenuTarget.alloc.init;

poll();
$.NSTimer.scheduledTimerWithTimeIntervalTargetSelectorUserInfoRepeats(
  15, target, 'poll:', null, true);
nsApp.run;
