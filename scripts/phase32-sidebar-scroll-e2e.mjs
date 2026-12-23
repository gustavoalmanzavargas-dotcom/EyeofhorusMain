#!/usr/bin/env node
// Phase 32 E2E: sidebar click must not jump the sidebar to the top.
//
// Root cause: NavGroup/NavItem were defined INSIDE Sidebar's render,
// so every render (a click changes currentView in App; the 30s agent
// refresh re-renders too) created new component types and React
// unmounted/remounted the whole nav subtree. The scrollable <nav>
// lost its content for a commit, the browser clamped scrollTop to 0,
// and the sidebar jumped to the top on every click (focus lost too).
//
// Fix: module-scope NavGroup/NavItem (DOM nodes persist across
// renders), explicit nav scroll save/restore, and group open/closed
// state persisted across navigation and reloads. Design unchanged.
//
// This test renders the REAL Sidebar component in jsdom (dev-only
// dependency, excluded from shipped bundles via --omit=dev), scrolls
// the nav down, clicks bottom items, and asserts scroll position,
// DOM-node identity (no remount), focus target survival, and group
// state are all preserved. jsdom has no layout, so scrollTop is a
// plain property here: the DOM-node-identity checks are what prove
// the remount (the real-browser scroll clamp) is gone, and the
// clamp-simulation check proves the restore guard.
// Run: node scripts/phase32-sidebar-scroll-e2e.mjs
import fs from 'fs'; import os from 'os'; import path from 'path';
import { JSDOM } from 'jsdom';
import * as esbuild from 'esbuild';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

// ---------- Structural: nav components are module-scope ----------
{
  const src = fs.readFileSync('components/Sidebar.tsx', 'utf8');
  const sidebarAt = src.indexOf('const Sidebar:');
  check('NavGroup defined at module scope (before Sidebar)',
    src.indexOf('const NavGroup:') > -1 && src.indexOf('const NavGroup:') < sidebarAt);
  check('NavItem defined at module scope (before Sidebar)',
    src.indexOf('const NavItem:') > -1 && src.indexOf('const NavItem:') < sidebarAt);
  check('no nested NavGroup/NavItem definitions inside Sidebar render',
    !/^[ \t]+const Nav(Group|Item)\b/m.test(src));
  check('nav scroll save/restore wired (ref + onScroll + sessionStorage)',
    src.includes('navRef') && src.includes('onScroll={handleNavScroll}') &&
    src.includes('eoh_sidebar_scroll'));
  check('group state persisted (eoh_sidebar_modules)',
    src.includes('eoh_sidebar_modules'));
}

// ---------- DOM: real Sidebar in jsdom ----------
const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>',
  { url: 'https://localhost:3000/' });
for (const k of ['HTMLElement', 'Element', 'Node', 'Event', 'MouseEvent', 'getComputedStyle']) {
  globalThis[k] = dom.window[k];
}
Object.defineProperty(globalThis, 'navigator', { value: dom.window.navigator, configurable: true });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
globalThis.localStorage = dom.window.localStorage;
globalThis.sessionStorage = dom.window.sessionStorage;
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p32-'));
const entry = path.join(tmp, 'entry.tsx');
fs.writeFileSync(entry, `
import React, { useState, act } from 'react';
import { createRoot } from 'react-dom/client';
import Sidebar from ${JSON.stringify(path.resolve('components/Sidebar.tsx'))};
function Harness() {
  const [view, setView] = useState('dashboard');
  const [open, setOpen] = useState(true);
  return <Sidebar isOpen={open} setIsOpen={setOpen} currentView={view} setView={setView} />;
}
export { act };
export function mount(el) {
  const root = createRoot(el);
  act(() => { root.render(<Harness />); });
  return root;
}
`);
const bundle = path.join(tmp, 'bundle.cjs');
esbuild.buildSync({
  entryPoints: [entry], bundle: true, platform: 'node', format: 'cjs',
  outfile: bundle, jsx: 'automatic', logLevel: 'silent',
  nodePaths: [path.resolve('node_modules')],
  define: { 'process.env.NODE_ENV': '"development"' },
});
const { mount, act } = await import(bundle);

const byLabel = (label) =>
  [...document.querySelectorAll('button')].find((b) => b.getAttribute('aria-label') === label);
const click = (el) => act(() => {
  el.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true }));
});

const rootEl = document.getElementById('root');
let root = mount(rootEl);
const nav = document.querySelector('nav');
check('sidebar nav rendered', !!nav);
check('top item rendered (HORUS COMMAND)', !!byLabel('HORUS COMMAND'));

// Expand the bottom group (closed by default), like an operator would.
const settingsGroup = byLabel('ADMIN & SETTINGS');
check('ADMIN & SETTINGS group present', !!settingsGroup);
click(settingsGroup);
const apiKeys = byLabel('API Keys');
check('API Keys item appears after expanding group', !!apiKeys);

// Operator scrolls the sidebar down to the bottom items.
nav.scrollTop = 640;
act(() => { nav.dispatchEvent(new dom.window.Event('scroll', { bubbles: true })); });
check('nav scrolled to 640', nav.scrollTop === 640);

// Click a bottom item: view changes, sidebar must NOT jump to top.
apiKeys.focus();
click(apiKeys);
check('click navigated (aria-current=page on API Keys)',
  byLabel('API Keys')?.getAttribute('aria-current') === 'page');
check('sidebar scroll preserved after click (no jump to top)',
  nav.scrollTop === 640, `scrollTop=${nav.scrollTop}`);
check('clicked button is the SAME DOM node (no remount)',
  byLabel('API Keys') === apiKeys);
check('focus survived the click (same node still focused)',
  document.activeElement === apiKeys);
check('group stayed expanded after navigation', !!byLabel('System Config'));
check('group state persisted to localStorage',
  JSON.parse(localStorage.getItem('eoh_sidebar_modules') || '{}').settings === true);

// Click another bottom item; still no jump, still no remount.
const sysConfig = byLabel('System Config');
click(sysConfig);
check('second click: scroll still 640', nav.scrollTop === 640, `scrollTop=${nav.scrollTop}`);
check('second click: same DOM node', byLabel('System Config') === sysConfig);
check('second click: aria-current moved',
  byLabel('System Config')?.getAttribute('aria-current') === 'page' &&
  byLabel('API Keys')?.getAttribute('aria-current') !== 'page');

// Simulate a browser scroll clamp (content disturbance resetting
// scrollTop without a user scroll): the restore guard must put it back.
nav.scrollTop = 0;
click(byLabel('Branding & Whitelabel'));
check('restore guard recovers scroll after simulated clamp',
  nav.scrollTop === 640, `scrollTop=${nav.scrollTop}`);

// Reload: fresh mount must restore group state + scroll position.
act(() => { root.unmount(); });
rootEl.innerHTML = '';
root = mount(rootEl);
const nav2 = document.querySelector('nav');
check('after reload: ADMIN & SETTINGS still expanded (nav state preserved)',
  !!byLabel('API Keys'));
check('after reload: sidebar scroll restored from session',
  nav2.scrollTop === 640, `scrollTop=${nav2.scrollTop}`);
act(() => { root.unmount(); });

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\nPhase 32 sidebar scroll: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
