# Phase 67 (v0.67.0) — Mobile console

Phones (<=768px): sidebar is an off-canvas drawer (hidden when
closed, min(19rem,88vw) open, complete sidebar/logo unchanged),
content ml-0, bottom nav Dashboard/SOC/SIEM/Endpoints/Menu with
safe-area padding, stacked cards, tables scroll inside their
card, full-screen modal sheets, 44px targets, compact login
unchanged. Desktop >768px preserved exactly (rail/expanded
sidebar, approved design, B+C logo).

Verification: `npm run test:phase67`, tsc, production build,
headless 360/390/430 + desktop no-overflow check (see PR).
Honest limits: unsigned/un-notarized Win/Mac, real-device test
is Gustavo's container/phone. Not full production.
