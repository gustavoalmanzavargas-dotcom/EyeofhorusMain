// Phase 67 mobile: static checks desktop preserved, mobile drawer/nav.
import fs from 'node:fs';
const read=p=>fs.readFileSync(p,'utf8');
let fail=0; const ok=(c,m)=>{console.log((c?'PASS':'FAIL')+' '+m); if(!c)fail++;};
const app=read('App.tsx'), css=read('index.css'), side=read('components/Sidebar.tsx');
ok(app.includes('eoh-mobile-nav')&&app.includes("'socQueue'")&&app.includes("'horusSiem'")&&app.includes("'agents'"),'bottom nav Dashboard/SOC/SIEM/Endpoints/Menu');
ok(app.includes('ml-0')&&app.includes('md:ml-64')&&app.includes('md:ml-[76px]'),'content ml-0 mobile, desktop rail preserved');
ok(side.includes('eoh-sidebar')&&side.includes('data-open'),'sidebar drawer hook');
ok(css.includes('@media (max-width:767px)')&&css.includes('translateX(-105%)')&&css.includes('min(19rem,88vw)'),'off-canvas drawer hidden closed');
ok(css.includes('grid-template-columns:minmax(0,1fr)!important'),'stacked cards mobile');
ok(css.includes('main .overflow-x-auto')&&css.includes('min-height:44px'),'tables scroll in card, 44px targets');
ok(css.includes('[role="dialog"]'),'modal full-screen sheet mobile');
for(const p of ['package.json','mobile/package.json','index.html','public/sw.js','public/manifest.webmanifest'])
  ok(read(p).includes('0.67.0')&&!read(p).includes('0.66.0'),p+' v0.67.0 cache-bust');
ok(side.includes('Endpoints / Sentinel')&&side.includes('Threat Map')&&side.includes('Oracle'),'complete sidebar preserved');
console.log(fail?`${fail} FAIL`:'ALL PASS'); process.exit(fail?1:0);
