// Check the shipped file from disk with no network. Use a disposable browser profile.
import assert from "node:assert/strict";
import {wait, withChrome} from "../tools/chrome_session.mjs";

await withChrome(async ({call, ev, errors})=>{
  const viewport=width=>call("Emulation.setDeviceMetricsOverride",
    {width,height:820,deviceScaleFactor:1,mobile:width<600});
  await call("Runtime.enable");
  await call("Network.enable");
  await call("Network.emulateNetworkConditions",{offline:true,latency:0,downloadThroughput:0,uploadThroughput:0});
  await viewport(1356);
  await call("Page.navigate",{url:new URL("../index.html",import.meta.url).href});
  await wait(()=>ev("document.readyState==='complete' && !!document.querySelector('.sample button')"),"offline guide");
  assert.deepEqual(await ev("[...document.querySelectorAll('article')].map(a=>a.id)"),
    ["readme","guide","connections","channels","policy","vps","operations","security",
     "notifications","metrics","backup","updates","xray","maintenance","parity_progress"]);
  assert.ok(await ev("document.querySelector('#connections')?.textContent.includes('Мои туннели')"));
  assert.ok(await ev("document.getElementById('guide--dns-cache') && document.querySelector('#guide').textContent.includes('Очистить кэш DNS')"));
  assert.ok(await ev("document.querySelector('#parity_progress')?.textContent.includes('G07')"));
  assert.ok(await ev("document.images.length>=8 && [...document.images].every(x=>x.src.startsWith('data:image/png;') && x.naturalWidth)"));
  assert.ok(await ev("[...document.links].every(a=>a.protocol==='https:' || document.getElementById(decodeURIComponent(a.hash.slice(1))))"));
  assert.ok(await ev("[...document.querySelectorAll('[id]')].length===new Set([...document.querySelectorAll('[id]')].map(e=>e.id)).size"));
  for (const width of [1356,880,390,320]) {
    await viewport(width);
    assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth"),"guide fits "+width);
    if(width<940) await ev("document.querySelector('#menu').click()");
    assert.ok(await ev("!!document.querySelector('nav').getClientRects().length"));
    await ev("document.querySelector('nav a[href=\"#channels\"]').click()");
    assert.ok(await ev("location.hash==='#channels' && !document.body.classList.contains('drawer')"));
    await ev("query.value='udr-vless update log';query.dispatchEvent(new Event('input'))");
    assert.ok(await ev("!matches.hidden && results.querySelector('a').hash.startsWith('#updates--')"));
    await ev("results.querySelector('a').click()");
    assert.ok(await ev("matches.hidden && location.hash.startsWith('#updates--')"));
    await ev("query.value='<img src=x>';query.dispatchEvent(new Event('input'))");
    assert.ok(await ev("!results.querySelector('img') && !results.children.length"));
    await ev("document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape'}))");
    assert.ok(await ev("matches.hidden"));
  }
  await ev("window.dispatchEvent(new Event('beforeprint'))");
  assert.ok(await ev("!document.querySelector('details:not([open])')"));
  await ev("window.dispatchEvent(new Event('afterprint'))");
  assert.ok(await ev("!!document.querySelector('details:not([open])')"));
  assert.deepEqual(errors,[]);
});
console.log("Offline guide passed in Chrome: embedded images, links, search, mobile navigation, print");
