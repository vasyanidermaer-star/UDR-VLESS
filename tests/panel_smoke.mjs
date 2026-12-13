// Production assets and a disposable Chrome profile. The only server is a local fixture.
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {once} from "node:events";
import * as fs from "node:fs/promises";
import {createServer} from "node:http";
import {wait, withChrome} from "../tools/chrome_session.mjs";

const windows = process.platform === "win32";
function english(file) {
  return execFileSync(windows ? "python" : "python3", ["-B", "-c",
    "import sys;from vless.localization import english;sys.stdout.buffer.write(english(sys.argv[1]))", file],
    {windowsHide:true});
}
const assets = new Map([
  ["/", ["text/html", await fs.readFile("vless/static/index.html")]],
  ["/en", ["text/html", english("index.html")]],
  ["/app.js", ["text/javascript", await fs.readFile("vless/static/app.js")]],
  ["/app-en.js", ["text/javascript", english("app.js")]],
  ["/portable.js", ["text/javascript", await fs.readFile("vless/static/portable.js")]],
  ["/totp.js", ["text/javascript", await fs.readFile("vless/static/totp.js")]],
  ["/app.css", ["text/css", await fs.readFile("vless/static/app.css")]],
  ["/icon.svg", ["image/svg+xml", await fs.readFile("vless/static/icon.svg")]]
]);
const profiles = {"1": {rail:"wgclt2", enabled:true, active:"main", active_ok:true, kill_switch:false,
                         latency_ms:{main:312, backup:351}},
                  "2": {rail:"wgclt3", enabled:false}};
const totals = {main:72, backup:3, blocked:0, unknown:0, up_pct:100, rx:512, tx:1200, switches:2};
let role = "admin", setup = false, logins = 0, pendingQr, delaySupport = false, pendingSupport;
const logView = {time:1800000000, journal:true, limited:true, events:[
  {time:1799999997, origin:"monitor", level:"error", operation:"switch.extra6.loss", profile:"1"},
  {time:1799999991, origin:"panel", level:"ok", operation:"update.verify", profile:"primary"},
  {time:1799996000, origin:"web", level:"info", operation:"systemd.started", profile:null}]};
const supportReport = {schema:1, audit:{version:"1.6.0-rc.59", xray:"26.11.9", ok:false,
  checks:{installation:true, space:false, clock:null}, counts:{passed:3, failed:1, unknown:1},
  profiles:{primary:{enabled:true, checks:{route:true}, channels:{main:{https:true}}}}},
  profiles:{primary:{ready:true, kill_switch:true, active:"main", channels:{main:{ms:728, loss_pct:0}}}},
  logs:{journal:false, limited:false, sources:{}}};
const writes = [], touches = [];
function api(path) {
  const hidden = setup || role !== "admin";
  if (path === "/api/status") return {
    csrf:"test-session", role, user:"example", running:!setup, kill_switch:!setup, active:setup ? null : "vlmain",
    rail:"wgclt1", wan:"eth3", recover:60,
    main:{host:hidden ? null : "edge-1.example.net", port:443, ok:!setup, mtu:1400, ms:268},
    backup:{host:hidden ? null : "edge-2.example.net", port:443, ok:!setup, mtu:1400, ms:307},
    routing:hidden ? null : {mode:"all", countries:"", list_path:"auto"},
    dns:hidden ? null : {intercept:false, mode:"doh"}
  };
  if (path === "/api/routing/vpn-subnets") return {subnets:[
    {cidr:"10.8.0.0/24",interface:"wgsrv1",kind:"wireguard"},
    {cidr:"10.9.0.2/32",interface:"tlprt0",kind:"teleport"}
  ]};
  if (path === "/api/profiles") return {profiles, rails:[]};
  if (path === "/api/access") return {role, user:"example", users:[], sessions:[]};
  if (path === "/api/tools/job") return {running:false, targets:hidden ? {} : profiles};
  if (path === "/api/events") return {events:[]};
  if (path === "/api/logs") return logView;
  if (path === "/api/support") return supportReport;
  if (path === "/api/traffic/7") return {enabled:false, running:false, clients:[], rx:0, tx:0};
  if (path === "/api/report/7") return {samples:75, warnings:[], profiles:{primary:totals,"1":totals},
    hours:[],checks:{clock:true},processes:[],speeds:[]};
  if (path === "/api/drift") return {ok:true, application:[], unifi:[], boot:{hook:"off"}};
  return {running:false};
}
const server = createServer((req, res) => {
  const path = req.url;
  if (req.method !== "GET") {
    if (path === "/api/session/touch") touches.push(req.headers["x-csrf"]);
    else writes.push(path);
  }
  if (path === "/api/totp/begin" && req.method === "POST") {
    assert.equal(req.headers["x-csrf"], "test-session");
    pendingQr = (seconds=300) => {
      res.writeHead(200, {"Content-Type":"application/json","Cache-Control":"no-store"});
      res.end(JSON.stringify({user:"admin", secret:"A".repeat(32), expires_in:seconds}));
      pendingQr = null;
    };
    return;
  }
  if (path === "/api/support" && delaySupport) {
    pendingSupport = () => {
      res.writeHead(200, {"Content-Type":"application/json"});
      res.end(JSON.stringify(supportReport));
      pendingSupport = null;
    };
    return;
  }
  if (path.startsWith("/api/")) {
    res.writeHead(200, {"Content-Type":"application/json", "Cache-Control":"no-store", "ETag":'"example"'});
    return res.end(JSON.stringify(api(path)));
  }
  if (!assets.has(path)) return res.writeHead(404).end();
  if (path === "/" || path === "/en") logins++;
  const [type, bytes] = assets.get(path);
  res.writeHead(200, {"Content-Type":type + "; charset=utf-8", "Cache-Control":"no-store",
    "Content-Security-Policy":"default-src 'self'; base-uri 'none'; object-src 'none'; form-action 'none'"});
  res.end(bytes);
});

async function verify({call, ev, errors}) {
  const home = "http://127.0.0.1:" + server.address().port;
  const page = "document.querySelector('.page:not([hidden])')?.id";
  const loaded = name => wait(() => ev(page + "==='page-" + name + "' && !document.getElementById('logout').hidden"), name);
  const viewport = width => call("Emulation.setDeviceMetricsOverride",
    {width, height:880, deviceScaleFactor:1, mobile:width<600});
  async function visit(path, expected) {
    await call("Page.navigate", {url:"about:blank"});
    await wait(() => ev("location.href==='about:blank'"),"separate role context");
    const old = logins;
    await call("Page.navigate", {url:home + path});
    await wait(() => logins > old, "page load");
    await loaded(expected);
  }
  // Real pointer events verify that the menu and controls aren't obscured.
  async function click(selector) {
    const [x,y] = await ev("(() => {const e=document.querySelector(" + JSON.stringify(selector) +
      ");e.scrollIntoView({block:'center'});const r=e.getBoundingClientRect();" +
      "return [r.left+r.width/2,r.top+r.height/2]})()");
    assert.ok(x > 0 && y > 0, "invisible: " + selector);
    for (const type of ["mousePressed","mouseReleased"]) {
      await call("Input.dispatchMouseEvent", {type, x, y, button:"left", clickCount:1});
    }
  }
  await call("Runtime.enable");
  for (const [path, lang] of [["/", "ru"], ["/en","en"]]) {
    await viewport(1250);
    await visit(path, "overview");
    assert.equal(await ev("document.documentElement.lang"), lang);
    await wait(() => ev("document.querySelectorAll('#other-routes button').length===2"), "other routes");
    assert.equal(await ev("document.querySelector('#other-routes').innerText.includes('wgclt3')"),false);
    assert.deepEqual(await ev("[el('primary-guard').dataset.ok,document.querySelector('#other-routes .guard').dataset.ok]"), ["true","false"]);
    assert.equal(await ev("el('primary-guard').textContent"), lang === "ru" ? "Kill Switch · проверен" : "Kill Switch · verified");
    await click("#other-routes [data-role=backup]");
    await loaded("tools");
    assert.deepEqual(await ev("[el('tool-role').value,el('tool-profile').value]"), ["backup","1"]);
    await ev("history.back()");
    await loaded("overview");
    await click("#channels .ms");
    await loaded("tools");
    assert.deepEqual(await ev("[el('tool-role').value,el('tool-profile').value]"), ["main","primary"]);
    await click("#domain-routes");
    await loaded("routing");
    assert.equal(await ev("el('domain-policy').open"), true);
    await ev("el('rt-direct_domains').value='example.net';el('rt-direct_domains').dispatchEvent(new Event('input',{bubbles:true}))");
    await ev("el('rt-extra_subnets').closest('details').open=true;el('rt-extra_subnets').value='10.8.0.0/24'");
    await click("#rt-find-vpn");
    await wait(() => ev("el('rt-vpn-subnet').options.length===3 && !el('rt-find-vpn').disabled"),
               "VPN routes");
    const choose = async index => {
      await ev("el('rt-vpn-subnet').selectedIndex=" + index +
               ";el('rt-vpn-subnet').dispatchEvent(new Event('change'))");
      await click("#rt-add-vpn");
    };
    await choose(1);
    await choose(1);
    assert.equal(await ev("el('rt-extra_subnets').value"), "10.8.0.0/24@wgsrv1");
    await ev("el('rt-extra_subnets').value='10.8.0.0/24@wgsrv0'");
    await choose(1);
    assert.equal(await ev("el('rt-extra_subnets').value"), "10.8.0.0/24@wgsrv0");
    assert.equal(await ev("el('rt-result').dataset.ok"), "false");
    await choose(2);
    await click("[data-page=clients]");
    await loaded("clients");
    await click("#client-routes");
    await loaded("routing");
    assert.equal(await ev("el('client-policy').open"), true);
    await ev("refresh()");
    assert.equal(await ev("el('rt-direct_domains').value"), "example.net");
    assert.equal(await ev("location.hash"), "#/routing");
    assert.equal(await ev("el('rt-extra_subnets').value"), "10.8.0.0/24@wgsrv0\n10.9.0.2/32@tlprt0");
    const names = await ev("Array.from(document.querySelectorAll('#page-links a:not([hidden])'),x=>x.dataset.page)");
    assert.equal(names.length, 9);
    for (const width of [320,375,721,1004,1280]) {
      await viewport(width);
      for (const name of names) {
        if (width > 1000) await click("[data-page=" + name + "]");
        else await ev("el('page-select').value=" + JSON.stringify(name) +
                      ";el('page-select').dispatchEvent(new Event('change'))");
        await loaded(name);
        assert.equal(await ev("document.querySelectorAll('.page:not([hidden])').length"), 1);
        assert.equal(await ev("document.documentElement.scrollWidth>document.documentElement.clientWidth"), false,
                     [lang, width, name].join(" "));
        assert.equal(await ev("el('notice').hidden"), true);
      }
    }
    assert.equal(await ev("el('rt-direct_domains').value"), "example.net");
    await click("[data-page=settings]");
    await loaded("settings");
    await ev("el('access-panel').open=true");
    await wait(() => ev("!accessBusy && el('account-status').textContent.includes('example')"),"account");
    const start = async () => {
      await ev("el('access-password').value='fixture'");
      await click("#factor-begin");
      await wait(() => Boolean(pendingQr), "TOTP fixture");
    };
    const erased = () => ev("el('factor-secret').hidden && el('factor-qr').hidden && !el('factor-key').textContent && " +
      "el('factor-qr').getContext('2d').getImageData(0,0,245,245).data.every(v=>v===0)");
    await start();
    pendingQr();
    await wait(() => ev("!el('factor-qr').hidden"),"QR displayed");
    assert.ok(await ev("!el('access-password').value && !document.body.innerText.includes('otpauth://')"));
    assert.ok(await ev("el('factor-key').textContent==='A'.repeat(32)"));
    assert.ok(await ev("el('factor-qr').getContext('2d').getImageData(20,20,1,1).data.join(',')==='0,0,0,255'"));
    assert.ok(await ev("el('factor-qr').getContext('2d').getImageData(19,20,1,1).data.join(',')==='255,255,255,255'"));
    await viewport(320);
    assert.ok(await ev("document.documentElement.scrollWidth <= 320"));
    await click("#factor-hide");
    assert.ok(await erased());
    assert.equal(await ev("el('factor-finish').hidden"), false);
    await viewport(1280);
    await start();
    await ev("el('access-panel').open=false");
    pendingQr();
    await wait(() => ev("!accessBusy"),"closed enrollment");
    assert.ok(await erased());
    await ev("el('access-panel').open=true");
    await wait(() => ev("!accessBusy && el('access-panel').open"),"reopen");
    await start();
    pendingQr(0.7);
    await wait(() => ev("!el('factor-qr').hidden"),"short expiry");
    await wait(erased,"erase expired enrollment");
    assert.equal(await ev("el('factor-finish').hidden"), true);
    assert.deepEqual(writes.splice(0), Array(3).fill("/api/totp/begin"));
    await click("[data-page=logs]");
    await loaded("logs");
    assert.equal(await ev("el('language').hash"), "#/logs");
    await wait(() => ev("el('events-list').children.length===3"), "service events");
    // Intercept the in-memory file before Chrome writes it, then check its exact contents.
    await ev("window.files=[]; window.diagBlobs=new Map();const makeURL=URL.createObjectURL.bind(URL);" +
      "URL.createObjectURL=file=>{const url=makeURL(file);diagBlobs.set(url,file);return url};" +
      "const oldClick=HTMLAnchorElement.prototype.click; HTMLAnchorElement.prototype.click=function(){" +
      "if (!this.download) return oldClick.call(this);" +
      "files.push({name:this.download, text:diagBlobs.get(this.href).text()})}");
    const setFilter = async (id, value) => ev("el('events-" + id + "').value='" + value +
      "';el('events-" + id + "').dispatchEvent(new Event('input',{bubbles:true}))");
    await setFilter("hours", "1");
    assert.equal(await ev("el('events-list').children.length"), 2);
    await setFilter("level", "error");
    await setFilter("source", "monitor");
    await setFilter("profile", "1");
    await setFilter("find", "EXTRA6");
    assert.equal(await ev("el('events-list').children.length"), 1);
    await click("#events-download");
    assert.equal(await ev("files[0].name"), "udr-vless-events.json");
    assert.deepEqual(JSON.parse(await ev("files[0].text")), [logView.events[0]]);
    await setFilter("source", "web");
    assert.equal(await ev("el('events-download').disabled"), true);
    await click("#events-reset");
    await wait(() => ev("el('events-list').children.length===3"), "reset event filters");
    await click("[data-page=tools]");
    await loaded("tools");
    await click("#support-panel summary");
    await click("#support-run");
    await wait(() => ev("!el('support-download').disabled"), "local diagnostics");
    assert.ok(await ev("el('support-results').textContent.includes('728')"));
    assert.deepEqual(JSON.parse(await ev("el('support-json').textContent")), supportReport);
    assert.ok(await ev("el('support-results').querySelector('[data-failed]') !== null"));
    await click("#support-download");
    assert.equal(await ev("files[1].name"), "udr-vless-support.json");
    assert.deepEqual(JSON.parse(await ev("files[1].text")), supportReport);
    await click("#support-preview summary");
    await viewport(320);
    assert.ok(await ev("document.documentElement.scrollWidth <= 320"));
    await viewport(1280);
    delaySupport = true;
    await click("#support-run");
    await wait(() => Boolean(pendingSupport), "late support response");
    await click("#support-panel summary");
    pendingSupport();
    delaySupport = false;
    await click("[data-page=logs]");
    await loaded("logs");
    await wait(() => ev("!el('support-json').textContent && !supportData && el('support-download').disabled"),
               "diagnostic results cleared on close");
    await click("#language");
    await wait(() => ev("document.documentElement.lang!=='" + lang + "'"), "change language");
    await loaded("logs");
  }
  for (const user of ["viewer", "operator"]) {
    role = user;
    await visit("/#/tools","overview");
    assert.equal(await ev("location.hash"),"#/overview");
    assert.deepEqual(await ev("Array.from(el('page-select').options,x=>x.value)"), ["overview","settings"]);
    assert.equal(await ev("el('operator-controls').hidden"),role !== "operator");
    assert.equal(await ev("el('other-profiles').hidden"),true);
    assert.equal(await ev("document.querySelector('#channels .ms').disabled"),true);
    await click("[data-page=settings]");
    await loaded("settings");
    assert.equal(await ev("el('update-panel').getClientRects().length"),0);
    assert.ok(await ev("['support-panel','events-panel'].every(id=>!el(id).getClientRects().length)"));
  }
  setup = true;
  role = "admin";
  await visit("/en","tunnels");
  assert.deepEqual(await ev("Array.from(el('page-select').options,x=>x.value)"), ["tunnels","settings"]);
  assert.equal(await ev("el('config').getClientRects().length"),1);
  assert.ok(await ev("['chain-panel','history-panel','tuning'].every(id=>el(id).hidden)"));
  assert.ok(await ev("el('single-mode').offsetWidth <= 24"));
  await click("#single-mode");
  assert.ok(await ev("el('backup-editor').hidden && el('backup-editor').disabled"));
  assert.ok(await ev("el('hint').textContent.includes('one VLESS')"));
  assert.equal(await ev("el('main-editor').offsetWidth"), await ev("el('sources').clientWidth"));
  await viewport(320);
  assert.ok(await ev("document.documentElement.scrollWidth <= 320"));
  await click("#single-mode");
  assert.ok(await ev("!el('backup-editor').hidden && !el('backup-editor').disabled"));
  assert.ok(await ev("el('hint').textContent.includes('IPv4')"));
  await viewport(1280);
  assert.ok(touches.length >= 2 && touches.every(token => token === "test-session"));
  assert.deepEqual(writes, []);
  await click("#logout");
  await wait(() => ev("!el('login').hidden"), "signed out");
  assert.deepEqual(writes, ["/api/logout"]);
  assert.equal(await ev("el('page-select').length"),0);
  assert.equal(await ev("el('dashboard').hidden"),true);
  assert.deepEqual(errors, []);
  console.log("Chrome passed: 9 sections, RU/EN, drafts, profiles, history, roles, first run, sign out");
}
try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  await withChrome(verify);
} finally {
  server.closeAllConnections();
  server.close();
}
