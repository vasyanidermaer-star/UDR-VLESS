// Production assets and a disposable Chrome profile. The only server is a local fixture.
import assert from "node:assert/strict";
import {spawn, execFileSync} from "node:child_process";
import {once} from "node:events";
import * as fs from "node:fs/promises";
import {createServer} from "node:http";
import {tmpdir} from "node:os";
import {basename, dirname, join, resolve} from "node:path";
import {setTimeout as delay} from "node:timers/promises";

const windows = process.platform === "win32";
const chromePath = windows ? "C:/Program Files/Google/Chrome/Application/chrome.exe" : "google-chrome";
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
  ["/app.css", ["text/css", await fs.readFile("vless/static/app.css")]],
  ["/icon.svg", ["image/svg+xml", await fs.readFile("vless/static/icon.svg")]]
]);
const profiles = {"1": {rail:"wgclt2", enabled:true, active:"main", active_ok:true,
                         latency_ms:{main:312, backup:351}},
                  "2": {rail:"wgclt3", enabled:false}};
const totals = {main:72, backup:3, blocked:0, unknown:0, up_pct:100, rx:512, tx:1200, switches:2};
let role = "admin", setup = false, logins = 0;
const writes = [], touches = [];
function api(path) {
  const hidden = setup || role !== "admin";
  if (path === "/api/status") return {
    csrf:"test-session", role, user:"example", running:!setup, active:setup ? null : "vlmain",
    rail:"wgclt1", wan:"eth3", recover:60,
    main:{host:hidden ? null : "edge-1.example.net", port:443, ok:!setup, mtu:1400, ms:268},
    backup:{host:hidden ? null : "edge-2.example.net", port:443, ok:!setup, mtu:1400, ms:307},
    routing:hidden ? null : {mode:"all", countries:"", list_path:"auto"},
    dns:hidden ? null : {intercept:false, mode:"doh"}
  };
  if (path === "/api/profiles") return {profiles, rails:[]};
  if (path === "/api/access") return {role, user:"example", users:[], sessions:[]};
  if (path === "/api/tools/job") return {running:false, targets:hidden ? {} : profiles};
  if (path === "/api/events") return {events:[]};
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

async function wait(test, description, attempts=120) {
  let last;
  for (let i=0; i<attempts; i++) {
    try {
      const result = await test();
      if (result) return result;
    } catch (error) { last = error; }
    await delay(65);
  }
  throw Error("Timeout " + description, {cause:last});
}

const parent = resolve(tmpdir());
const folder = await fs.mkdtemp(join(parent, "udr-panel-test-"));
let browser, ws;
try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const home = "http://127.0.0.1:" + server.address().port;
  browser = spawn(chromePath, ["--headless", "--disable-gpu", "--disable-background-networking",
    "--disable-crash-reporter", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
    "--user-data-dir=" + folder, "--remote-debugging-port=0", "about:blank"],
    {stdio:["ignore","ignore","pipe"], windowsHide:true});
  let log = "";
  browser.stderr.setEncoding("utf8").on("data", data => { log = (log + data).slice(-1800); });
  await once(browser, "spawn");
  // Cold Ubuntu runners can spend tens of seconds in Chrome setup before opening CDP.
  const port = await wait(async () => {
    // Some Windows launchers hand off the profile to Chrome and exit with code 0.
    if (browser.exitCode || browser.signalCode) return -1;
    return Number((await fs.readFile(join(folder, "DevToolsActivePort"), "utf8")).split(/\r?\n/)[0]);
  }, "Chrome", 900).catch(error => { throw Error("Chrome startup failed: " + log, {cause:error}); });
  assert.ok(port > 0, "Chrome stopped (" + (browser.signalCode || browser.exitCode) + "): " + log);
  const tab = await wait(async () => (await (await fetch("http://127.0.0.1:" + port + "/json/list")).json())
    .find(x => x.type === "page"), "browser tab");
  ws = new WebSocket(tab.webSocketDebuggerUrl);
  await once(ws, "open");
  const pending = new Map(), errors = [];
  let id = 0;
  ws.addEventListener("message", event => {
    const m = JSON.parse(event.data);
    if (pending.has(m.id)) {
      const reply = pending.get(m.id);
      pending.delete(m.id);
      if (m.error) reply.reject(Error(m.error.message));
      else reply.resolve(m.result);
    }
    if (m.method === "Runtime.exceptionThrown") {
      const info = m.params.exceptionDetails;
      errors.push(info.exception?.description || info.text);
    }
  });
  const call = (method, params={}) => new Promise((resolve, reject) => {
    const seq = ++id;
    pending.set(seq,{resolve,reject});
    ws.send(JSON.stringify({id:seq, method, params}));
  });
  const ev = async expression => {
    const value = await call("Runtime.evaluate", {expression, returnByValue:true, awaitPromise:true});
    const error = value.exceptionDetails;
    if (error) throw Error(error.exception?.description || error.text);
    return value.result.value;
  };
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
    await click("[data-page=clients]");
    await loaded("clients");
    await click("#client-routes");
    await loaded("routing");
    assert.equal(await ev("el('client-policy').open"), true);
    await ev("refresh()");
    assert.equal(await ev("el('rt-direct_domains').value"), "example.net");
    assert.equal(await ev("location.hash"), "#/routing");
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
    await click("[data-page=logs]");
    await loaded("logs");
    assert.equal(await ev("el('language').hash"), "#/logs");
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
} finally {
  if (ws?.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({id:9900, method:"Browser.close"}));
    await delay(400);
  }
  ws?.close();
  if (browser?.pid && browser.exitCode === null && !browser.signalCode) {
    const stopped = once(browser, "exit");
    browser.kill();
    await stopped;
  }
  server.closeAllConnections();
  server.close();
  if (dirname(folder) === parent && basename(folder).startsWith("udr-panel-test-")) {
    await fs.rm(folder, {recursive:true, force:true, maxRetries:8, retryDelay:250});
  }
}
