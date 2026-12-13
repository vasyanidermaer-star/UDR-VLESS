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
  ["/link_editor.js", ["text/javascript", await fs.readFile("vless/static/link_editor.js")]],
  ["/app.css", ["text/css", await fs.readFile("vless/static/app.css")]],
  ["/icon.svg", ["image/svg+xml", await fs.readFile("vless/static/icon.svg")]]
]);
const inventory = Array.from({length:10}, (_, i) => ({
  id:(i + 1).toString(16).repeat(24), name:["Amsterdam · West","Amsterdam · Centrum","Rotterdam · Zuid",
       "<img src=x>"][i] || ("Node " + i), country:i === 9 ? "DE" : "NL",
  host:"nl-" + (i+1) + ".example.net", port:443, type:"tcp", security:"reality"
}));
const compareHistory = [];
let holdCompare = false, finishCompare, failFirst = false;
const fixtureFeeds = {
  sources:{demo:{revision:"a".repeat(64), nodes:inventory, updated:1799917200, skipped:2, path:"tunnel"}},
  targets:Object.fromEntries(["primary","1"].map((id,i) => [id, {
    rail:"wgclt" + (i+1), current:(i ? "b":"c").repeat(64),
    channels:["main","backup","extra1"].map((role, n) => ({role, host:"edge-" + n + ".example.net", port:443}))
  }]))
};
const priorityPosts = [], primary = {};
let rejectHold = false;
const profiles = {"1": {rail:"wgclt2", enabled:true, active:"main", active_ok:true, kill_switch:false,
                         latency_ms:{main:312, backup:351}},
                  "2": {rail:"wgclt3", enabled:false}};
const totals = {main:72, backup:3, blocked:0, unknown:0, up_pct:100, rx:512, tx:1200, switches:2};
let role = "admin", setup = false, logins = 0, pendingQr, delaySupport = false, pendingSupport;
const channelDay = (ms, up) => {
  const reading = {minutes:2, active_minutes:1, up_pct:up, probes:10, failed:2, deferred:4,
    loss_pct:20, ms, rx:1048576, tx:2097152, traffic_minutes:2};
  return {total:reading, hours:Array(22).fill(null).concat([{...reading, ms:null, up_pct:0, failed:10}, reading])};
};
const dayView = {start:1799917200, until:1800000000, step_seconds:3600, fresh:true, profiles:{
  primary:{main_pct:80, blocked_minutes:1, channels:{main:channelDay(124, 99.5), backup:channelDay(200, 90)}},
  "1":{main_pct:60, wan_minutes:5, channels:{main:channelDay(800, 70), backup:channelDay(900, 85), extra1:channelDay(956, 96)}}}};
const logView = {time:1800000000, journal:true, limited:true, events:[
  {time:1799999997, origin:"monitor", level:"error", operation:"switch.extra6.loss", profile:"1"},
  {time:1799999991, origin:"panel", level:"ok", operation:"update.verify", profile:"primary"},
  {time:1799996000, origin:"web", level:"info", operation:"systemd.started", profile:null}]};
const supportReport = {schema:1, audit:{version:"1.6.0-rc.59", xray:"26.11.9", ok:false,
  checks:{installation:true, space:false, clock:null}, counts:{passed:3, failed:1, unknown:1},
  profiles:{primary:{enabled:true, checks:{route:true}, channels:{main:{https:true}}}}},
  profiles:{primary:{ready:true, kill_switch:true, active:"main", channels:{main:{ms:728, loss_pct:0}}}},
  logs:{journal:false, limited:false, sources:{}}};
const writes = [], touches = [], previews = [];
let delayPreview = false, pendingPreview;
let readiness = null;
function api(path) {
  const hidden = setup || role !== "admin";
  if (path === "/api/status") return {
    csrf:"test-session", role, user:"example", running:!setup, kill_switch:!setup, active:setup ? null : "vlmain",
    rail:"wgclt1", wan:"eth3", recover:60,
    main:{host:hidden ? null : "edge-1.example.net", port:443, ok:!setup, mtu:1400, ms:268},
    backup:{host:hidden ? null : "edge-2.example.net", port:443, ok:!setup, mtu:1400, ms:307},
    routing:hidden ? null : {mode:"all", countries:"", list_path:"auto"},
    dns:hidden ? null : {intercept:false, router:true, mode:"doh"},
    dns_status:hidden ? null : {active:"vlmain", listeners:["lo"], requests:127, failed:0,
      doh_reused:101, doh_parallel_reused:37, doh_idle:3, doh_preconnected:6}, ...primary
  };
  if (path === "/api/routing/vpn-subnets") return {subnets:[
    {cidr:"10.8.0.0/24",interface:"wgsrv1",kind:"wireguard"},
    {cidr:"10.9.0.2/32",interface:"tlprt0",kind:"teleport"}
  ]};
  if (path === "/api/chain") return {profiles:Object.fromEntries(Object.entries(fixtureFeeds.targets)
    .map(([id,row]) => [id, {...row, enabled:true, channels:row.channels.slice(0,2).map(c => ({...c, mtu:1400}))}]))};
  if (path === "/api/profiles") return {profiles, rails:[]};
  if (path === "/api/vps") return {servers:[{id:"vps-synthetic", name:"Server", ip:"192.0.2.1",
    port:443, ssh_port:22, user:"example", fingerprint:"test-pin", bindings:[{role:"main",profile:"primary"}]}], channels:[]};
  if (path === "/api/port/check") return {host:"127.0.0.1:19443", seconds:120};
  if (path === "/api/access") return {role, user:"example", users:[], sessions:[], port:4443,
    certificate_status:{state:"active",expires:1893456000,selected:{mode:"unifi-direct",hostname:"router.example"}}};
  if (path === "/api/tools/job") return {running:false, targets:hidden ? {} : profiles, ...(!hidden && readiness)};
  if (path === "/api/events") return {events:[]};
  if (path === "/api/logs") return logView;
  if (path === "/api/channels/history") return dayView;
  if (path === "/api/clients/active") return {time:1800000000, devices:1, connections:5, limited:false,
    clients:[{name:"Laptop <b>One</b>", mac:"aa:bb:cc:dd:ee:11", profile:"1", role:"backup", tcp:3, udp:2}]};
  if (path === "/api/routing/devices") return {devices:[{mac:"aa:bb:cc:dd:ee:11", name:"Laptop", ip:"192.0.2.1"}]};
  if (path === "/api/support") return supportReport;
  if (path === "/api/traffic/7") return {enabled:false, running:false, clients:[], rx:0, tx:0};
  if (path === "/api/report/7") return {samples:75, warnings:[], profiles:{primary:totals,"1":totals},
    host:{cpu_pct:22,memory_pct:61,disk_free_bytes:5e9,disk_total_bytes:10e9,temperature_c:56,conntrack_pct:3},
    hours:Array.from({length:24}, (_,i) => ({hour:1799917200+3600*i, samples:i===8 ? 0 : 10,
      cpu_pct:i, memory_pct:61, disk_free_bytes:i===8 ? null : 5e9-i, temperature_c:56+i,conntrack_pct:3})),
    checks:{clock:true},processes:[],speeds:[]};
  if (path === "/api/drift") return {ok:true, application:[], unifi:[], boot:{hook:"off",
    firmware:{phase:"ready",observed:{os:"6.1.7",network:"11.1.61-1"}}},
    services:{"udr-vless":{state:"active",file:"match",enabled:true},
              "udr-vless-web":{state:"active",file:"match",enabled:true}}, expected:"b".repeat(64),
    allowed:["udr-vless","udr-vless-web","repair"]};
  return {running:false};
}
const server = createServer((req, res) => {
  const path = req.url;
  if (["/api/channels/swap","/api/profiles/swap"].includes(path) && req.method === "POST") {
    assert.equal(role, "admin");
    assert.equal(req.headers["x-csrf"], "test-session");
    let payload = "";
    req.on("data", chunk => {payload += chunk;});
    req.on("end", () => {
      const first = path === "/api/channels/swap", target = fixtureFeeds.targets[first ? "primary" : "1"];
      assert.deepEqual(JSON.parse(payload), {rail:target.rail, current:target.current, ...(first ? {} : {id:"1"})});
      writes.push(path);
      res.writeHead(200, {"Content-Type":"application/json"});
      res.end("{}");
    });
    return;
  }
  if (path === "/api/subscriptions") {
    res.writeHead(200, {"Content-Type":"application/json"});
    res.end(JSON.stringify(fixtureFeeds)); return;
  }
  if (path === "/api/dns/test" && req.method === "POST") {
    assert.equal(role, "admin");
    assert.equal(req.headers["x-csrf"], "test-session");
    let payload = "";
    req.on("data", chunk => { payload += chunk; });
    req.on("end", () => {
      assert.deepEqual(JSON.parse(payload), {});
      const rounds = [728,182,179].map((ms,i) => ({
        samples:{A:ms-12,AAAA:ms,HTTPS:ms-3}, max_ms:ms, reused:i ? 3 : 1
      }));
      res.writeHead(200, {"Content-Type":"application/json"});
      res.end(JSON.stringify({ok:true,active:"vlmain",domain:"translate.google.com",rounds,time:1799917200}));
    });
    return;
  }
  if (path.startsWith("/api/subscriptions/") && req.method === "POST") {
    assert.equal(role, "admin");
    assert.equal(req.headers["x-csrf"], "test-session");
    let payload = "";
    req.on("data", chunk => {payload += chunk;});
    req.on("end", () => {
      const fields = JSON.parse(payload), action = path.split("/").pop();
      compareHistory.push({action, ...fields});
      const {profile, offset, country, node} = fields;
      if (action === "pair") assert.deepEqual(fields.revisions, ["a".repeat(64), "a".repeat(64)]);
      else assert.equal(fields.revision, "a".repeat(64));
      assert.equal(fields.current, fixtureFeeds.targets[profile].current);
      const send = () => {
        finishCompare = null;
        holdCompare = false;
        res.writeHead(200, {"Content-Type":"application/json"});
        if (action === "compare") {
          const selected = inventory.filter(row => !country || country === row.country);
          return res.end(JSON.stringify({total:selected.length, offset,
            rows:selected.slice(offset,offset + 8).map((row, i) => ({
              profile, node:"demo/" + row.id, tcp_ms:41 + i + offset, status:"tcp_ok", time:1799917200,
              assigned:row.id === inventory[8].id ? "backup" : null
            }))}));
        }
        if (action === "confirm") {
          const index = inventory.findIndex(row => "demo/" + row.id === node);
          const ok = failFirst ? index >= 3 : index !== 0;
          return res.end(JSON.stringify({node, profile, tcp_ms:41 + index, time:1799917200,
            status:ok ? "ok" : "https_failed", https_ms:ok ? [0,390,180,167,490,320][index] : null}));
        }
        if (action === "pair") return res.end(JSON.stringify({profile, updated:true, https_ms:{main:179, backup:398}}));
        assert.equal(action, "assign");
        return res.end(JSON.stringify({profile, role:fields.role, updated:true, https_ms:195, tcp_ms:43}));
      };
      if (holdCompare) finishCompare = send;
      else send();
    });
    return;
  }
  if (path === "/api/links/preview" && req.method === "POST") {
    assert.equal(req.headers["x-csrf"], "test-session");
    assert.equal(role,"admin");
    let body = "";
    req.on("data", chunk => { body += chunk; });
    req.on("end", () => {
      const fields = JSON.parse(body);
      previews.push(fields);
      const send = () => {
        pendingPreview = null;
        delayPreview = false;
        const url = new URL(fields.link);
        const draft = {host:url.hostname, port:Number(url.port), type:"ws", security:"tls",flow:"",encrypted:false};
        res.writeHead(200, {"Content-Type":"application/json","Cache-Control":"no-store"});
        res.end(JSON.stringify({current:{...draft, host:"old.example",port:443}, draft, changed:["transport"]}));
      };
      if (delayPreview) pendingPreview = send;
      else send();
    });
    return;
  }
  if (path === "/api/profiles/priority" && req.method === "POST") {
    assert.equal(req.headers["x-csrf"], "test-session");
    assert.ok(role === "admin" || role === "operator");
    let body = "";
    req.on("data", chunk => { body += chunk; });
    req.on("end", () => {
      const fields = JSON.parse(body);
      priorityPosts.push(fields);
      if (!rejectHold) {
        const profile = fields.id === "primary" ? primary : profiles[fields.id];
        profile.temporary_priority = fields.role === "auto" ? null :
          {role:fields.role, until_failure:true, remaining_seconds:null};
      }
      res.writeHead(rejectHold ? 400 : 200, {"Content-Type":"application/json","Cache-Control":"no-store"});
      res.end(JSON.stringify(rejectHold ? {error:"channel offline"} : {}));
    });
    return;
  }
  if (req.method !== "GET") {
    if (path === "/api/session/touch") touches.push(req.headers["x-csrf"]);
    else writes.push(path);
  }
  if (path === "/api/vps/manage" && req.method === "POST") {
    assert.equal(req.headers["x-csrf"], "test-session");
    let body = "";
    req.on("data", chunk => { body += chunk; });
    req.on("end", () => {
      assert.deepEqual(JSON.parse(body), {operation:"protect-check",id:"vps-synthetic",password:"synthetic"});
      res.writeHead(200, {"Content-Type":"application/json"});
      res.end(JSON.stringify({id:"vps-synthetic",expected:"e".repeat(64),protection:{ok:false,ssh_port:22,
        missing:["fail2ban","python3-systemd"],periodic:true,timers:true,sshd:false,fail2ban:false}}));
    });
    return;
  }
  if (path === "/api/tools/start" && req.method === "POST") {
    assert.equal(req.headers["x-csrf"], "test-session");
    let body = "";
    req.on("data", chunk => { body += chunk; });
    req.on("end", () => {
      if (JSON.parse(body).kind === "selftest") {
        assert.deepEqual(JSON.parse(body), {kind:"selftest"});
        readiness = {ok:false, kind:"selftest", result:{passed:10, unknown:1, count:1,
          findings:[{profile:"1",role:"backup",reason:"<img>",command:"udr-vless probe backup --profile 1"}],
          profiles:{"1":{binding:true, route:true, blackhole:true, guard_ipv4:true, guard_ipv6:true,
            channels:{backup:{https_ms:123, https_total_ms:2123, failed_stages:["tls_certificate"],
                              udp_dns:true, doh:false, external_ip:true, mtu_ok:true}}}}}};
      } else {
        assert.deepEqual(JSON.parse(body), {kind:"switch-check", profile:"primary"});
        readiness = {ok:true, kind:"switch-check", profile:"primary", confirmation:"a".repeat(32),
                     result:{mode:"preview", source:"main", target:"backup", cycles:3, recover:60, min_dwell:10}};
      }
      res.writeHead(202, {"Content-Type":"application/json"});
      res.end(JSON.stringify({running:true}));
    });
    return;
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
  async function checkQuickSwitch(id, lang) {
    const first = id === "primary";
    const rail = first ? "wgclt1" : "wgclt2";
    const root = first ? "#channels" : "#other-routes";
    const bar = first ? "#primary-choice" : "#other-routes .channel-choice";
    const backup = root + " [data-activate=backup]", main = root + " [data-activate=main]";
    const field = (selector, property) => ev("document.querySelector(" + JSON.stringify(selector) + ")." + property);
    const active = lang === "ru" ? "Активен" : "Active";
    const pending = lang === "ru" ? "Ожидаем переключения" : "Switch pending";
    assert.equal(await field(main,"textContent"), active);
    assert.equal(await field(main,"disabled"), true);
    assert.equal(await field(backup,"disabled"), false);
    assert.ok(await field(bar + " .auto-choice","hidden"));
    await ev("window.confirm=()=>{throw Error('Unexpected confirmation')}");
    await click(backup);
    await wait(async () => await field(backup,"textContent") === pending && await ev("!busy"), "pending selection");
    assert.deepEqual(priorityPosts.splice(0), [{id,rail,role:"backup",seconds:0,until_failure:true}]);
    assert.ok(await field(backup,"disabled"));
    assert.equal(await field(main,"textContent"),active);
    const profile = first ? primary : profiles[id];
    profile.active = first ? "vlbackup" : "backup";
    await ev("refresh()");
    assert.equal(await field(backup,"textContent"),active);
    assert.ok(await field(backup,"disabled"));
    assert.equal(await field(main,"disabled"),false);
    assert.ok(!await field(bar + " .auto-choice","hidden"));
    await click(bar + " .auto-choice");
    await wait(async () => await field(bar + " .auto-choice","hidden") && await ev("!busy"), "return to auto");
    assert.deepEqual(priorityPosts.splice(0), [{id,rail,role:"auto",seconds:0}]);
    assert.equal(await field(backup,"textContent"),active);
    await ev("delete window.confirm");
    profile.active = first ? "vlmain" : "main";
    await ev("refresh()");
  }
  await call("Runtime.enable");
  for (const [path, lang] of [["/", "ru"], ["/en","en"]]) {
    await viewport(1250);
    await visit(path, "overview");
    assert.equal(await ev("document.documentElement.lang"), lang);
    await wait(() => ev("document.querySelectorAll('#other-routes [data-role]').length===2"), "other routes");
    assert.equal(await ev("document.querySelector('#other-routes').innerText.includes('wgclt3')"),false);
    assert.deepEqual(await ev("[el('primary-guard').dataset.ok,document.querySelector('#other-routes .guard').dataset.ok]"), ["true","false"]);
    assert.equal(await ev("el('primary-guard').textContent"), lang === "ru" ? "Kill Switch · проверен" : "Kill Switch · verified");
    await wait(() => ev("el('path-flow').dataset.status==='vless'"),"VLESS diagram");
    assert.equal(await ev("el('path-profile').options.length"), 2);
    assert.ok(await ev("el('path-latency').textContent.includes('268')"));
    assert.deepEqual(await ev(`(()=> {
      const current = latest, modes=[];
      for (const change of [{emergency_wan:true,active:null,kill_switch:false}, {active:null},
                            {kill_switch:null}, {kill_switch:false}, {main:{ok:false}}]) {
        latest={...current,...change};trafficPath();
        modes.push(el("path-flow").dataset.status);
        if (!latest.active && !el("path-test").hidden) throw Error("No channel for test");
      }
      latest=current;trafficPath();
      return modes;
    })()`), ["emergency","blocked","unknown","unsafe","down"]);
    await ev("el('path-profile').value='1';el('path-profile').dispatchEvent(new Event('change'))");
    assert.equal(await ev("el('path-flow').dataset.status"),"unsafe");
    assert.equal(await ev("el('path-rail').textContent"),"wgclt2");
    await viewport(320);
    assert.ok(await ev("el('path-flow').scrollWidth<=el('path-flow').clientWidth && document.documentElement.scrollWidth<=320"));
    assert.ok(await ev("document.querySelector('#other-routes [data-activate=backup]').disabled"));
    await checkQuickSwitch("primary", lang);
    profiles["1"].kill_switch = true;
    await ev("refresh()");
    await checkQuickSwitch("1", lang);
    profiles["1"].kill_switch = false;
    rejectHold = true;
    await click("#channels [data-activate=backup]");
    await wait(() => ev("el('primary-choice').innerText.includes('channel offline') && !busy"),"failed selection");
    assert.equal(priorityPosts.splice(0).length, 1);
    assert.ok(await ev("el('active').textContent===names.main && !latest.temporary_priority"));
    rejectHold = false;
    await click("#channels [data-activate=backup]");
    await wait(() => ev("!!latest.temporary_priority && !busy"), "accepted before failure");
    assert.equal(priorityPosts.splice(0).length, 1);
    primary.temporary_priority = null;
    await ev("refresh()");
    assert.ok(await ev("el('primary-choice').querySelector('.auto-choice').hidden"));
    assert.ok(await ev("el('primary-choice').querySelector('[role=alert]').textContent.includes(" +
                       JSON.stringify(lang === "ru" ? "Работает автовыбор" : "Automatic selection") + ")"));
    assert.ok(await ev(`(() => {
      const current = latest, backup = document.querySelector('#channels [data-activate=backup]');
      for (const change of [{running:false}, {active:null}, {kill_switch:null}, {kill_switch:false},
                            {emergency_wan:true}, {backup:{...current.backup,ok:false}}]) {
        display({...current,...change});
        if (!backup.disabled) return false;
      }
      display({...current, single:true});
      if (![...document.querySelectorAll('#channels .activate')].every(b=>b.hidden)) return false;
      display({...current, extra1:{...current.backup}});
      if (document.querySelector('#channels [data-activate=extra1]').disabled) return false;
      display(current);
      overviewSeen=0;
      quickButtons();
      return backup.disabled;
    })()`));
    await ev("refresh()");
    await viewport(1250);
    await click("#path-test");
    await loaded("tools");
    assert.deepEqual(await ev("[el('tool-role').value,el('tool-profile').value]"), ["main","1"]);
    await ev("history.back()");
    await loaded("overview");

    await wait(() => ev("!el('quality-content').hidden && el('quality-bars').childElementCount===1"),"channel day");
    assert.deepEqual(await ev("[el('quality-profile').value,el('quality-role').value]"), ["primary","main"]);
    assert.ok(await ev("el('quality-reading').textContent.includes('124')"));
    await click("#channels .day-detail");
    assert.equal(await ev("el('quality-metric').value"), "up_pct");
    assert.equal(await ev("el('quality-bars').childElementCount"), 2);
    const chooseDay = (id, value) => ev("el('quality-" + id + "').value='" + value +
      "';el('quality-" + id + "').dispatchEvent(new Event('change'))");
    await chooseDay("profile", "1");
    await chooseDay("role", "extra1");
    assert.ok(await ev("el('quality-reading').textContent.includes('956')"));
    await chooseDay("metric", "traffic");
    assert.equal(await ev("el('quality-bars').childElementCount"), 4);
    await click("#quality-chart");
    assert.ok(await ev("Math.abs(Number(el('quality-hour').value)-12)<=1"));
    assert.ok(await ev("!el('quality-reading').textContent.includes('956')"));
    await ev("el('quality-hour').value=23;el('quality-hour').dispatchEvent(new Event('input'))");
    await chooseDay("metric", "loss_pct");
    await click("#quality-reload");
    await wait(() => ev("!el('quality-reload').disabled"),"hourly data refreshed");
    assert.deepEqual(await ev("[el('quality-profile').value,el('quality-role').value]"), ["1","extra1"]);
    assert.ok(await ev("el('quality-reading').textContent.includes('956')"));
    await click("#client-activity");
    await loaded("clients");
    await wait(() => ev("el('active-clients-list').childElementCount===1"),"live clients");
    assert.ok(await ev("el('active-clients-list').textContent.includes('TCP 3 · UDP 2')"));
    assert.ok(await ev("!el('active-clients-list').querySelector('b')"));
    await click("#active-clients-list button");
    await loaded("routing");
    await wait(() => ev("el('rt-device').childElementCount===1"),"linked device rule");
    assert.equal(await ev("el('rt-device-search').value"), "aa:bb:cc:dd:ee:11");
    assert.equal(await ev("el('rt-device').querySelector('input').checked"), false);
    await click("[data-page=overview]");
    await loaded("overview");
    await click("[data-page=router]");
    await loaded("router");
    await click("#drift-check");
    await wait(() => ev("el('service-list').childElementCount===2"),"service inventory");
    assert.ok(await ev("el('drift-status').textContent.includes('UniFi OS 6.1.7 · Network 11.1.61-1')"));
    assert.ok(await ev("firmwareSummary({phase:'retry',problem:'selftest',confirmed:{os:'6.1.7'}," +
                       "observed:{os:'6.1.9'}}).includes('6.1.7 → 6.1.9')"));
    assert.ok(await ev("el('service-apply').disabled && el('service-password').disabled"));
    await ev("el('service-action').value='repair';el('service-action').dispatchEvent(new Event('change'))");
    await ev("el('service-password').value='synthetic';serviceButtons();window.confirm=()=>false");
    assert.ok(await ev("!el('service-apply').disabled && el('service-note').textContent.includes('PATH')"));
    await click("#service-apply");
    await ev("delete window.confirm");
    assert.ok(await ev("!el('service-password').value && el('service-apply').disabled"));
    await ev("el('service-password').value='synthetic';el('service-action').value='udr-vless-web';el('service-action').dispatchEvent(new Event('change'))");
    assert.ok(await ev("!el('service-password').value && el('service-note').textContent.includes('Xray')"));
    await viewport(320);
    assert.ok(await ev("document.documentElement.scrollWidth<=320"));
    await viewport(1250);
    await wait(() => ev("el('host-meters').childElementCount===5"),"host resources");
    assert.equal(await ev("document.querySelectorAll('#host-meters .fill').length"), 5);
    for (const key of ["disk_free_bytes", "temperature_c", "conntrack_pct", "cpu_pct", "memory_pct"]) {
      await click("#host-meters [data-key="+key+"]");
      assert.equal(await ev("el('report-memory').getAttribute('d')"), "");
      assert.equal(await ev("el('report-cpu').getAttribute('d').split('M').length-1"), key === "disk_free_bytes" ? 2 : 1);
    }
    await click("#host-chart");
    assert.ok(await ev("Math.abs(Number(el('report-hour').value)-12)<=1"));
    await click("#host-reset");
    assert.ok(await ev("!!el('report-memory').getAttribute('d')"));
    await click("[data-page=overview]");
    await loaded("overview");
    await click("#other-routes [data-role=backup]");
    await loaded("tools");
    assert.deepEqual(await ev("[el('tool-role').value,el('tool-profile').value]"), ["backup","1"]);
    await ev("history.back()");
    await loaded("overview");
    await click("#channels .ms");
    await loaded("tools");
    assert.deepEqual(await ev("[el('tool-role').value,el('tool-profile').value]"), ["main","primary"]);
    await ev("el('tool-kind').value='switch-check';toolButtons()");
    assert.ok(await ev("el('tool-role-label').hidden && el('switch-preview').hidden"));
    await click("#tool-start");
    await wait(() => ev("!el('switch-preview').hidden"), "readiness");
    assert.ok(await ev("el('switch-apply').disabled && el('tool-result').textContent.includes('→')"));
    assert.equal(await ev("el('switch-apply').textContent"), lang === "ru" ? "Перевести трафик на резерв" : "Switch traffic to standby");
    await ev("el('switch-password').value='synthetic';toolButtons()");
    assert.equal(await ev("el('switch-apply').disabled"),false);
    await ev("window.confirm=()=>false");
    await click("#switch-apply");
    await ev("delete window.confirm");
    assert.ok(await ev("!el('switch-password').value && el('switch-apply').disabled"));
    await ev("el('switch-password').value='synthetic';el('tool-profile').value='1';toolButtons()");
    assert.ok(await ev("el('switch-preview').hidden && !el('switch-password').value"));
    await ev("el('tool-kind').value='selftest';toolButtons()");
    assert.ok(await ev("el('tool-role-label').hidden && el('tool-profile-label').hidden"));
    await click("#tool-start");
    await wait(() => ev("el('tool-result').textContent.includes('udr-vless probe backup --profile 1')"), "first issue");
    assert.ok(await ev("el('tool-result').textContent.includes('DoH ×') && !el('tool-result').querySelector('img')"));
    assert.ok(await ev("el('tool-result').textContent.includes('2123') && el('tool-result').textContent.includes('TLS')"));
    assert.ok(await ev("probeSummary({samples:20,failed:0,loss_pct:0,fallback_stages:{tls_handshake:2}," +
      "fallbacks:2,last_fallback:true,last_total_ms:2312}).includes('TLS × 2')"));
    assert.ok(await ev("timingDetail({https_ms:null,failed_stages:['tcp_connect','http_status']," +
      "https_total_ms:2500}).includes('2500')"));
    assert.equal(await ev("timingDetail({https_ms:123})"),"");
    readiness = null;
    assert.deepEqual(writes.splice(0), ["/api/tools/start","/api/tools/start"]);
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
    assert.deepEqual(await ev("[duration(0),duration(60),duration(121)]"),
      lang === "en" ? ["0 min", "1 h", "2 h 1 min"] : ["0 мин", "1 ч", "2 ч 1 мин"]);
    for (const width of [320,375,721,1004,1280]) {
      await viewport(width);
      for (const name of names) {
        if (width > 1000) await click("[data-page=" + name + "]");
        else await ev("el('page-select').value=" + JSON.stringify(name) +
                      ";el('page-select').dispatchEvent(new Event('change'))");
        await loaded(name);
        assert.equal(await ev("document.querySelectorAll('.page:not([hidden])').length"), 1);
        if (name === "overview") {
          await wait(() => ev("document.querySelectorAll('#other-routes [data-role]').length===2"), "profile controls");
          assert.ok(await ev("[...document.querySelectorAll('#other-routes button:not([hidden]),#channels .activate:not([hidden])')].every(b=>" +
            "b.clientWidth>=b.scrollWidth && b.clientHeight>=b.scrollHeight && b.clientHeight>=36)"),
            [lang, width, "profile controls"].join(" "));
        }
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
    assert.ok(await ev("el('cert-status').textContent.includes('UniFi') && el('cert-mode').value === 'unifi-direct' && el('cert-host').value === 'router.example'"));
    await ev("el('panel-port').value='19443';el('access-password').value='fixture'");
    await click("#port-check");
    await wait(() => ev("!accessBusy && !el('port-trial').hidden"),"temporary port");
    assert.ok(await ev("el('port-link').href==='https://127.0.0.1:19443/' && !el('access-password').value && el('panel-port').disabled"));
    await ev("el('port-pin').value='123456'");
    await click("#port-cancel");
    await wait(() => ev("!accessBusy && el('port-trial').hidden"), "cancel port check");
    assert.ok(await ev("!el('port-link').href && !el('port-pin').value && el('panel-port').value==='4443'"));
    assert.deepEqual(writes.splice(0), ["/api/port/check","/api/port/cancel"]);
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
    await click("[data-page=tunnels]");
    await loaded("tunnels");
    const sample = "vless://11111111-2222-3333-4444-555555555555@next.example:443" +
                   "?type=WebSocket&security=tls&path=%252Ftoken&label=keep%2b#Demo";
    const drop = (id, value) => ev("(() => {const dt=new DataTransfer();" +
      "dt.items.add(new File([" + JSON.stringify(value) + "],'draft.txt',{type:'text/plain'}));" +
      "return !el('" + id + "').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,cancelable:true,bubbles:true}));})()");
    const edit = (id, value) => ev("el('" + id + "').value=" + JSON.stringify(value) +
      ";el('" + id + "').dispatchEvent(new Event('input',{bubbles:true}))");
    const approved = () => wait(() => ev("!el('link-use').disabled"),"draft checked");
    const erasedDraft = () => ev("!el('link-dialog').open && !el('draft-raw').value && !el('draft-uuid').value && " +
      "!el('draft-path').value && !el('link-review').childElementCount && el('link-use').disabled");
    await click("#main-draft");
    assert.ok(await ev("el('link-dialog').open && !el('draft-uuid').value && el('link-check').disabled"));
    assert.ok(await drop("link-drop", sample + "\n" + sample));
    await wait(() => ev("el('link-status').textContent.includes('UTF-8')"), "reject two links");
    assert.ok(await ev("el('link-use').disabled && !el('main').value"));
    await click("#link-cancel");
    assert.ok(await erasedDraft());
    await click("#main-draft");
    await ev("window.originalRead = File.prototype.arrayBuffer; File.prototype.arrayBuffer = () => new Promise(resolve => window.finishRead=resolve)");
    assert.ok(await drop("link-drop", sample));
    await wait(() => ev("!!window.finishRead"), "file read pending");
    await click("#link-cancel");
    await click("#main-draft");
    await ev("File.prototype.arrayBuffer=window.originalRead; window.finishRead(new TextEncoder().encode(" + JSON.stringify(sample) + "));delete window.finishRead;delete window.originalRead");
    assert.ok(await ev("!el('draft-raw').value && !el('draft-uuid').value && el('link-check').disabled"));
    await click("#link-cancel");
    assert.ok(await drop("main", "\ufeff" + sample + "\r\n"));
    await wait(() => ev("el('draft-raw').value===" + JSON.stringify(sample)), "file import");
    assert.deepEqual(await ev("[el('draft-type').value,el('draft-path').value]"), ["ws","%2Ftoken"]);
    assert.equal(previews.length,0);
    assert.equal(await ev("el('draft-raw').type"),"password");
    await click("#link-show");
    assert.equal(await ev("el('draft-raw').type"),"text");
    await click("#link-options > summary");
    await edit("draft-port","8443");
    const updated = sample.replace(":443",":8443");
    assert.equal(await ev("el('draft-raw').value"),updated);
    await click("#link-check");
    await approved();
    assert.deepEqual(previews.shift(), {profile:"primary",role:"main",link:updated});
    assert.ok(await ev("!el('main').value && el('link-review').innerText.includes('next.example') && " +
      "!el('link-review').innerText.includes('token') && el('link-review').querySelector('.changed')"));
    await viewport(320);
    await click("#link-more > summary");
    assert.ok(await ev("el('link-dialog').scrollWidth<=el('link-dialog').clientWidth && document.documentElement.scrollWidth<=320"));
    await edit("draft-port","443");
    assert.ok(await ev("el('link-use').disabled && !el('link-review').childElementCount"));
    delayPreview = true;
    await click("#link-check");
    await wait(() => pendingPreview,"delayed preview");
    await edit("draft-port","8443");
    pendingPreview();
    await wait(() => ev("performance.getEntriesByType('resource').filter(r=>r.name.endsWith('/links/preview')).length>=2"),"stale response");
    assert.ok(await ev("el('link-use').disabled && !el('link-review').childElementCount"));
    assert.equal(previews.shift().link,sample);
    await click("#link-check");
    await approved();
    assert.equal(previews.shift().link,updated);
    await click("#link-use");
    assert.ok(await erasedDraft());
    assert.equal(await ev("el('main').value"),updated);
    assert.equal(await ev("el('draft-raw').type"),"password");
    assert.ok(await ev("!el('apply').disabled && !el('backup').value"));
    await viewport(1280);
    await click("#main-draft");
    await edit("draft-raw",sample);
    await call("Input.dispatchKeyEvent",{type:"keyDown",key:"Escape",code:"Escape",windowsVirtualKeyCode:27});
    await call("Input.dispatchKeyEvent",{type:"keyUp",key:"Escape",code:"Escape",windowsVirtualKeyCode:27});
    await wait(erasedDraft,"escape cancels VLESS draft");
    assert.equal(await ev("el('main').value"),updated);
    await edit("main","");
    await click("#backup-draft");
    await click("#link-options > summary");
    await edit("draft-address","next.example");
    await edit("draft-uuid","11111111-2222-3333-4444-555555555555");
    assert.equal(await ev("el('draft-security').value"),"tls");
    await click("#link-check");
    await approved();
    assert.equal(previews.shift().role,"backup");
    await click("#link-cancel");
    assert.ok(await erasedDraft());
    await click("#main-draft");
    await edit("draft-raw",sample);
    await ev("navigate('routing')");
    await loaded("routing");
    assert.ok(await erasedDraft());
    await click("[data-page=dns]");
    await loaded("dns");
    const dnsReuse = await ev("el('dns-status').textContent");
    assert.ok(dnsReuse.includes(lang === "ru" ? "запросов по готовому TLS 101" : "requests over reused TLS 101"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "из них параллельно 37" : "including concurrent requests 37"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "свободных соединений 3" : "idle connections 3"));
    await click("#doh-run");
    await wait(() => ev("!busy && el('doh-rounds').childElementCount===3"), "three DoH rounds");
    assert.ok(await ev("el('doh-rounds').lastElementChild.textContent.includes('179') && el('doh-message').dataset.ok==='true'"));
    assert.ok(await ev("el('doh-rounds').lastElementChild.textContent.includes('3 / 3')"));
    assert.ok(await ev("el('doh-rounds').firstElementChild.textContent.includes('1 / 3')"));
    for (const width of [320,375,721,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), lang + "/doh/" + width);
    }
    await ev("showDNS({...latest,kill_switch:false});dnsButtons()");
    assert.ok(await ev("el('doh-run').disabled && !el('doh-rounds').childElementCount"));
    await ev("showDNS({...latest,dns:{...latest.dns,mode:'dot'}})");
    assert.ok(await ev("el('doh-test').hidden"));
    assert.ok(!await ev("el('dns-status').textContent.includes('DoH')"));
    await ev("showDNS(latest)");
    await click("[data-page=tunnels]");
    await loaded("tunnels");
    await ev("window.confirm=msg=>{window.roleQuestion=msg;return false}");
    await click("#tuning-swap");
    await wait(() => ev("!busy && window.roleQuestion?.includes('edge-1.example.net:443')"), "role swap cancelled");
    assert.deepEqual(writes, []);
    await ev("window.confirm=msg=>msg.includes('wgclt1') && msg.includes('Kill Switch')");
    await click("#tuning-swap");
    await wait(() => ev("!busy && el('tuning-result').textContent.includes('Kill Switch')"), "primary role swap");
    assert.deepEqual(writes.splice(0), ["/api/channels/swap"]);
    await ev("delete window.confirm");
    await click("#subscriptions-panel summary");
    await wait(() => ev("!busy && !el('sub-compare').disabled"), "saved subscriptions");
    const changeSub = (id, value) => ev("el('sub-" + id + "').value=" + JSON.stringify(value) +
      ";el('sub-" + id + "').dispatchEvent(new Event('change',{bubbles:true}))");
    await changeSub("profile","1");
    await changeSub("country","NL");
    assert.equal(await ev("el('sub-main').options.length"), 10);
    await click("#sub-compare");
    await wait(() => ev("!subRun && el('sub-ranking').childElementCount===3"), "verified shortlist");
    assert.deepEqual(compareHistory.map(item => item.action), ["compare","compare","confirm","confirm","confirm"]);
    assert.deepEqual(compareHistory.slice(0,2).map(item => item.offset), [0,8]);
    assert.ok(compareHistory.every(row => row.profile === "1" && !row.password));
    compareHistory.length = 0;
    assert.equal(await ev("el('sub-ranking').firstElementChild.querySelector('strong').textContent"), "Rotterdam · Zuid");
    assert.equal(await ev("el('sub-ranking').firstElementChild.querySelector('b').textContent"),
                 lang === "ru" ? "Лучший по HTTPS" : "Fastest HTTPS");
    assert.ok(await ev("!el('sub-main').value && !el('sub-backup').value && el('sub-apply').disabled"));
    assert.equal(await ev("el('sub-ranking').lastElementChild.querySelectorAll('button').length"), 0);
    for (const width of [320,375,721,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), lang + "/nodes/" + width);
    }
    await click("#sub-ranking li:nth-child(2) [data-pick=backup]");
    assert.equal(await ev("el('sub-backup').value"), "demo/" + inventory[1].id);
    await changeSub("country", "DE");
    assert.equal(await ev("el('sub-backup').value"), "demo/" + inventory[1].id);
    assert.ok(await ev("el('sub-ranking').hidden"));
    await changeSub("country", "NL");
    await changeSub("main", "demo/" + inventory[2].id);
    assert.ok(await ev("el('sub-verify').checked && el('sub-apply').disabled && !el('sub-assign').hidden"));
    await edit("sub-password", "synthetic");
    await click("#sub-verify");
    assert.ok(await ev("!el('sub-apply').disabled && el('sub-assign').hidden && !el('sub-password').value"));
    await click("#sub-verify");
    await edit("sub-password", "synthetic");
    await ev("window.confirm=msg=>msg.includes('nl-3.example.net') && msg.includes('nl-2.example.net')");
    await click("#sub-apply");
    await wait(() => ev("!busy && el('sub-result').textContent.includes('179') && el('sub-result').textContent.includes('398')"), "verified pair");
    assert.deepEqual(compareHistory.splice(0), [{action:"pair", main:"demo/" + inventory[2].id,
      backup:"demo/" + inventory[1].id, profile:"1", single:false, follow:false, current:"b".repeat(64),
      revisions:["a".repeat(64),"a".repeat(64)], password:"synthetic"}]);
    assert.ok(await ev("!el('sub-password').value"));
    await ev("delete window.confirm");
    await changeSub("target", "extra1");
    assert.ok(await ev("el('sub-backup-label').hidden && !el('sub-assign').hidden"));
    await click("#sub-compare");
    await wait(() => ev("!subRun && el('sub-ranking').childElementCount===3"), "standby shortlist");
    await click("#sub-ranking .verified [data-pick=main]");
    assert.equal(await ev("el('sub-main').value"), "demo/" + inventory[2].id);
    assert.ok(await ev("el('sub-apply').disabled && !document.querySelector('#subscriptions-panel img')"));
    await edit("sub-password", "synthetic");
    await ev("window.confirm=()=>false");
    await click("#sub-apply");
    assert.ok(await ev("el('sub-apply').disabled && !el('sub-password').value"));
    assert.ok(!compareHistory.some(row => row.action === "assign"));
    await click("#sub-follow");
    await edit("sub-password", "synthetic");
    await ev("window.confirm=()=>true");
    await click("#sub-apply");
    await wait(() => ev("!busy && el('sub-result').textContent.includes('195')"), "one verified channel");
    await ev("delete window.confirm");
    assert.deepEqual(compareHistory.at(-1), {action:"assign", node:"demo/" + inventory[2].id, profile:"1",
      role:"extra1", current:"b".repeat(64), revision:"a".repeat(64), follow:true, password:"synthetic"});
    assert.ok(await ev("el('sub-password').value==='' && el('sub-target').value==='extra1'"));
    compareHistory.length = 0;
    failFirst = true;
    await changeSub("target","append");
    await click("#sub-compare");
    await wait(() => ev("!subRun && !el('sub-more').hidden && el('sub-progress').dataset.ok==='false'"), "no HTTPS yet");
    assert.ok(await ev("!el('sub-ranking').querySelector('button')"));
    await click("#sub-more");
    await wait(() => ev("!subRun && el('sub-progress').dataset.ok==='true'"), "another three nodes");
    assert.equal(compareHistory.filter(row => row.action === "compare").length, 2);
    assert.equal(compareHistory.filter(row => row.action === "confirm").length, 6);
    assert.equal(await ev("el('sub-ranking').firstElementChild.querySelector('strong').textContent"), "<img src=x>");
    assert.ok(await ev("!document.querySelector('#subscriptions-panel img') && el('sub-more').textContent.endsWith('2')"));
    failFirst = false;
    compareHistory.length = 0;
    holdCompare = true;
    await click("#sub-compare");
    await wait(() => !!finishCompare, "delayed batch");
    await click("#sub-cancel");
    finishCompare();
    await wait(() => ev("!subRun && el('sub-ranking').hidden && el('sub-cancel').hidden"), "cancel batch");
    await edit("sub-password","synthetic");
    await edit("sub-url","synthetic");
    await click("[data-page=routing]");
    await loaded("routing");
    assert.ok(await ev("!el('sub-password').value && !el('sub-url').value && !el('subscriptions-panel').open"));
    assert.equal(compareHistory.length, 1);
    compareHistory.length = 0;
    await click("[data-page=tunnels]");
    await loaded("tunnels");
    await click("#chain-panel summary");
    await wait(() => ev("!el('chain-link-draft').disabled && el('chain-role').value==='new'"),"standby ready");
    assert.ok(await drop("chain-link",sample));
    await wait(() => ev("!el('link-check').disabled"),"standby link");
    await click("#link-check");
    await approved();
    assert.deepEqual(previews.shift(),{profile:"primary",role:"new",link:sample});
    await ev("el('chain-role').value='backup';el('chain-role').dispatchEvent(new Event('change'))");
    await click("#link-use");
    assert.ok(await erasedDraft());
    assert.ok(await ev("!el('chain-link').value && el('chain-link-draft').disabled"));
    await click("#chain-panel summary");
    await click("[data-page=routing]");
    await loaded("routing");
    await ev("el('profiles-panel').open=true");
    await wait(() => ev("!el('profile-fields').disabled && el('profile-id').value==='1'"),"profile ready");
    await click("#profile-backup-draft");
    await edit("draft-raw",sample);
    await click("#link-check");
    await approved();
    assert.deepEqual(previews.shift(),{profile:"1",role:"backup",link:sample});
    await click("#link-use");
    assert.equal(await ev("el('profile-backup').value"),sample);
    assert.ok(await ev("!el('profile-main').value && !el('backup').value"));
    assert.ok(await ev("el('profile-swap').disabled"));
    await edit("profile-backup","");
    assert.deepEqual(writes,[]);
    await ev("window.confirm=msg=>msg.includes('wgclt2') && msg.includes('Kill Switch')");
    await click("#profile-swap");
    await wait(() => ev("!busy && el('profile-result').textContent.includes('Kill Switch')"), "additional role swap");
    assert.deepEqual(writes.splice(0), ["/api/profiles/swap"]);
    await ev("delete window.confirm");
    await click("[data-page=tunnels]");
    await loaded("tunnels");
    await click("#fleet-panel summary");
    await wait(() => ev("!fleetBusy && el('fleet-id').value==='vps-synthetic'"), "fleet ready");
    await ev("el('fleet-action').value='protect-check';el('fleet-action').dispatchEvent(new Event('change'))");
    assert.ok(await ev("el('fleet-login-box').hidden && el('fleet-protect').hidden"));
    await ev("el('fleet-password').value='synthetic';fleetSelect()");
    await click("#fleet-execute");
    await wait(() => ev("!fleetBusy && !el('fleet-protect').hidden && el('fleet-result').textContent.includes('fail2ban')"), "VPS protection plan");
    assert.ok(await ev("el('fleet-protect').disabled && !el('fleet-password').value"));
    await ev("el('fleet-password').value='synthetic';el('fleet-confirm').checked=true;fleetSelect();window.confirm=()=>false");
    assert.equal(await ev("el('fleet-protect').disabled"),false);
    await click("#fleet-protect");
    await ev("delete window.confirm");
    assert.ok(await ev("el('fleet-protect').disabled && !el('fleet-confirm').checked && !el('fleet-password').value"));
    await viewport(320);
    assert.ok(await ev("document.documentElement.scrollWidth<=320"));
    await viewport(1280);
    assert.deepEqual(writes.splice(0), ["/api/vps/manage"]);
    await click("[data-page=logs]");
    await loaded("logs");
    assert.equal(await ev("el('language').hash"), "#/logs");
    assert.ok(await ev("!protectionPlan && el('fleet-protect').hidden && !el('fleet-panel').open"));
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
    await wait(() => ev("el('other-profiles').hidden===" + (role === "viewer")), "limited profiles");
    assert.ok(await ev("el('main-draft').click();!el('link-dialog').open"));
    await wait(() => ev("el('path-profile').options.length===2 && el('path-test').hidden"),"limited path");
    assert.equal(await ev("document.querySelector('#channels .ms').disabled"),true);
    if (user === "operator") {
      assert.ok(await ev("document.querySelector('#other-routes [data-role]').disabled"));
      profiles["1"].kill_switch = true;
      await ev("refresh()");
      await checkQuickSwitch("primary", "ru");
      await checkQuickSwitch("1", "ru");
      profiles["1"].kill_switch = false;
    } else {
      assert.ok(await ev("el('primary-choice').hidden && [...document.querySelectorAll('.activate')].every(b=>b.hidden)"));
    }
    await click("[data-page=settings]");
    await loaded("settings");
    assert.equal(await ev("el('update-panel').getClientRects().length"),0);
    assert.ok(await ev("['support-panel','events-panel','quality-panel','active-clients-panel'].every(id=>!el(id).getClientRects().length)"));
  }
  setup = true;
  role = "admin";
  await visit("/en","tunnels");
  assert.deepEqual(await ev("Array.from(el('page-select').options,x=>x.value)"), ["tunnels","settings"]);
  assert.equal(await ev("el('config').getClientRects().length"),1);
  assert.ok(await ev("['chain-panel','history-panel','tuning','path-card'].every(id=>el(id).hidden)"));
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
  assert.deepEqual(priorityPosts, []);
  await click("#logout");
  await wait(() => ev("!el('login').hidden"), "signed out");
  assert.deepEqual(writes, ["/api/logout"]);
  assert.equal(await ev("el('page-select').length"),0);
  assert.equal(await ev("el('dashboard').hidden"),true);
  assert.ok(await ev("!el('path-profile').childElementCount && !el('path-rail').textContent"));
  assert.deepEqual(errors, []);
  console.log("Chrome passed: 9 sections, RU/EN, subscriptions, verified role swaps, VLESS file drops, fields, redacted comparisons, stale drafts, profiles, history, roles, first run, sign out");
}
try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  await withChrome(verify);
} finally {
  server.closeAllConnections();
  server.close();
}
