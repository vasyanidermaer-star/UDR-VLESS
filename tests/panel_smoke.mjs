// Production assets and a disposable Chrome profile. The only server is a local fixture.
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {once} from "node:events";
import {createHash} from "node:crypto";
import * as fs from "node:fs/promises";
import {createServer} from "node:http";
import {wait, withChrome} from "../tools/chrome_session.mjs";
import {connectionsAPI, checkConnections} from "./connections_smoke.mjs";
import {tunnelsAPI, checkTunnels, largeInventory} from "./tunnels_smoke.mjs";
import {checkGuidedRouting} from "./routes_smoke.mjs";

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
  ["/connections.js", ["text/javascript", await fs.readFile("vless/static/connections.js")]],
  ["/tunnels.js", ["text/javascript", await fs.readFile("vless/static/tunnels.js")]],
  ["/routes.js", ["text/javascript", await fs.readFile("vless/static/routes.js")]],
  ["/app-en.js", ["text/javascript", english("app.js")]],
  ["/theme.js", ["text/javascript", await fs.readFile("vless/static/theme.js")]],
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
let modeFixture = null, trafficPosts = 0;
const directVersion = "1".repeat(64), vpnVersion = "2".repeat(64);
let rejectHold = false, assignmentDemo = null, rejectAssignment = false, holdAssignment = false, replyAssignment;
const assignmentsPosted = [];
let flushCount=0, finishFlush;
const profiles = {"1": {rail:"wgclt2", enabled:true, active:"main", active_ok:true, kill_switch:false,
                         latency_ms:{main:312, backup:351},
                         history:[{time:100,from:"vlr1b",to:"vlr1m",reason:"unavailable",from_role:"backup",to_role:"main",
                           outage:{checks:3,span_ms:14000,stages:{tls_handshake:4,tcp_connect:2}}}]},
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
  {time:1799999997, kind:"event", origin:"monitor", level:"error", operation:"switch.extra6.loss", profile:"1"},
  {time:1799999991, kind:"update", origin:"panel", level:"ok", operation:"update.verify", profile:"primary"},
  {time:1799996000, origin:"web", level:"info", operation:"systemd.started", profile:null}]};
const supportReport = {schema:1, audit:{version:"1.6.0-rc.59", xray:"26.11.9", ok:false,
  checks:{installation:true, space:false, clock:null}, counts:{passed:3, failed:1, unknown:1},
  profiles:{primary:{enabled:true, checks:{route:true}, channels:{main:{https:true}}}}},
  profiles:{primary:{ready:true, kill_switch:true, active:"main", channels:{main:{ms:728, loss_pct:0}}}},
  logs:{journal:false, limited:false, sources:{}}};
const writes = [], touches = [], previews = [];
const cmsData = Buffer.from("encrypted-cms-fixture");
const cmsRow = {id:"f".repeat(64), manual:true, name:"udr-"+"a".repeat(64)+"-20261214T100000Z-123456abcdef.cms",
  time:1800000000, bytes:cmsData.length, sha256:createHash("sha256").update(cmsData).digest("hex")};
const lockedRow = {...cmsRow, id:"d".repeat(64), password_format:true, name:"udr-manual-20261214T110000Z-abcdef123456.udrbak"};
let passwordBackups=0;
const guardSample = {primary:{rail:"wgclt1", enabled:true, allowed:false, current:"b".repeat(64),
    guard:{current:"a".repeat(64),mode:"strict",ipv6_route:false,active:false,draft:{mode:"ipv6",ipv6:"block"}}},
  "1":{rail:"wgclt2",enabled:true,allowed:true,current:"d".repeat(64),shared:["backup","main"],
    guard:{current:"c".repeat(64),mode:"strict",ipv6_route:true,active:false}}};
let siteComparisons = 0, dohCatalog = null, dohSelected = 0;
const updateFixture = {current:"1.6.0-rc.72", installed:"a".repeat(64), channel:"candidate", previous:null, job:null};
let delayPreview = false, pendingPreview;
let readiness = null, driftUnavailable = false;
function api(path) {
  const hidden = setup || role !== "admin";
  if (path === "/api/display") return displayState;
  if (path === "/api/wan-fallback") return {profiles:guardSample};
  if (path === "/api/status") return {
    display:displayState.names, traffic_mode:modeFixture, panel_ipv4:hidden ? null : "192.168.10.1",
    channel_catalog:hidden ? null : dohCatalog,
    csrf:"test-session", role, user:"example", panel_version:"1.6.0-rc.123", running:!setup, kill_switch:!setup, active:setup ? null : "vlmain",
    rail:"wgclt1", wan:"eth3", recover:60,
    main:{host:hidden ? null : "edge-1.example.net", port:443, ok:!setup, mtu:1400, ms:268},
    backup:{host:hidden ? null : "edge-2.example.net", port:443, ok:!setup, mtu:1400, ms:307},
    routing:hidden ? null : {mode:"all", countries:"", list_path:"auto"},
    dns:hidden ? null : {intercept:false, router:true, mode:"doh", doh_backoff:true},
    dns_status:hidden ? null : {active:"vlmain", listeners:["lo"], requests:127, failed:4,
      failures:{inactive:0, activation:1, changed:1, timeout:3, servfail:11, refused:12, truncated:2,
        doh_limited:6,doh_http:7,doh_unsupported:2}, doh_http2:35,doh_http2_reused:32, recovered:8, coalesced:12, waited:7, resumed:6, doh_handoffs:4, doh_pauses:13, doh_paused:4, doh_backup_answers:104,
      startup_ms:3467, wait_max_ms:3150, udp_refreshed:9, udp_refresh_incomplete:false,
      doh_reused:101, doh_parallel_reused:37, doh_new:24, doh_parallel_new:17, doh_peak_in_flight:6, doh_idle:3, doh_preconnected:6}, ...primary, ...(hidden ? null : assignmentDemo)
  };
  if (path === "/api/routing/vpn-subnets") return assignmentDemo?.noVpns ? {subnets:[]} : {subnets:[
    {cidr:"10.8.0.0/24",interface:"wgsrv1",kind:"wireguard"},
    {cidr:"10.9.0.2/32",interface:"tlprt0",kind:"teleport"},
    ...(assignmentDemo ? [
      {cidr:"10.80.1.0/24",interface:"vti64",kind:"ipsec"},
      {cidr:"10.80.2.0/24",interface:"wgsts1000",kind:"site"},
      {cidr:"10.80.3.0/24",interface:"wgsts1000",kind:"site"}
    ] : [])
  ]};
  if (path === "/api/chain" && assignmentDemo) return {profiles:Object.fromEntries(
    Object.entries(assignmentDemo.channel_catalog).map(([id,row])=>[id,{...row,enabled:true,
      channels:Object.entries(row.channels).map(([role,c])=>({...c,role,mtu:1400}))}]))};
  if (path === "/api/chain") return {profiles:Object.fromEntries(Object.entries(fixtureFeeds.targets)
    .map(([id,row]) => [id, {...row, enabled:true, channels:row.channels.slice(0,2).map(c => ({...c, mtu:1400}))}]))};
  if (path === "/api/profiles") return {profiles, rails:["wgclt4"]};
  if (path === "/api/vps") return {servers:[{id:"vps-synthetic", name:"Server", ip:"192.0.2.1",
    port:443, ssh_port:22, user:"example", fingerprint:"test-pin", route_revision:"a".repeat(64),
    bindings:[{role:"main",profile:"primary"}]}], channels:[], paths:[{role:"backup",profile:"primary",value:"primary/backup"}]};
  if (path === "/api/port/check") return {host:"127.0.0.1:19443", seconds:120};
  if (path === "/api/access") return {role, user:"example", users:hidden?[]:[{name:"guest",role:"operator"}], sessions:[], port:4443,
    policy:{idle_minutes:15,lifetime_minutes:30},limits:hidden?undefined:{requests_per_minute:900,posts_per_minute:100},
    network:hidden?undefined:{peer:"192.168.1.3",canonical:"router.example:4443",allow:["192.168.1.0/24"],hosts:["r.home"],expected:"a".repeat(64)},
    certificate_status:{state:"active",expires:1893456000,selected:{mode:"unifi-direct",hostname:"router.example"}}};
  if (path === "/api/tools/job") return {running:false, targets:hidden ? {} : profiles, ...(!hidden && readiness)};
  if (path === "/api/events") return {events:[]};
  if (path === "/api/exporter") return {expected:"7".repeat(64),fresh:true,listening:false,settings:{compat:false},
    draft:{metrics_port:9121,metrics_compat:true,traffic:true,emergency_wan:false}};
  if (path === "/api/history") {
    const base={profile:"primary",rail:"wgclt1",time:null,version:"current-pair"};
    const main={host:"edge-1.example.net",port:443},backup={host:"edge-2.example.net",port:443};
    const last={host:"old.example.net",port:443};
    return {versions:[{...base,main,backup},{...base,main,backup:last,time:1799999998,version:"older-pair"}],
      channels:[{...base,...main,role:"main",mtu:1400},{...base,...backup,role:"backup",mtu:1380},
        {...base,...last,time:1799999998,role:"backup",mtu:1321,version:"channel-older"}]};
  }
  if (path === "/api/backup") return {enabled:false,revision:"off",remote:{enabled:false},telegram:{enabled:false},
    can_schedule_udrbak:true,udrbak_support:{manual:true,scheduled:true,aes256_gcm:"OpenSSL 3",x25519_hkdf:"OpenSSL 3"}};
  if (path === "/api/logs") return logView;
  if (path === "/api/channels/history") return dayView;
  if (["/api/channels/history/7","/api/channels/history/30"].includes(path)) {
    const data=structuredClone(dayView), days=Number(path.split("/").pop());
    for (const profile of Object.values(data.profiles)) for (const role of Object.values(profile.channels))
      role.hours=Array(days-1).fill(null).concat(role.total);
    return {...data,days,step_seconds:86400,start:data.until-days*86400};
  }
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
  if (path === "/api/mqtt") return {enabled:true,state:"online",settings:{address:"broker.test",node:"router",
    port:8883,hostname:"",fingerprint:"",username:"tester",control:true,reboot:false,tls:true,prefix:"home/lab",interval:45}};
  if (path === "/api/notify") return {targets:{telegram:{daily:true,weekly:false,wan:false,at:"09:45",clock:"router",pending:3,
    chats:[{index:1,pending:1},{index:2,pending:2,muted_until:1959999997}]}},bot:{mode:"control",viewers:2,admins:1,group_read:true,extended:false}};
  if (path === "/api/security") return {time:1799999997,score:87,counts:{crit:0,warn:1},findings:[],
    processes:{},conntrack:{},review_ports:[], protection:{enabled:false}};
  if (path === "/api/drift") return {ok:true, application:[], unifi:[], boot:{hook:"off",recover_command:"UNTRUSTED",
    firmware:{phase:"ready",observed:{os:"6.1.7",network:"11.1.61-1"}}},
    services:{"udr-vless":{state:"active",file:"match",enabled:true},
              "udr-vless-web":{state:"active",file:"match",enabled:true}}, expected:"b".repeat(64),
    baseline:{time:1799999997,application:[],unifi:["bindings"]},
    modules:{items:{bot:{enabled:false,state:"paused"},mqtt:{enabled:true,state:"running"}},expected:"c".repeat(64),
      allowed:["resume.bot","restart.mqtt","pause.mqtt"]},
    allowed:["udr-vless","udr-vless-web","repair","baseline","dedup"]};
  return {running:false};
}
const displayState={roles:{primary:["main","backup"],"1":["main","backup"]}, names:{}, expected:"a".repeat(64)};
const nexusPosts = [];
const server = createServer((req, res) => {
  const path = req.url;
  if (path === "/api/tunnels" || path.startsWith("/api/tunnels/")) {
    assert.equal(role, "admin");
    return tunnelsAPI(req,res);
  }
  if (path === "/api/connections" || path.startsWith("/api/connections/")) {
    assert.equal(role, "admin");
    return connectionsAPI(req,res);
  }
  if (setup && req.method === "POST" && ["/api/nexus/probe","/api/configure"].includes(path)) {
    assert.equal(role, "admin");
    assert.equal(req.headers["x-csrf"], "test-session");
    let raw = "";
    req.on("data", chunk => raw += chunk);
    req.on("end", () => {
      nexusPosts.push([path, JSON.parse(raw)]);
      res.writeHead(200, {"Content-Type":"application/json"});
      res.end(JSON.stringify(path.endsWith("probe") ?
        {transport:"h3",protocol:"connect-ip",rtt_ms:13,mtu:1280,ipv6:true} : {}));
    });
    return;
  }
  if (driftUnavailable && path === "/api/drift") {
    res.writeHead(503, {"Content-Type":"application/json"});
    res.end(JSON.stringify({error:"offline"}));
    return;
  }
  if (assignmentDemo && path==="/api/dns/flush") {
    assert.equal(role,"admin");
    assert.equal(req.method,"POST");
    assert.equal(req.headers["x-csrf"],"test-session");
    assert.equal(req.headers["if-match"],undefined);
    let payload="";
    req.on("data",chunk=>payload+=chunk);
    req.on("end",()=>{
      assert.deepEqual(JSON.parse(payload),{});
      flushCount++;
      assert.equal(finishFlush,undefined);
      finishFlush=(code,body)=>{
        finishFlush=undefined;
        res.writeHead(code,{"Content-Type":"application/json"});
        res.end(JSON.stringify(body));
      };
    });
    return;
  }
  if (assignmentDemo && req.method==="POST" && path!=="/api/session/touch") {
    assert.ok(["/api/profiles/assign","/api/routing"].includes(path), "unexpected write: " + path);
    assert.equal(role,"admin");
    assert.equal(req.headers["x-csrf"],"test-session");
    let payload = "";
    req.on("data",chunk => payload+=chunk);
    req.on("end",()=>{
      const fields=JSON.parse(payload);
      assignmentsPosted.push(fields);
      if (path.endsWith("assign")) {
        const profile = assignmentDemo.channel_catalog[fields.id];
        assert.equal(fields.current,profile.current);
        assert.deepEqual(Object.keys(fields).sort(), ["current","id","rail","role","target"]);
        if (rejectAssignment) {
          res.writeHead(400,{"Content-Type":"application/json"});
          res.end(JSON.stringify({error:"Fixture refused stale role"}));
          return;
        }
        profile.current = (profile.current[0] === "c" ? "d" : "c").repeat(64);
        const {channels}=profile, {role:from,target:to}=fields;
        [channels[from],channels[to]]=[channels[to],channels[from]];
        if (fields.id !== "primary") {
          profile.current="e".repeat(64);
          res.end("{}");
          return;
        }
        const devices={1:"vlmain",2:"vlbackup",3:"vlex1",7:"vlex2"};
        assignmentDemo.tun_devices={};
        for (const [key,node] of Object.entries(channels)) {
          assignmentDemo[key]={...node,ok:true,ms:105,mtu:1400};
          assignmentDemo.tun_devices[key]=devices[node.id[0]];
        }
        assignmentDemo.active=assignmentDemo.tun_devices.main;
        if (holdAssignment) {
          replyAssignment=()=>res.end("{}");
          return;
        }
      } else {
        assert.equal(req.headers["if-match"],'"example"');
        assignmentDemo.routing=fields;
      }
      res.end("{}");
    });
    return;
  }
  if (path==="/api/forwarding-guard" && req.method==="POST") {
    writes.push(path);
    assert.equal(role,"admin");assert.equal(req.headers["x-csrf"],"test-session");
    let payload="";
    req.on("data",chunk=>payload+=chunk);
    req.on("end",()=>{
      const current = guardSample.primary.guard, direct = current.mode === "strict";
      const mode = direct ? "ipv6" : "strict";
      assert.deepEqual(JSON.parse(payload),{profile:"primary", current:current.current,
        mode,confirm_native:direct,password:"fixture"});
      guardSample.primary.guard={...current,current:(direct?"e":"a").repeat(64),mode,active:direct};
      res.end(JSON.stringify({profiles:guardSample}));
    });
    return;
  }
  if (path==="/api/exporter" && req.method==="POST") {
    writes.push(path);
    assert.equal(role,"admin");assert.equal(req.headers["x-csrf"],"test-session");
    let payload="";
    req.on("data",chunk=>payload+=chunk);
    req.on("end",()=>{
      const settings={bind:"192.168.10.1",port:9121,compat:true,allow:["192.168.10.4/32"]};
      assert.deepEqual(JSON.parse(payload),{settings,expected:"7".repeat(64),confirm:"HTTP",password:"fixture"});
      res.end(JSON.stringify({expected:"8".repeat(64),settings,fresh:true,listening:true}));
    });
    return;
  }
  if (path==="/api/history/restore" && req.method==="POST") {
    writes.push(path);
    assert.equal(role,"admin");assert.equal(req.headers["x-csrf"],"test-session");
    let payload="";
    req.on("data",chunk=>payload+=chunk);
    req.on("end",()=>{
      assert.deepEqual(JSON.parse(payload),{profile:"primary",current:"current-pair",version:"channel-older",role:"backup"});
      res.end("{}");
    });
    return;
  }
  if (path==="/api/display" && req.method==="POST") {
    writes.push(path);
    assert.equal(role,"admin");assert.equal(req.headers["x-csrf"],"test-session");
    let payload="";
    req.on("data",chunk=>payload+=chunk);
    req.on("end",()=>{
      const {profile,changes,expected}=JSON.parse(payload);
      assert.equal(profile,"primary");assert.equal(expected,displayState.expected);
      assert.deepEqual(changes,{alias:"office",label:"Офис",channels:{main:"Центр",backup:"Запас"}});
      displayState.names[profile]=changes;
      displayState.expected="b".repeat(64);
      res.end(JSON.stringify(displayState));
    });
    return;
  }
  if (path==="/api/channels/history/30.csv") {
    assert.equal(role,"admin");
    res.writeHead(200,{"Content-Type":"text/csv"});
    return res.end("start_utc,until_utc,profile,role");
  }
  if (["/api/backup","/api/routing/compare","/api/transfer/export","/api/transfer/preview"].includes(path) && req.method==="POST") {
    assert.equal(role,"admin"); assert.equal(req.headers["x-csrf"],"test-session");
    let payload="";
    req.on("data", c=>payload+=c);
    req.on("end",()=>{
      const body=JSON.parse(payload);
      if (path==="/api/transfer/export") {
        assert.deepEqual(body,{target:"settings",password:"fixture"});
        return res.end(JSON.stringify({format:"UDR-VLESS-settings-1",quality:{recover:321}}));
      }
      if (path==="/api/transfer/preview") {
        const source = body.include_sources === true;
        assert.deepEqual(body,{target:"settings",...(source?{include_sources:true}:{}),bundle:{format:"udr-amnezia-settings",
          settings:{RECOVER_SEC:"330",LIST_URLS:source?"https://example.org/private":""},labels:{awgmain:"Demo"}}});
        return res.end(JSON.stringify({target:"settings",counts:{},quality:{recover:330},
          forwarding:{mode:"both",ipv6:"block"},imported:{source_count:source?1:0,inbound_enabled:false,
          source:body.bundle.format,keys:["RECOVER_SEC"],skipped:source?[]:["LIST_URLS"],labels:{awgmain:"main"},other_labels:0}}));
      }
      if (path==="/api/routing/compare") {
        assert.deepEqual(body,{domain:"probe.example",direct:true});
        siteComparisons++;
        return res.end(JSON.stringify({domain:body.domain,ip:"8.8.4.4",active:"vlmain",
          tunnel:{status:204,ms:82},wan:{status:302,ms:122}}));
      }
      if (body.action==="catalog") {
        assert.deepEqual(body,{action:"catalog",page:0,expected:"off"});
        return res.end(JSON.stringify({items:[cmsRow,lockedRow],page:0,total:2,more:false,remote_revision:"off",password_available:true}));
      }
      if (body.action==="set-password" || body.action==="retime") {
        const fresh=body.action==="set-password";
        const request={action:body.action,expected:fresh ? "off" : "c".repeat(64),password:"panel-test",confirm:true,
          hours:fresh ? 24 : 48,keep:7};
        if(fresh) request.passphrase="schedule-test-only";
        assert.deepEqual(body,request);
        return res.end(JSON.stringify({enabled:true,revision:(fresh?"c":"d").repeat(64),remote:{enabled:false},
          telegram:{enabled:false},can_schedule_udrbak:true,format:"udrbak",hours:request.hours,keep:7,
          recipient_sha256:"a".repeat(64),copies:0}));
      }
      if (["once-password","inspect-password"].includes(body.action)) {
        const request={action:body.action,expected:"off",password:"panel-test",passphrase:"archive-test-pass",confirm:true};
        if(body.action==="inspect-password") request.id=lockedRow.id;
        assert.deepEqual(body,request);
        passwordBackups++;
        return res.end(JSON.stringify({name:lockedRow.name,sha256:lockedRow.sha256,
          inspected:{time:1800000000,files:5,profiles:2}}));
      }
      assert.equal(body.id,cmsRow.id);
      if (body.action==="verify-file") return res.end(JSON.stringify({verified:true,sha256:cmsRow.sha256}));
      assert.deepEqual(body,{action:"download",expected:"off",id:cmsRow.id,password:"panel-test",confirm:true});
      res.writeHead(200,{"Content-Type":"application/pkcs7-mime"});
      res.end(cmsData);
    });
    return;
  }
  if (path === "/api/profiles/share" && req.method === "POST") {
    assert.equal(role, "admin");
    assert.equal(req.headers["x-csrf"], "test-session");
    let payload = "";
    req.on("data", chunk => {payload += chunk;});
    req.on("end", () => {
      assert.deepEqual(JSON.parse(payload), {id:"3",rail:"wgclt4",existing:false,shared:["backup","main"],only:true});
      profiles["3"] = {rail:"wgclt4",shared:["backup","main"],enabled:true,active:"main",only:true};
      primary.route_only = ["backup"];
      writes.push(path);
      res.writeHead(200, {"Content-Type":"application/json"});
      res.end("{}");
    });
    return;
  }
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
  if (path === "/api/system") {
    res.writeHead(200, {"Content-Type":"application/json"});
    return res.end(JSON.stringify({app:updateFixture.current, installer:updateFixture.current,
      panel:updateFixture.current, verified:true, os:"6.1.7",network:"10.5.0", kernel:"5.15.182",arch:"aarch64",
      xray:"26.11.9",pinned:"26.11.9",python:"3.13.4",openssl:"3.5.1"}));
  }
  if (path === "/api/update/log") {
    res.writeHead(200, {"Content-Type":"text/plain; charset=utf-8"});
    return res.end("UDR-VLESS UTC\n");
  }
  if (path === "/api/update") {
    res.writeHead(200, {"Content-Type":"application/json"});
    if (req.method === "GET") return res.end(JSON.stringify(updateFixture));
    let payload = "";
    req.on("data", chunk=>{ payload+=chunk; });
    req.on("end",()=>{
      const body = JSON.parse(payload);
      assert.equal(req.headers["x-csrf"], "test-session");
      assert.equal(body.channel,"branch");
      assert.equal(body.branch,"feat/test");
      assert.equal(body.expected,updateFixture.installed);
      assert.ok(["check","verify"].includes(body.operation) && !("password" in body));
      if (body.operation === "verify") assert.equal(body.commit,"c".repeat(40));
      updateFixture.job = {...body, version:"1.6.0-rc.74", sha256:"b".repeat(64), commit:"c".repeat(40), ci:"success", ready:true, ok:true,
        ref:"refs/heads/feat/test", notes:"<i>Notes</i>\n"+"b".repeat(128)};
      res.end(JSON.stringify({running:true}));
    });
    return;
  }
  if (path === "/api/tokens/issue" && req.method === "POST") {
    let payload = "";
    req.on("data", chunk=>{ payload+=chunk; });
    req.on("end",()=>{
      assert.equal(role,"admin");
      assert.equal(req.headers["x-csrf"], "test-session");
      assert.deepEqual(JSON.parse(payload), {name:"synthetic",scope:"read",compat:true,extended:true,days:null,
        confirm_permanent:"PERMANENT",password:"fixture"});
      res.writeHead(201, {"Content-Type":"application/json"});
      res.end(JSON.stringify({token:"example-only"}));
    });
    return;
  }
  if (path === "/api/mqtt/test" && req.method === "POST") {
    let payload = "";
    req.on("data", chunk=>{ payload+=chunk; });
    req.on("end",()=>{
      const body=JSON.parse(payload);
      assert.equal(role,"admin");
      assert.equal(req.headers["x-csrf"], "test-session");
      assert.equal(body.settings.prefix,"home/lab");
      assert.equal(body.settings.interval,45);
      assert.equal(body.settings.password,"synthetic-only");
      assert.ok(!("confirm_reboot" in body) && !("reboot" in body.settings));
      res.writeHead(200, {"Content-Type":"application/json"});
      res.end(JSON.stringify({ok:true,tls:true}));
    });
    return;
  }
  if (path === "/api/security/policy" && req.method === "POST") {
    let payload = "";
    req.on("data", chunk=>{ payload+=chunk; });
    req.on("end",()=>{
      const body = JSON.parse(payload);
      assert.equal(role,"admin");
      assert.equal(req.headers["x-csrf"], "test-session");
      res.writeHead(200, {"Content-Type":"application/json"});
      if (body.action==="edit") return res.end(JSON.stringify({expected:"d".repeat(64),enabled:false,recommended:[135,445],
        policy:{closed:[],rate:0,skip:[25,80],countries:[],ports:[],allow:[],rate_hours:1,closed_hours:24,geo_tunnels:false}}));
      assert.equal(body.action,"preview");
      assert.equal(body.expected,"d".repeat(64));
      assert.equal(body.operation,"set");
      assert.ok(!("password" in body));
      assert.deepEqual(body.policy.closed,[135,445]);
      return res.end(JSON.stringify({operation:"set",wan:"wan1",closed:[135],skipped:[445],closed_hours:24,rate:0,
        countries:[],added:[],recent_peers:1,allow_count:0,expected:"e".repeat(64)}));
    });
    return;
  }
  if (path === "/api/dns/test" && req.method === "POST") {
    assert.equal(role, "admin");
    assert.equal(req.headers["x-csrf"], "test-session");
    let payload = "";
    req.on("data", chunk => { payload += chunk; });
    req.on("end", () => {
      const selected = dohCatalog ? {profile:"1", role:"backup"} : {};
      assert.deepEqual(JSON.parse(payload), selected);
      if (dohCatalog) dohSelected++;
      const rounds = [728,182,179].map((ms,i) => ({
        samples:{A:ms-12,AAAA:ms,HTTPS:ms-3}, max_ms:ms, reused:i ? 3 : 1
      }));
      res.writeHead(200, {"Content-Type":"application/json"});
      const secondary = {ok:true,rounds:[801,204,192].map((ms,i) => ({
        samples:{A:ms-9,AAAA:ms-2,HTTPS:ms}, max_ms:ms, http2:3, reused:i ? 3 : 0
      }))};
      res.end(JSON.stringify({ok:true,active:"vlmain",domain:"translate.google.com",rounds,primary_ok:true,
        secondary,time:1799917200,...(dohCatalog ? {...selected,tested:"vlr1b",profile_active:false} : {})}));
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
      if (action === "set") {
        assert.deepEqual(fields,{name:"demo",path:"direct-first",compat:"v2rayn",refresh_on_failure:true,url:"https://demo.invalid:8443/example"});
        Object.assign(fixtureFeeds.sources.demo,{compat:"v2rayn",refresh_on_failure:true,overflow:14,duplicates:6,path:"direct-first"});
        res.writeHead(200, {"Content-Type":"application/json"});
        return res.end("{}");
      }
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
  if (path === "/api/traffic-mode") {
    assert.equal(role, "admin");
    const reply = (code, data) => {
      res.writeHead(code, {"Content-Type":"application/json","Cache-Control":"no-store"});
      res.end(JSON.stringify(data));
    };
    if (req.method === "GET") return reply(200, modeFixture ?
      {mode:modeFixture.phase, expected:vpnVersion} :
      {mode:"vpn", expected:directVersion, rails:["wgclt1", "wgclt2", "wgclt3"], disabled:["wgclt3"], wan:"eth3"});
    assert.equal(req.method, "POST");
    assert.equal(req.headers["x-csrf"], "test-session");
    let payload = "";
    req.on("data", chunk => payload += chunk);
    req.on("end", () => {
      const body = JSON.parse(payload);
      trafficPosts++;
      if (modeFixture) {
        assert.deepEqual(body, {mode:"vpn", expected:vpnVersion});
        modeFixture = {phase:"resuming"};
      } else {
        assert.deepEqual(body, {mode:"direct", expected:directVersion, password:body.password, confirm_direct:true});
        if (body.password === "wrong") return reply(403,{error:"wrong password"});
        if (body.password === "stale") return reply(409,{error:"changed"});
        assert.equal(body.password,"fixture");
        modeFixture = {phase:"pausing"};
      }
      reply(202, {mode:modeFixture.phase});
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
      if (JSON.parse(body).operation === "key-only-check") {
        assert.deepEqual(JSON.parse(body), {operation:"key-only-check",id:"vps-synthetic",password:"synthetic"});
        res.writeHead(200, {"Content-Type":"application/json"});
        return res.end(JSON.stringify({id:"vps-synthetic",expected:"f".repeat(64),
          ssh:{ssh_port:22,password:true,interactive:false,key_only:false}}));
      }
      if (JSON.parse(body).operation === "key-preview") {
        assert.deepEqual(JSON.parse(body), {operation:"key-preview",id:"vps-synthetic",password:"synthetic"});
        res.writeHead(200, {"Content-Type":"application/json"});
        return res.end(JSON.stringify({id:"vps-synthetic",expected:"a".repeat(64),target:"example@192.0.2.1:22",
          fingerprint:"test-pin",public_key:"ssh-ed25519 " + "a".repeat(68) + " udr-vless"}));
      }
      if (JSON.parse(body).operation === "versions") {
        assert.deepEqual(JSON.parse(body), {operation:"versions",id:"vps-synthetic",password:"synthetic",ssh_password:"",verify:true});
        res.writeHead(200, {"Content-Type":"application/json"});
        return res.end(JSON.stringify({id:"vps-synthetic",release:{available:true,arch:"amd64",current:"26.10.31",
          version:"26.11.9",file:"Xray-linux-64.zip",sha256:"b".repeat(64),binary:"e".repeat(64)}}));
      }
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
      if (JSON.parse(body).kind === "path-ip") {
        assert.deepEqual(JSON.parse(body),{kind:"path-ip",profile:"primary",role:"all",direct:true});
        readiness={ok:true,kind:"path-ip",profile:"primary",role:"all",result:{ok:true,results:{
          main:{ok:true,external_ip:"1.2.x.x"},backup:{ok:true,external_ip:"3.4.x.x"},wan:{ok:true,external_ip:"8.9.x.x"}}}};
      } else if (JSON.parse(body).kind === "translate-compare") {
        assert.deepEqual(JSON.parse(body),{kind:"translate-compare",profile:"primary",role:"main",other:"backup"});
        const result=(times,first_byte_ms,total_ms)=>({median:{first_byte_ms,total_ms},
          received:times.filter(Boolean).length,samples:times.map(t=>t?{ok:true,total_ms:t}:{ok:false,http:302})});
        readiness={ok:false,kind:"translate-compare",profile:"primary",role:"main",
          result:{target:"translate.google.com",profile:"primary",role:"main",other:"backup",dns_ms:48,rounds:4,pairs:3,
            first_minus_second:{first_byte_ms:40,total_ms:153},ok:false,results:{
              main:result([1153,1153,1180,1203],600,1166.5),backup:result([1000,null,1027,1030],560,1027)}}};
      } else if (JSON.parse(body).kind === "selftest") {
        assert.deepEqual(JSON.parse(body), {kind:"selftest"});
        readiness = {ok:false, kind:"selftest", result:{passed:10, unknown:1, count:1,
          findings:[{profile:"1",role:"backup",reason:"<img>",command:"udr-vless probe backup --profile 1"}],
          profiles:{"1":{binding:true, route:true, blackhole:true, guard_ipv4:true, guard_ipv6:false, native_mode:"ipv6",
            channels:{backup:{https_ms:123, https_total_ms:2123, failed_stages:["tls_certificate"],
                              udp_dns:true, doh:false, external_ip:true, mtu_ok:true, resolvers:{
                                primary:{ms:178,http2:true,error:null},
                                secondary:{ms:null,http2:false,error:"doh_unsupported"}}}}}}}};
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
  const loaded = name => wait(() => ev(page + "==='page-" + name + "' && !document.getElementById('logout').hidden" +
    (name==="tunnels" ? " && el('tunnel-library').getAttribute('aria-busy')==='false'" : "")), name);
  const viewport = width => call("Emulation.setDeviceMetricsOverride",
    {width, height:880, deviceScaleFactor:1, mobile:width<600});
  async function checkWrappedText(id) {
    const ref = JSON.stringify(id);
    const original = await ev("el("+ref+").textContent");
    assert.ok(original.length >= 64, id);
    for (const width of [320,360,600]) {
      await viewport(width);
      const sizes = await ev("(()=>{const e=el("+ref+");return [document.documentElement.scrollWidth,e.clientWidth,e.scrollWidth,e.textContent]})()");
      assert.ok(sizes[0] <= width && sizes[1] > 0 && sizes[2] <= sizes[1], id+"/"+width+": "+sizes.slice(0,3));
      assert.equal(sizes[3], original);
    }
    await viewport(1280);
  }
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
  const field = (selector, property) => ev("document.querySelector(" + JSON.stringify(selector) + ")." + property);
  async function checkQuickSwitch(id, lang) {
    const first = id === "primary";
    const rail = first ? "wgclt1" : "wgclt2";
    const root = first ? "#channels" : "#other-routes";
    const bar = first ? "#primary-choice" : "#other-routes .channel-choice";
    const backup = root + " [data-activate=backup]", main = root + " [data-activate=main]";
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
  async function checkAssignments(lang) {
    const saved = [];
    const primaryCatalog = assignmentDemo.channel_catalog.primary;
    const standby = primaryCatalog.channels.backup;
    const assign = "#channels [data-activate=backup] + [data-assign=main]";
    const demote = "#channels [data-activate=main] + [data-assign=backup]";
    assert.equal(await ev("document.querySelector(" + JSON.stringify(assign) + ").textContent"),
                 lang === "ru" ? "Назначить основным" : "Make primary");
    assert.equal(await ev("document.querySelector(" + JSON.stringify(demote) + ").textContent"),
                 lang === "ru" ? "Назначить резервным" : "Make backup");
    assert.equal(await ev("document.querySelectorAll('#channels .assign-role').length"), 4);
    assert.ok(await ev("document.querySelector('#other-routes .assign-role').disabled"));
    // Overview changes the saved pair, even with a password manager fill,
    // a VPS form, an MTU draft and a new standby in unrelated editors.
    const writesBefore = writes.length, priorityBefore = priorityPosts.length;
    await ev(`
      window.confirm=()=>{throw Error("Overview never prompts")};
      el("chain-panel").open=true;
      sources.main.link.value="unfinished VLESS edit";
      el("backup-editor").querySelector(".vps-mode").click();
      sources.backup.fields.host.value="draft.example.org";
      el("mtu_main").value=1357;
      el("mtu_main").dispatchEvent(new Event("input",{bubbles:true}));
    `);
    await wait(()=>ev("!!chainView && !chainBusy && el('chain-profile').value==='primary'"), "standby form");
    await ev("el('chain-link').value='unfinished standby';el('chain-mtu').value=1391");
    const drafts = () => ev(`[sources.main.link.value,sources.backup.isVps(),sources.backup.fields.host.value,
       el('mtu_main').value,tuningDirty.has('mtu_main'),el('chain-link').value,el('chain-mtu').value]`);
    const original = ["unfinished VLESS edit",true,"draft.example.org","1357",true,"unfinished standby","1391"];
    assert.deepEqual(await drafts(),original);
    rejectAssignment=true;
    try {
      await click(assign);
      await wait(()=>ev("!busy && overviewSeen && el('primary-choice').textContent.includes('Fixture refused stale role')"),"failed promotion");
      assert.deepEqual(assignmentsPosted.splice(0),[{id:"primary",rail:"wgclt1",current:"c".repeat(64),role:"backup",target:"main"}]);
      assert.equal(await ev("latest.main.host"),"edge-1.example.net");
      assert.deepEqual(await drafts(), original);
    } finally { rejectAssignment=false; }
    holdAssignment=true;
    try {
      await click(assign);
      await wait(()=>!!replyAssignment, "role request in flight");
      assert.ok(await ev("busy && [...document.querySelectorAll('.assign-role')].every(b=>b.disabled)"));
      await click(assign);
      assert.equal(assignmentsPosted.length,1);
    } finally { holdAssignment=false; replyAssignment?.(); replyAssignment=null; }
    await wait(()=>ev("latest.main.host==='edge-2.example.net' && !busy && roleByDevice(latest.active)==='main'"),"live promotion");
    assert.deepEqual(assignmentsPosted.shift(),{id:"primary",rail:"wgclt1",current:"c".repeat(64),role:"backup",target:"main"});
    assert.deepEqual(await drafts(),original);
    await click(demote);
    await wait(()=>ev("latest.main.host==='edge-1.example.net' && !busy && roleByDevice(latest.active)==='main'"),"live demotion");
    assert.deepEqual(assignmentsPosted.shift(),{id:"primary",rail:"wgclt1",current:"d".repeat(64),role:"main",target:"backup"});
    for (const target of ["main","backup"]) {
      // Promote and restore the extra standby with a populated editor.
      for (const current of ["c","d"]) {
        const toMain = target==="main" && current==="c";
        const expected = (current==="c" ? "d" : "c").repeat(64);
        const nextMain = toMain ? "vlex1" : "vlmain";
        await click("#channels [data-activate=extra1] ~ [data-assign="+target+"]");
        await wait(()=>ev("!busy && overviewSeen && latest.channel_catalog.primary.current==="+JSON.stringify(expected)+
          " && chainView.profiles.primary.current===latest.channel_catalog.primary.current"),"extra "+target);
        assert.equal(await ev("latest.active"),nextMain);
        assert.deepEqual(assignmentsPosted.splice(0),[{id:"primary",rail:"wgclt1",current:current.repeat(64),role:"extra1",target}]);
        assert.deepEqual(await drafts(),original);
      }
    }
    const chooser="#primary-choice .role-pair";
    assert.equal(await field(chooser+" summary", "textContent"),lang==="ru" ? "Поменять два канала" : "Swap two channels");
    await click(chooser+" summary");
    const selection = () => ev("[...document.querySelectorAll('#primary-choice .role-pair select')].map(e=>e.value)");
    assert.deepEqual(await selection(), ["backup","extra1"]);
    await ev("refresh()");
    assert.ok(await field(chooser,"open"));
    primaryCatalog.current="f".repeat(64);
    await ev("refresh()");
    assert.equal(await field(chooser,"open"),false);
    assert.ok(await ev("el('primary-choice').querySelector('[role=alert]').dataset.ok==='false'"));
    primaryCatalog.current="c".repeat(64);
    primaryCatalog.channels.extra2 = {host:"edge-7.example.net",port:443,id:"7".repeat(32)};
    assignmentDemo.extra2 = {...primaryCatalog.channels.extra2,ms:90,mtu:1400,ok:true};
    await ev("refresh()");
    const chooseFirst = async value => ev("(()=>{ const first=document.querySelector('#primary-choice .role-pair select');first.value="+
      JSON.stringify(value)+";first.dispatchEvent(new Event('change')); })()");
    for (const previous of ["c","d"]) {
      await click(chooser+" summary");
      await chooseFirst("extra1");
      assert.deepEqual(await selection(), ["extra1","backup"]);
      await ev("(()=>{const second=document.querySelectorAll('#primary-choice .role-pair select')[1];second.value='extra2';second.onchange()})()");
      assert.deepEqual(await selection(), ["extra1","extra2"]);
      await click(chooser+" button");
      await wait(()=>ev("!busy && overviewSeen && latest.channel_catalog.primary.current[0]!=="+JSON.stringify(previous)), "standby reorder");
      assert.deepEqual(assignmentsPosted.splice(0),[{id:"primary",rail:"wgclt1",current:previous.repeat(64),role:"extra1",target:"extra2"}]);
      assert.deepEqual(await drafts(),original);
      assert.equal(await ev("latest.active"),"vlmain");
    }
    primaryCatalog.same_ip=true;
    await ev("refresh()");
    await chooseFirst("extra2");
    assert.deepEqual(await selection(), ["extra2","extra1"]);
    assert.equal(await ev("document.querySelectorAll('#primary-choice .role-pair select')[1].length"),1);
    primaryCatalog.same_ip=false;
    primaryCatalog.channels.extra2.reserved=true;
    await ev("refresh()");
    assert.ok(await ev("![...document.querySelectorAll('#primary-choice .role-pair option')].some(o=>o.value==='extra2')"));
    delete primaryCatalog.channels.extra2;
    delete assignmentDemo.extra2;
    await ev("refresh()");
    profiles["1"].kill_switch=true;
    try {
      await ev("loadProfiles()");
      await ev("refresh()");
      const secondary = "#other-routes [data-activate=backup] + [data-assign=main]";
      await wait(()=>ev("!document.querySelector("+JSON.stringify(secondary)+").disabled"),"secondary route proof");
      await ev(`
        el("profile-main").value="unfinished edit";
        el("profile-latency").value=523;
        el("profile-latency").dispatchEvent(new Event("input",{bubbles:true}));
      `);
      await click(secondary);
      await wait(()=>ev("!busy && latest.channel_catalog['1'].current.startsWith('e')"),"secondary promotion");
      assert.deepEqual(assignmentsPosted.shift(),{id:"1",rail:"wgclt2",current:"b".repeat(64),role:"backup",target:"main"});
      assert.ok(await ev("document.querySelector('#other-routes [data-role=main]').textContent.includes('edge-2.example.net')"));
      assert.equal(await ev("latest.main.host"),"edge-1.example.net");
      assert.deepEqual(await ev("[el('profile-main').value,el('profile-latency').value]"),["unfinished edit","523"]);
      assert.deepEqual(await drafts(),original);
      assert.equal(writes.length,writesBefore);
      assert.equal(priorityPosts.length,priorityBefore);
      assert.deepEqual(assignmentsPosted,[]);
    } finally { profiles["1"].kill_switch=false; }
    await ev("delete window.confirm;resetEditors();resetChain();tuningDirty.clear();showProfileSelection();buttons()");
    await click(chooser+" summary");
    for (const width of [320,375,720,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && [...document.querySelectorAll('.assign-role,.exchange-pair')].every(b=>b.scrollWidth<=b.clientWidth)"),"roles "+width);
    }
    await ev("selectPage('routing',{push:true});el('domain-policy').open=true;el('route-options').open=true");
    await loaded("routing");
    const choose = async value => ev("el('exit-target').value="+JSON.stringify(value)+";el('exit-target').dispatchEvent(new Event('change'))");
    const type = (id,text) => ev("el("+JSON.stringify(id)+").value="+JSON.stringify(text)+";el("+JSON.stringify(id)+").dispatchEvent(new Event('input',{bubbles:true}))");
    const pin = "vless:primary:wgclt1:" + standby.id;
    for (const bad of ["https://bad.example/path","127.0.0.1","*.example.org","bad_domain.test"]) {
      await type("exit-values",bad);
      await click("#exit-assign");
      assert.ok(await ev("!exitEditor.value().length && el('exit-result').dataset.ok==='false'"));
    }
    await type("exit-values","video.example.net\nchat.example.net");
    await choose(pin);
    await click("#exit-assign");
    assert.equal(await ev("exitEditor.value().length"),2);
    for(const value of ["video.example.net","chat.example.net"]) saved.push({kind:"domain",value,target:pin});
    await click("[data-kind=country]");
    await type("exit-search","Germany");
    await click("#exit-items input[value=de]");
    await choose("channel:1:wgclt2");
    await click("#exit-assign");
    saved.push({kind:"country",value:"de",target:"channel:1:wgclt2"});
    await click("[data-kind=list]");
    await click("#exit-items input");
    await click("#exit-wan");
    saved.push({kind:"list",value:"https://example.net/list",target:"wan"});
    await ev("refresh()");
    assert.deepEqual(await ev("rtValue().assignments"),saved);
    assert.ok(await ev("rtDirty && !el('exit-save').disabled && rtTag==='\\\"example\\\"'"));
    for (const width of [320,375,540,720,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && el('exit-editor').scrollWidth<=el('exit-editor').clientWidth"),"assignment editor "+width);
    }
    await ev("window.confirm=()=>true");
    await click("#exit-save");
    await wait(()=>ev("!busy && !rtDirty && rtSaved?.assignments?.length===4"),"saved exits");
    assert.deepEqual(assignmentsPosted.shift().assignments,saved);
    await click("#open-vpn-exits");
    await wait(()=>ev("el('exit-ingress').options.length===5 && !el('exit-scan').disabled"), "VPN discovery");
    const via = async dev => ev("el('exit-ingress').value="+JSON.stringify(dev)+";el('exit-ingress').dispatchEvent(new Event('change'))");
    await via("wgsts1000");
    assert.ok(await ev("el('exit-items').children.length===2 && el('exit-items').textContent.includes('Site-to-Site')"));
    assert.ok(await ev("el('exit-scan-status').textContent.endsWith(' · 2') && el('exit-add').hidden"));
    await click("#exit-select");
    await via("vti64");
    assert.ok(await ev("el('exit-assign').disabled && el('exit-items').children.length===1"));
    await click("#exit-items input");
    await choose(pin);
    await click("#exit-assign");
    saved.push({kind:"vpn",value:"10.80.1.0/24@vti64",target:pin});
    await via("wgsts1000");
    await click("#exit-select");
    await choose("channel:1:wgclt2");
    await click("#exit-assign");
    for (const net of ["10.80.2.0/24","10.80.3.0/24"])
      saved.push({kind:"vpn",value:net+"@wgsts1000",target:"channel:1:wgclt2"});
    await click("#exit-manual");
    assert.ok(await ev("!el('exit-add').hidden && document.activeElement===el('exit-values')"));
    for (const invalid of ["0.0.0.0/0","10.10.1.99@vti64","10.0.3.500","10.0.0.7/33","127.0.0.1@wgclt1"]) {
      await type("exit-values",invalid);
      await click("#exit-assign");
      assert.ok(await ev("el('exit-result').dataset.ok==='false' && exitEditor.value().length===7"));
    }
    await via("");
    await type("exit-values","10.80.2.4");
    await click("#exit-wan");
    saved.push({kind:"vpn",value:"10.80.2.4/32@wgsts1000",target:"wan"});
    assert.ok(await ev("!el('exit-vpn-warning').hidden && !el('exit-vpn-rules').hidden"));
    await via("wgsts1000");
    assert.deepEqual(await ev("[...el('exit-items').querySelectorAll('input')].map(e=>e.value)"),
      ["10.80.2.0/24@wgsts1000","10.80.2.4/32@wgsts1000","10.80.3.0/24@wgsts1000"]);
    await via("");
    await type("exit-values","10.81.0.1/24");
    await choose("role:1:wgclt2:backup");
    await click("#exit-assign");
    saved.push({kind:"vpn",value:"10.81.0.0/24",target:"role:1:wgclt2:backup"});
    await ev("refresh()");
    assert.deepEqual(await ev("rtValue().assignments"),saved);
    for (const width of [320,375,600,720,1280]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && el('exit-editor').scrollWidth<=el('exit-editor').clientWidth && el('exit-vpn').scrollWidth<=el('exit-vpn').clientWidth"),"Site-to-site width "+width);
    }
    await click("#exit-save");
    await wait(()=>ev("!busy && !rtDirty && rtSaved?.assignments?.length===9"),"saved VPN exits");
    assert.deepEqual(assignmentsPosted.shift().assignments,saved);
    assignmentDemo.routing_status = {ready:true,exits:{rows:saved.map((row,i)=>i===4 ?
      {state:"ready",device:"vlbackup",ingress:"vti64"} : i===5 ? {state:"blocked"} : {state:"missing"})}};
    await ev("refresh()");
    assert.ok(await ev("el('exit-routes').innerText.includes('vti64 → vlbackup')"));
    assert.ok(await ev("el('exit-routes').children[1].querySelector('small').dataset.ok==='false'"));
    await click("#exit-routes .exit-row:nth-child(1) .exit-pick");
    assert.equal(await ev("el('exit-target').value"),pin);
    await click("#exit-unset");
    for (let i=0;i<4;i++) await click("#exit-routes .exit-row:nth-child(1) button:last-child");
    assert.deepEqual(await ev("rtValue().assignments"),saved.slice(0,4));
    await click("#exit-save");
    await wait(()=>ev("!busy && !rtDirty && rtSaved?.assignments?.length===4"),"removed VPN exits");
    assert.deepEqual(assignmentsPosted.shift().assignments,saved.slice(0,4));
    delete assignmentDemo.routing_status;
    await click("[data-kind=domain]");
    await click("#exit-routes .exit-pick");
    await click("#exit-unset");
    assert.equal(await ev("rtValue().assignments.length"),3);
    await type("rt-mode","geoip");
    await ev("countryInputs.get('fr').click()");
    await click("#rt-country-exit");
    assert.ok(await ev("document.querySelector('#exit-items input[value=fr]').checked && document.activeElement===el('exit-target')"));
    await choose("role:primary:wgclt1:main");
    await click("#exit-assign");
    assert.deepEqual(await ev("rtValue().assignments.at(-1)"),{kind:"country",value:"fr",target:"role:primary:wgclt1:main"});
    await type("rt-mode","blocked");
    await click("#rt-list-exit");
    assert.ok(await ev("el('exit-items').querySelector('input').checked"));
    await click("#exit-unset");
    assert.ok(await ev("!rtValue().assignments.some(row=>row.kind==='list')"));
    for (const mode of ["direct","tunnel"]) {
      await type("rt-"+mode+"_domains",mode+".example.org");
      await click("#rt-"+mode+"-exit");
      await click("#exit-wan");
      assert.deepEqual(await ev("rtValue().assignments.at(-1)"),{kind:"domain",value:mode+".example.org",target:"wan"});
    }
    await ev("delete window.confirm");
    assignmentDemo.noVpns=true;
    await visit((lang==="ru"?"/":"/en")+"#/routing/vpn","routing");
    await wait(()=>ev("!el('exit-vpn').hidden && !el('exit-scan').disabled && el('exit-scan-status').textContent.includes('10.42.0.0/24@vti64')"), "VPN deep link");
    assert.ok(await ev("!el('exit-add').hidden && el('exit-ingress').options.length===1"));
    await type("exit-values","10.55.6.1@vti90");
    await choose(pin);
    await click("#exit-assign");
    assert.deepEqual(await ev("rtValue().assignments.at(-1)"),{kind:"vpn",value:"10.55.6.1/32@vti90",target:pin});
    await type("exit-values","10.80.1.0/24");
    await click("#exit-assign");
    delete assignmentDemo.noVpns;
    await click("#exit-scan");
    await wait(()=>ev("el('exit-ingress').options.length===5 && !el('exit-scan').disabled"), "VPN rescan");
    assert.ok(await ev("rtDirty && rtValue().assignments.length===6 && el('exit-routes').children.length===2"));
    assert.deepEqual(await ev("[...el('exit-items').querySelectorAll('input')].filter(e=>e.value.startsWith('10.80.1.0/')).map(e=>e.value)"),["10.80.1.0/24"]);
    await via("vti64");
    await click("#exit-select");
    await click("#exit-wan");
    assert.deepEqual(await ev("rtValue().assignments.filter(r=>r.kind==='vpn' && r.value.startsWith('10.80.1.0/'))"),
                     [{kind:"vpn",value:"10.80.1.0/24@vti64",target:"wan"}]);
  }
  async function checkFlush(lang,type) {
    const before=flushCount;
    const label=lang==="ru"?"Очистить кэш DNS":"Clear DNS cache";
    assert.deepEqual(await ev("[el('rd-flush').textContent,el('dns-flush').textContent]"),[label,label]);
    assert.ok(await ev("el('rd-flush').nextElementSibling===el('rd-add') && el('dns-flush').nextElementSibling===el('dns-apply')"));
    await ev("window.confirm=msg=>{window.flushQuestion=msg;return false}");
    await click("#rd-flush");
    assert.ok(await ev("window.flushQuestion.includes('DNS') && !busy && !el('rd-flush-result').textContent"));
    assert.equal(flushCount,before);
    await ev("window.confirm=()=>true");
    await click("#rd-flush");
    await wait(()=>Boolean(finishFlush),"cache clear submitted");
    assert.ok(await ev("busy && el('rd-flush').disabled && el('dns-flush').disabled && el('rd-flush-result').textContent.includes('DNS')"));
    await ev("el('rd-flush').click(); el('dns-flush').click()");
    finishFlush(200,{signalled:true});
    await wait(()=>ev("!busy && el('rd-flush-result').dataset.ok==='true' && !el('rd-flush').disabled"),"cache clear acknowledgement");
    assert.ok(await ev("rtDirty && el('rt-direct_domains').value==='changed.example.org'"));
    assert.equal(flushCount,before+1);
    for (const width of [320,375,720,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && el('rd-flush').checkVisibility() && el('rd-flush-result').scrollWidth<=el('rd-rules').clientWidth"),"routing cache button "+width);
    }
    await ev("selectPage('dns',{push:true})");
    await loaded("dns");
    await type("dns-primary","192.0.2.90");
    assert.ok(await ev("dnsDirty && !el('dns-flush').disabled"));
    await click("#dns-flush");
    await wait(()=>Boolean(finishFlush),"DNS page sends same action");
    finishFlush(503,{error:"test offline"});
    await wait(()=>ev("!busy && el('dns-flush-result').dataset.ok==='false'"),"cache failure reported");
    assert.ok(await ev("el('dns-flush-result').textContent==='test offline' && dnsDirty && el('dns-primary').value==='192.0.2.90' && !el('dns-flush').disabled && rtDirty"));
    assert.equal(flushCount,before+2);
    assert.deepEqual(assignmentsPosted,[]);
    for (const width of [320,375,720,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && el('dns-flush').checkVisibility() && el('dns-flush').parentElement.scrollWidth<=el('dns-config').clientWidth"),"DNS cache button "+width);
    }
    console.log("PASS cache clear "+lang+" · both buttons, cancel, busy, success, failure, drafts and widths");
  }
  async function checkRouteUI(path,lang) {
    const make = (type,id)=>({host:"edge-"+id+".example.org",port:443,id:String(id).repeat(32),type,ok:true,ms:190,mtu:1400});
    const main=make("Hysteria 2",1), backup=make("AmneziaWG",2);
    const routing={mode:"all",countries:"",list_path:"auto",list_urls:"https://example.net/list",
      geoip_cn:true,geourl_cn:false,router_pbr:"off",native_scope:"auto",extra_mode:"all",
      direct_domains:"",tunnel_domains:"",direct_subnets:"",tunnel_subnets:"",tunnel_clients:"",devices:"",extra_subnets:""};
    assignmentDemo={main,backup,active:"vlbackup",tun_devices:{main:"vlbackup",backup:"vlmain"},routing,
      dns:{router:false,intercept:false,intercept_target:"proxy",mode:"doh"},
      channel_catalog:{primary:{rail:"wgclt1",shared:false,current:"a".repeat(64),channels:{main,backup}}}};
    try {
      await viewport(1250);
      await visit(path,"overview");
      await wait(()=>ev("el('path-mode').textContent==='Hysteria 2'"),"actual path protocol");
      await ev("selectPage('routing',{push:true})");
      await loaded("routing");
      const type = (id,text) => ev("(()=>{const e=el("+JSON.stringify(id)+");e.value="+JSON.stringify(text)+";e.dispatchEvent(new Event('input',{bubbles:true}))})()");
      const show = () => ev("[el('rt-active').textContent,el('rt-other').textContent,el('path-mode').textContent]");
      const role = lang==="ru" ? ["Основной","Резервный"] : ["Primary","Backup"];
      const active = name => [name+" · "+role[0],"AmneziaWG",name];
      assert.deepEqual(await show(),active("Hysteria 2"));
      assert.equal(await ev("el('route-options').open"),false);
      await checkGuidedRouting({lang,ev,type,click,viewport,wait,posted:assignmentsPosted,fixture:assignmentDemo});
      await click("#route-options > summary");
      assert.ok(await ev("!el('routing-config').innerText.replaceAll('UDR-VLESS','').includes('VLESS') && !el('page-dns').textContent.replaceAll('UDR-VLESS','').includes('VLESS')"));
      assert.ok(await ev("el('rt-apply').disabled && !rtDirty && el('exit-target').options[1].text.includes('Hysteria 2')"));
      for (const [type,label] of [["tcp","VLESS"],["ws","VLESS"],["grpc","VLESS"],["httpupgrade","VLESS"],["xhttp","VLESS"],
        ["VLESS","VLESS"],["nexus · QUIC / HTTP/3","Nexus · QUIC / HTTP/3"],["Hysteria 2","Hysteria 2"],["SOCKS5","SOCKS5"],
        ["HTTP CONNECT","HTTP CONNECT"],["HTTPS CONNECT","HTTPS CONNECT"],["WireGuard","WireGuard"],["AmneziaWG","AmneziaWG"],
        ["unknown",lang==="ru"?"Туннель":"Tunnel"]]) {
        const observed=await ev("(()=>{const old=latest;try{latest={...old,main:{...old.main,type:"+JSON.stringify(type)+"}};routingLive(latest);trafficPath();return [el('rt-active').textContent,el('rt-other').textContent,el('path-mode').textContent]}finally{latest=old;routingLive(old);trafficPath()}})()");
        assert.deepEqual(observed,active(label),type);
      }
      assert.ok(await ev("(()=>{const old=latest;try{for(const x of [{running:false,active:null},{active:null},{emergency_wan:true},{connection_group:'example'},{traffic_mode:{phase:'direct'}}]){latest={...old,...x};routingLive(latest);trafficPath();if(!el('rt-other-wrap').hidden || /VLESS|Hysteria|Amnezia/.test(el('rt-live').textContent+el('path-mode').textContent))return false}routingLive({...old,single:true});return el('rt-other-wrap').hidden}finally{latest=old;routingLive(old);trafficPath()}})()"));
      await type("rt-direct_domains","example.org\nexample.net");
      assert.ok(await ev("rtDirty && !el('rt-apply').disabled && !el('rt-domain-save').disabled && !el('rt-domain-actions').hidden && !el('rt-dns-warn').hidden"));
      assignmentDemo.active="vlmain";
      await ev("refresh()");
      await wait(()=>ev("el('path-mode').textContent==='AmneziaWG'"),"live failover with a domain draft");
      assert.deepEqual(await show(),["AmneziaWG · "+role[1],"Hysteria 2","AmneziaWG"]);
      assert.equal(await ev("el('rt-direct_domains').value"),"example.org\nexample.net");
      await ev("window.confirm=()=>false");
      await click("#rt-domain-save");
      assert.deepEqual(assignmentsPosted,[]);
      await ev("window.confirm=()=>true");
      await click("#rt-domain-save");
      await wait(()=>ev("!busy && !rtDirty && rtSaved.direct_domains==='example.org\\nexample.net'"),"direct domains persisted");
      assert.deepEqual(assignmentsPosted.splice(0),[{...routing,direct_domains:"example.org\nexample.net"}]);
      await type("exit-values","video.example.com");
      assert.ok(await ev("!rtDirty && el('rt-apply').disabled && !el('exit-draft').hidden && !el('exit-dns-warn').hidden && !el('exit-wan').disabled && el('exit-save').disabled"));
      for (const width of [320,375,720,1250]) {
        await viewport(width);
        assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && ['rt-live','exit-editor','exit-wan','rt-dns-warn'].every(id=>el(id).scrollWidth<=el(id).clientWidth)"),"mixed pair routing width "+width);
      }
      await click("#exit-wan");
      const exceptions=[{kind:"domain",value:"video.example.com",target:"wan"}];
      assert.ok(await ev("rtDirty && !el('rt-apply').disabled && !el('exit-save').disabled && !el('exit-save-row').hidden && el('exit-draft').hidden"));
      assert.deepEqual(await ev("rtValue().assignments"),exceptions);
      assert.deepEqual(assignmentsPosted,[]);
      await click("#exit-save");
      await wait(()=>ev("!busy && !rtDirty && rtSaved.assignments?.length===1"),"WAN exception persisted");
      assert.deepEqual(assignmentsPosted.splice(0),[{...routing,direct_domains:"example.org\nexample.net",assignments:exceptions}]);
      assignmentDemo.dns.intercept=true;
      await ev("refresh()");
      await wait(()=>ev("el('rt-dns-warn').hidden && el('exit-dns-warn').hidden"),"controlled DNS detected");
      assert.ok(await ev("!el('rd-alert').hidden && el('rd-alert').innerText.includes("+
        JSON.stringify(lang==="ru"?"очистите кэш DNS":"clear the DNS cache")+")"));
      assignmentDemo.dns.router=true;
      await ev("refresh()");
      assert.ok(await ev("el('rd-alert').hidden"));
      await type("rt-mode","geoip");
      await type("rt-direct_domains","changed.example.org");
      assert.ok(await ev("rtDirty && el('rt-domain-save').disabled && el('rt-apply').disabled && el('rt-save-hint').textContent===el('rt-domain-hint').textContent && el('rt-save-hint').textContent.length>10"));
      await type("rt-mode","all");
      assert.ok(await ev("!el('rt-domain-save').disabled && !el('rt-apply').disabled"));
      await checkFlush(lang,type);
      console.log("PASS routing "+lang+" · 8 protocols, failover, both exception forms, DNS warning and save guards");
    } finally {assignmentDemo=null;}
  }
  async function checkTraffic(path, lang) {
    const start = trafficPosts;
    const toggle = id => wait(() => ev("!el('" + id + "').disabled && el('" + id + "').offsetWidth"), id);
    async function review() {
      await toggle("direct-open");
      await click("#direct-open");
      await wait(() => ev("el('direct-dialog').open && !el('direct-submit').disabled"), "WAN review");
    }
    async function confirm(value) {
      await ev("el('direct-password').value=" + JSON.stringify(value));
      await click("#direct-submit");
      await wait(() => ev("!trafficRequest && !el('direct-password').value"), "traffic change");
    }
    assert.equal(await ev("el('direct-open').textContent.trim()"), lang === "ru" ? "Трафик через роутер" : "Direct via router");
    assert.ok(await ev("el('traffic-banner').hidden && el('vpn-resume').hidden"));
    await review();
    assert.equal(await ev("el('direct-rails').textContent"), "wgclt1, wgclt2, wgclt3");
    assert.ok(await ev("el('direct-wan').textContent==='eth3' && !el('direct-disabled').hidden && el('direct-disabled-rails').textContent==='wgclt3'"));
    for (const width of [320,375,720,721,1004,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && el('direct-dialog').scrollWidth<=el('direct-dialog').clientWidth"), "WAN review width " + width);
    }
    await ev("el('direct-password').value='clear me'");
    await click("#direct-cancel");
    assert.ok(await ev("!el('direct-dialog').open && !el('direct-password').value && !directPlan"));
    assert.equal(trafficPosts, start);
    await review();
    await confirm("wrong");
    assert.ok(await ev("el('direct-dialog').open && el('direct-result').textContent==='wrong password'"));
    await confirm("stale");
    assert.ok(await ev("!el('direct-dialog').open && !directPlan && el('traffic-error').textContent==='changed'"));
    await review();
    await confirm("fixture");
    assert.ok(await ev("el('dashboard').hasAttribute('data-paused') && !el('traffic-banner').hidden && el('path-card').hidden"));
    modeFixture = {phase:"direct", cloud_pending:true, count:3};
    await ev("refresh()");
    assert.ok(await ev("!el('traffic-pending').hidden && el('active').textContent.includes('WAN')"));
    await visit(path + "#/tools", "overview");
    await toggle("vpn-resume");
    assert.deepEqual(await ev("Array.from(el('page-select').options,x=>x.value)"), ["overview","routing","logs","settings"]);
    assert.ok(await ev("el('direct-open').hidden && el('path-test').hidden && el('path-flow').dataset.status==='direct'"));
    assert.ok(await ev("['channels','other-profiles','metrics'].every(id=>!el(id).offsetWidth)"));
    await click("#reboot-overview");
    assert.ok(await ev("el('reboot-dialog').open && !el('reboot-paused').hidden && el('reboot-submit').hidden"));
    await click("#reboot-cancel");
    await ev("navigate('routing')");
    assert.ok(await ev("!el('routing-wait').hidden && el('route-board').hasAttribute('data-readonly') && !el('rd-add').offsetWidth"));
    await ev("navigate('overview')");
    for (const width of [1250,721,375,320]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && el('vpn-resume').offsetWidth>0"), "direct width " + width);
    }
    await click("#vpn-resume");
    await wait(() => ev("!trafficRequest && el('vpn-resume').hidden && el('path-card').hidden"), "resuming");
    assert.equal(trafficPosts, start + 4);
    modeFixture = {phase:"failed"};
    await ev("refresh()");
    assert.ok(await ev("!el('traffic-banner').hidden && !el('dashboard').hasAttribute('data-paused')"));
    modeFixture = null;
    await viewport(1250);
    await ev("refresh()");
    await toggle("direct-open");
    assert.ok(await ev("el('traffic-banner').hidden && el('path-flow').dataset.status==='vless' && el('channels').offsetWidth"));
  }
  await call("Runtime.enable");
  async function manyTunnels(path,lang) {
    try {
      for (const assigned of [true,false]) {
        setup=!assigned;
        largeInventory(192,assigned);
        await visit(path+"#/tunnels","tunnels");
        await wait(()=>ev("document.querySelectorAll('.tn-row').length===192"),"full tunnel catalogue");
        for (const width of [320,390,600,720,1004,1280]) {
          await viewport(width);
          await ev("scrollTo(0,document.documentElement.scrollHeight/2)");
          const hit=await ev("['#direct-open','#reboot-overview',innerWidth>1000?'[data-page=routing]':'#routing-quick'].map(id=>{"+
            "const x=document.querySelector(id),r=x.getBoundingClientRect();return r.width>0&&r.top>=0&&r.bottom<=innerHeight&&"+
            "x.scrollWidth<=x.clientWidth+1&&x.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2))})");
          assert.deepEqual(hit,[true,true,true],[lang,assigned,width,"sticky controls",hit].join(" "));
          assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth"),"catalogue width "+width);
        }
        await click("#reboot-overview");
        assert.ok(await ev("el('reboot-dialog').open && !el('reboot-password').disabled && !el('reboot-password').value"));
        await click("#reboot-cancel");
        await click("#direct-open");
        await wait(()=>ev("el('direct-dialog').open"),"direct access preview from full catalogue");
        assert.equal(await ev("el('direct-unassigned').hidden"),assigned);
        await click("#direct-cancel");
        await viewport(375);
        await click("#routing-quick");
        await loaded("routing");
        assert.equal(await ev("el('routing-wait').hidden"),assigned);
        if (assigned) {
          await click("#router-traffic-jump");
          assert.ok(await ev("el('route-options').open && el('rt-router_pbr').offsetWidth && document.activeElement===el('rt-router_pbr')"));
        }
      }
      console.log("PASS persistent navigation "+lang+" · 192 tunnels before and after role assignment, 320–1280 px");
    } finally { setup=false; largeInventory(0); }
  }
  for (const [path,lang] of [["/","ru"],["/en","en"]]) {
    await manyTunnels(path,lang);
    assert.deepEqual(errors,[]);
  }
  if (process.argv.includes("--inventory")) return;
  for (const [path,lang] of [["/","ru"],["/en","en"]]) {
    await checkRouteUI(path,lang);
    assert.deepEqual(errors,[]);
  }
  if (process.argv.includes("--routing")) return;
  for (const [path,lang] of [["/","ru"],["/en","en"]]) {
    await viewport(1250);
    await visit(path + "#/connections","connections");
    await checkConnections({lang,ev,click,viewport,wait,loaded});
    await visit(path + "#/tunnels","tunnels");
    await checkTunnels({lang,ev,click,viewport,wait,loaded});
    assert.deepEqual(errors, []);
  }
  if (process.argv.includes("--connections")) return;
  for (const [path, lang] of [["/", "ru"], ["/en","en"]]) {
    displayState.names={};
    displayState.expected="a".repeat(64);
    await viewport(1250);
    assignmentDemo = {extra1:{host:"standby.example.org",port:443,mtu:1400,ms:150,ok:true},
      routing:{mode:"all", countries:"", list_path:"auto",list_urls:"https://example.net/list"},
      channel_catalog:Object.fromEntries(["primary","1"].map((id,i)=>[id,{rail:"wgclt"+(i+1),
        current:(i?"b":"c").repeat(64),shared:false,same_ip:false,channels:Object.fromEntries(
          ["main","backup","extra1"].slice(0,i?2:3).map((role,n)=>[role,
           {host:"edge-"+(n+1)+".example.net",port:443,id:String(1+n+3*i).repeat(32)}]))}]))};
    await visit(path, "overview");
    await checkAssignments(lang);
    assignmentDemo=null;
    await visit(path, "overview");
    assert.equal(await ev("document.documentElement.lang"), lang);
    await wait(() => ev("document.querySelectorAll('#other-routes [data-role]').length===2"), "other routes");
    assert.equal(await ev("document.querySelector('#other-routes').innerText.includes('wgclt3')"),false);
    assert.deepEqual(await ev("[el('primary-guard').dataset.ok,document.querySelector('#other-routes .guard').dataset.ok]"), ["true","false"]);
    assert.equal(await ev("el('primary-guard').textContent"), lang === "ru" ? "Kill Switch · проверен" : "Kill Switch · verified");
    const customLabel = lang === "ru" ? "Адреса из CLI" : "Custom CLI targets";
    assert.deepEqual(await ev(`(() => {
      showTuning({...latest,check_target:4,custom_target_count:2}, false);
      targetGroup("profile-",{custom_target_count:1});
      const read=prefix=>el(prefix+"check-target").options[4].text;
      const selected=[el("check-target").value,read(""),read("profile-")];
      showTuning(latest, false);
      targetGroup("profile-",null);
      return [...selected,read(""),read("profile-"),compatibleChecks.network_samples];
    })()`), ["4", customLabel+" · 2", customLabel+" · 1",
        "1.1.1.1 → 8.8.8.8 → 9.9.9.9", "1.1.1.1 → 8.8.8.8 → 9.9.9.9", 3]);
    await wait(() => ev("el('path-flow').dataset.status==='vless'"),"VLESS diagram");
    await checkTraffic(path, lang);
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
    for (const [source, label] of lang === "ru" ?
      [["starting","Запускается"],["queued","В очереди"]] : [["starting","Starting"],["queued","Queued"]]) {
      assert.ok(await ev(`(() => {
        const original = toolTargets, row = original["1"];
        showOtherProfiles({"1":{...row,kill_switch:true,latency_ms:{main:312,backup:null},
          quality:{backup:{source:${JSON.stringify(source)}}}}});
        const card = document.querySelector('#other-routes [data-role="backup"]');
        const ready = card.textContent.includes(${JSON.stringify(label)}) &&
          document.querySelector('#other-routes [data-activate=backup]').disabled &&
          document.documentElement.scrollWidth <= 320;
        showOtherProfiles(original);
        return ready;
      })()`));
    }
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
      for (const [source,label] of ${JSON.stringify(lang === "ru" ?
        [["starting","Запускается"],["queued","В очереди"]] : [["starting","Starting"],["queued","Queued"]])}) {
        display({...current, backup:{...current.backup,ok:false,ms:null,quality:{source}}});
        const state = channels.backup.querySelector(".state");
        if (state.textContent !== label || state.dataset.ok !== "" || !backup.disabled) return false;
        if (document.documentElement.scrollWidth > 320) return false;
      }
      display({...current, single:true});
      tuningButtons();
      if (!el("primary-priority-restart").disabled || el("primary-priority-pause").disabled) return false;
      el("primary-priority-pause").click();
      if (!el("restart-dialog").open) return false;
      el("restart-password").value="fixture";
      el("restart-cancel").click();
      if (el("restart-dialog").open || el("restart-password").value) return false;
      if (![...document.querySelectorAll('#channels .activate')].every(b=>b.hidden)) return false;
      display({...current, extra1:{...current.backup}});
      if (document.querySelector('#channels [data-activate=extra1]').disabled) return false;
      display(current);
      tuningButtons();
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
    for (const days of [7,30,1]) {
      await chooseDay("days",String(days));
      await wait(()=>ev("!el('quality-days').disabled && Number(el('quality-hour').max)==="+(days===1 ? 23 : days-1)), "selected channel period");
      assert.equal(await ev("el('quality-hour').max===el('quality-hour').value"),true);
      assert.ok(await ev("el('quality-reading').textContent.includes('956')"));
      if (days===30) {
        await ev("window.captureSave=saveFile;saveFile=(name,blob)=>window.historyCsv=[name,blob.text()]");
        await click("#quality-csv");
        await wait(()=>ev("!!window.historyCsv"),"download history CSV");
        assert.deepEqual(await ev("Promise.all(window.historyCsv)"),["udr-vless-channels-30d.csv","start_utc,until_utc,profile,role"]);
        await ev("saveFile=window.captureSave");
      }
    }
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
    await viewport(320);
    await click("#wan-panel summary");
    await wait(()=>ev("el('wan-profile').options.length===2 && !el('guard-settings').hidden"),"profile protection");
    assert.equal(await ev("el('guard-mode').value"), "strict");
    const selectGuard = (id,value)=>ev("el('"+id+"').value='"+value+"';el('"+id+"').dispatchEvent(new Event('change'))");
    await click("#guard-draft");
    assert.ok(await ev("el('guard-mode').value==='ipv6' && el('guard-apply').disabled && !el('guard-ack').checked"));
    await click("#wan-ack");
    assert.ok(await ev("el('guard-apply').disabled && !el('wan-enable').disabled"));
    await click("#guard-ack");
    await ev("el('wan-password').value='fixture'");
    await selectGuard("wan-profile","1");
    assert.ok(await ev("!el('guard-ack').checked && !el('wan-password').value && !el('guard-conflict').hidden && "+
      "el('guard-mode').options[2].disabled && el('guard-mode').options[3].disabled && !el('guard-mode').options[1].disabled"));
    await selectGuard("wan-profile","primary");
    await selectGuard("guard-mode","ipv6");
    await click("#guard-ack");
    await ev("el('wan-password').value='fixture';window.confirm=()=>false");
    await click("#guard-apply");
    assert.ok(await ev("!el('wan-password').value && !wanBusy && !el('wan-ack').checked"));
    assert.deepEqual(writes,[]);
    await ev("el('wan-password').value='fixture';window.confirm=()=>true");
    await click("#guard-apply");
    await wait(()=>ev("!wanBusy && wanRows.primary.guard.active"),"native IPv6");
    assert.ok(await ev("el('guard-status').innerText.includes('IPv6') && !wanRows.primary.allowed && document.documentElement.scrollWidth<=320"));
    assert.match(await ev("el('guard-status').innerText"),lang==="ru" ? /действует/ : /active/);
    await selectGuard("guard-mode","strict");
    assert.ok(await ev("!el('guard-apply').disabled && el('guard-warning').hidden"));
    await ev("el('wan-password').value='fixture';window.confirm=()=>{throw Error('Strict mode does not require consent')}");
    await click("#guard-apply");
    await wait(()=>ev("!wanBusy && wanRows.primary.guard.mode==='strict'"),"restore blocking");
    assert.deepEqual(writes.splice(0),["/api/forwarding-guard","/api/forwarding-guard"]);
    await ev("delete window.confirm");
    await click("#wan-panel summary");
    await viewport(1250);
    await click("[data-page=overview]");
    await loaded("overview");
    await click("[data-page=router]");
    await loaded("router");
    await click("#drift-check");
    await wait(() => ev("el('service-list').childElementCount===4"),"service inventory");
    assert.ok(await ev("el('service-list').textContent.includes('mqtt') && !el('service-action').querySelector('[value=\"pause.bot\"]')"));
    assert.ok(await ev("el('drift-status').textContent.includes('UniFi OS 6.1.7 · Network 11.1.61-1')"));
    assert.ok(await ev("firmwareSummary({phase:'retry',problem:'selftest',confirmed:{os:'6.1.7'}," +
                       "observed:{os:'6.1.9'}}).includes('6.1.7 → 6.1.9')"));
    assert.ok(await ev("el('service-apply').disabled && el('service-password').disabled"));
    assert.ok(await ev("el('drift-status').textContent.includes('PBR')"));
    assert.ok(await ev("!el('boot-advice').hidden && el('boot-readiness').dataset.ready==='false' && el('boot-readiness').textContent.includes('SSH')"));
    assert.equal(await field("#boot-host","value"),"192.168.10.1");
    assert.equal(await field("#boot-port","value"),"22");
    await ev("window.captureSave=saveFile;saveFile=(name,blob)=>window.bootTxt=[name,blob.type,blob.text()]");
    await click("#boot-save");
    const [guide,type,txt] = await ev("Promise.all(window.bootTxt)");
    assert.equal(guide,"udr-vless-recovery.txt");
    assert.equal(type,"text/plain;charset=utf-8");
    assert.ok(txt.includes(lang==="ru" ? "проверьте доступ по SSH" : "check SSH access"));
    assert.ok(!/UNTRUSTED|vless:\/\/|https?:\/\/|127\.0\.0\.1|BEGIN .* KEY|[<>&]/i.test(txt));
    const steps = ["boot status","drift","boot recover","boot status","drift","selftest --full --explain"];
    const commands = (ip,port) => steps.map(step =>
      "ssh -o StrictHostKeyChecking=yes -p " + port + " root@" + ip + " /data/udr-vless/udr-vless " + step);
    assert.deepEqual(txt.split("\r\n").filter(l=>l.startsWith("ssh ")),commands("192.168.10.1",22));
    const badHosts = ["localhost","127.0.0.1","100.64.0.1","8.8.8.8","172.15.0.1","172.32.0.1","10.0.01.1",
                      "192.168.0.256","10.0.0.1;id","10.0.0.1\n","10.0.0.1 -oX","10.0.0.1:22","::1",{}];
    assert.ok(await ev(JSON.stringify(badHosts)+".every(ip=>!bootNote(ip,'22'))"));
    assert.ok(await ev("['','0','022','0x16','1e3','1.2','22;id','22\\n','65536',22].every(p=>!bootNote('10.0.0.1',p))"));
    assert.ok(await ev("['172.16.0.1','172.31.0.1','10.0.0.1'].every(ip=>bootNote(ip,'1'))"));
    await ev("delete window.bootTxt");
    driftUnavailable = true;
    await click("#drift-check");
    await wait(() => ev("el('drift-status').textContent==='offline' && !el('boot-advice').hidden"),"offline guide");
    assert.equal(await field("#boot-readiness","textContent"),lang==="ru" ? "Состояние служб неизвестно. Сохраните памятку и сначала проверьте UDR по SSH." : "Service status is unknown. Save the recovery guide and check the UDR over SSH first.");
    assert.ok(await ev("el('service-actions').hidden && el('services-view').hidden"));
    await click("#boot-save");
    assert.equal((await ev("Promise.all(window.bootTxt)"))[2],txt);
    driftUnavailable = false;
    await click("#drift-check");
    await wait(() => ev("el('service-list').childElementCount===4"),"restore service inventory");
    await ev("delete window.bootTxt;latest.panel_ipv4='127.0.0.1';bootAdvice(null)");
    assert.equal(await field("#boot-host","value"),"");
    await viewport(320);
    await click("#boot-save");
    assert.ok(await ev("!window.bootTxt && el('boot-note-status').textContent.includes('65535') && document.activeElement===el('boot-host')"));
    await ev("el('boot-host').value='172.31.0.1';el('boot-port').value='65536'");
    await click("#boot-save");
    assert.ok(await ev("!window.bootTxt && document.activeElement===el('boot-port') && document.documentElement.scrollWidth<=innerWidth"));
    await ev("el('boot-port').value='65535'");
    await click("#boot-save");
    assert.deepEqual((await ev("Promise.all(window.bootTxt)"))[2].split("\r\n").filter(l=>l.startsWith("ssh ")),
      commands("172.31.0.1",65535));
    assert.equal(await field("#boot-note-status","textContent"),"");
    await ev("saveFile=window.captureSave;delete window.bootTxt");
    await viewport(1250);
    await ev("bootAdvice({hook:'enabled',udm_boot:'failed'})");
    assert.ok(await ev("el('boot-readiness').dataset.ready==='false' && el('boot-readiness').textContent.includes('udm-boot')"));
    await ev("bootAdvice({hook:'enabled',udm_boot:'enabled'})");
    assert.ok(await ev("el('boot-readiness').dataset.ready==='true'"));
    await ev("Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.copiedBoot=text}}})");
    await click("#boot-copy");
    assert.equal(await ev("window.copiedBoot"),"/data/udr-vless/udr-vless boot recover");
    await ev("delete navigator.clipboard; delete window.copiedBoot");
    await viewport(320);
    assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && el('boot-command').offsetWidth>0"));
    await viewport(1250);
    for (const action of ["baseline","dedup","resume.bot","pause.mqtt","restart.mqtt"]) {
      await ev("el('service-action').value='"+action+"';el('service-action').dispatchEvent(new Event('change'))");
      assert.ok(await ev("el('service-note').textContent && !el('service-password').disabled && el('service-apply').disabled"));
    }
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
    await ev("el('security-panel').open=true");
    await wait(()=>ev("!el('security-results').hidden"),"incoming rules");
    await ev("el('ingress-editor').open=true");
    await wait(()=>ev("!el('ingress-fields').disabled"),"WAN editor");
    assert.ok(await ev("el('ingress-off').hidden && el('ingress-geo').hidden && !el('ingress-geo_tunnels').checked"));
    await click("#ingress-suggest");
    await click("#ingress-preview");
    await wait(()=>ev("!el('ingress-confirm').hidden && el('ingress-result').textContent.includes('445')"),"WAN review");
    await ev("el('ingress-password').value='fixture';el('ingress-password').dispatchEvent(new Event('input'));window.confirm=()=>false");
    await click("#ingress-apply");
    assert.ok(await ev("!el('ingress-password').value && el('ingress-apply').disabled"));
    await ev("delete window.confirm;el('ingress-rate').value='9';el('ingress-rate').dispatchEvent(new Event('input',{bubbles:true}))");
    assert.ok(await ev("el('ingress-confirm').hidden && !ingressPlan"));
    await viewport(320);
    assert.ok(await ev("document.documentElement.scrollWidth<=320"));
    await viewport(1250);
    await ev("el('security-panel').open=false");
    await wait(()=>ev("!ingressView && !el('ingress-editor').open"),"clear WAN draft");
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
    const resolvers = await ev("el('tool-result').textContent");
    assert.ok(resolvers.includes((lang === "ru" ? "Основной DoH" : "Primary DoH") + " · HTTP/2 · 178"));
    assert.ok(resolvers.includes(lang === "ru" ? "Резервный DoH · нет поддержки HTTP/2" : "Backup DoH · HTTP/2 unavailable"));
    const exception = (lang === "ru" ? "Исключение UniFi" : "UniFi exception") + " · IPv6";
    const detail = await ev("el('tool-result').textContent");
    assert.ok(detail.includes("Kill Switch IPv4 OK · IPv6 ×") && detail.includes(exception), detail);
    const diagnosis = await ev(`(() => {
      showTool({ok:false, kind:"diagnose", result:{https_ms:112,udp_dns:true,doh:true,mtu_ok:true,mtu:1400,
        resolvers:{primary:{http2:true,ms:178},secondary:{error:"doh_unsupported"}}}});
      return el("tool-result").textContent;
    })()`);
    assert.ok(diagnosis.includes((lang === "ru" ? "Основной DoH" : "Primary DoH") + " · HTTP/2 · 178"));
    assert.ok(diagnosis.includes(lang === "ru" ? "Резервный DoH · нет поддержки HTTP/2" : "Backup DoH · HTTP/2 unavailable"));
    const guard = await ev(`(() => {
      showTool({ok:false, kind:"guard-check", result:{checks:{configuration:true}, profiles:{
        primary:{checks:{guard_ipv4:true,guard_ipv6:false},channels:{},native_mode:"ipv6"}}}});
      return el("tool-result").textContent;
    })()`);
    assert.ok(guard.includes("× Kill Switch IPv6") && guard.includes(exception), guard);
    assert.ok(await ev("probeSummary({samples:20,failed:0,loss_pct:0,fallback_stages:{tls_handshake:2}," +
      "fallbacks:2,last_fallback:true,last_total_ms:2312}).includes('TLS × 2')"));
    assert.ok(await ev("timingDetail({https_ms:null,failed_stages:['tcp_connect','http_status']," +
      "https_total_ms:2500}).includes('2500')"));
    assert.equal(await ev("timingDetail({https_ms:123})"),"");
    const switched = await ev("switchText([{time:100,from:'vlex1',to:'vlmain',from_role:'main',to_role:'backup'," +
      "reason:'unavailable',outage:{checks:3,span_ms:14000,stages:{tls_handshake:6}}}])");
    assert.ok(switched.includes("(vlex1)") && switched.includes("(vlmain)") && switched.includes("TLS × 6"), switched);
    assert.ok(switched.includes(lang === "ru" ? "Неудачных проверок подряд 3" : "Consecutive failed checks 3"), switched);
    assert.ok(switched.includes(lang === "ru" ? "длительность серии 14000" : "elapsed time 14000"), switched);
    assert.ok(await ev("!switchText([{time:100,from:'vlmain',to:'vlbackup',reason:'preferred'}]).includes('undefined')"));
    readiness = null;
    assert.deepEqual(writes.splice(0), ["/api/tools/start","/api/tools/start"]);
    await ev("el('tool-profile').value='primary';el('tool-kind').value='path-ping';toolButtons();el('tool-role').value='backup';toolButtons()");
    assert.ok(await ev("!el('tool-target-row').hidden && el('tool-method').lastElementChild.disabled"));
    await ev("el('tool-role').value='wan';toolButtons()");
    assert.ok(await ev("!el('tool-method').lastElementChild.disabled"));
    await ev("el('tool-kind').value='path-speed';toolButtons();el('tool-role').value='all';el('tool-mib').value='64';toolButtons()");
    assert.equal(await ev("el('tool-mib').value"), "16");
    await ev("el('tool-kind').value='path-ip';toolButtons();el('tool-wan').checked=true;window.confirm=()=>false");
    await click("#tool-start");
    assert.deepEqual(writes,[]);
    await ev("window.confirm=()=>true");
    await click("#tool-start");
    await wait(()=>ev("el('tool-result').textContent.includes('8.9.x.x')"), "WAN plus VLESS comparison");
    assert.ok(await ev("!el('tool-wan').checked && el('tool-result').textContent.includes('1.2.x.x')"));
    readiness=null;
    assert.deepEqual(writes.splice(0), ["/api/tools/start"]);
    await ev("el('tool-kind').value='translate-compare';toolButtons();el('tool-role').value='backup';toolButtons()");
    assert.ok(await ev("!el('tool-other-row').hidden && !el('tool-other').disabled && !el('tool-other').querySelector('[value=backup],[value=wan],[value=all]')"));
    await ev("el('tool-role').value='main';toolButtons();el('tool-other').value='backup';toolButtons()");
    assert.ok(await ev("el('tool-hint').textContent.includes('translate.google.com') && el('tool-wan-row').hidden && !el('tool-start').disabled"));
    await click("#tool-start");
    await wait(()=>ev("el('tool-result').textContent.includes('= 153')"), "paired Translate result");
    const pageResult=await ev("el('tool-result').textContent");
    assert.ok(pageResult.includes("HTTP 302") && pageResult.includes("1166.5") && pageResult.includes("1027"));
    assert.ok(pageResult.includes(lang==="ru"?"Успешных пар 3 из 4":"Successful pairs 3 of 4"));
    assert.ok(pageResult.includes(lang==="ru"?"Повторите сравнение.":"Repeat the comparison."));
    const faster=lang==="ru"?"В этой серии быстрее":"Faster in this run";
    assert.ok(!pageResult.includes(faster));
    for (const [delta,winner] of [[121,"backup"],[-33,"main"],[0,null]]) {
      const shown=await ev(`(()=>{
        const role={received:4,median:{first_byte_ms:700,total_ms:1150},samples:Array(4).fill({ok:true,total_ms:1150})};
        showTool({ok:true,kind:"translate-compare",profile:"primary",role:"main",result:{
          ok:true,target:"translate.google.com",profile:"primary",role:"main",other:"backup",rounds:4,pairs:4,dns_ms:88,
          first_minus_second:{total_ms:${delta}},results:{main:role,backup:role}}});
        return el("tool-result").textContent;
      })()`);
      if (winner) assert.ok(shown.includes(faster+" · "+await ev("channelName('primary','"+winner+"')")+" · "+Math.abs(delta)));
      else assert.ok(shown.includes(lang==="ru"?"равна нулю":"difference is zero") && !shown.includes(faster));
    }
    await ev("el('tool-kind').value='translate';toolButtons()");
    assert.ok(await ev("el('tool-other-row').hidden && el('tool-other').disabled"));
    readiness=null;
    assert.deepEqual(writes.splice(0), ["/api/tools/start"]);
    await click("#domain-routes");
    await loaded("routing");
    assert.equal(await ev("el('domain-policy').open"), true);
    await ev("el('route-options').open=true");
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
    assert.equal(names.length, 10);
    assert.deepEqual(await ev("[duration(0),duration(60),duration(121)]"),
      lang === "en" ? ["0 min", "1 h", "2 h 1 min"] : ["0 мин", "1 ч", "2 ч 1 мин"]);
    for (const width of [320,375,721,1004,1280]) {
      await viewport(width);
      assert.ok(await ev(`(() => {
        const version=el("brand-version"), title=document.querySelector(".brand span");
        const rect=version.getBoundingClientRect(), text=title.getBoundingClientRect();
        return version.textContent==="1.6.0-rc.123" && rect.width>0 && rect.right<=innerWidth &&
          rect.bottom<=document.querySelector("header").getBoundingClientRect().bottom &&
          parseFloat(getComputedStyle(version).fontSize)<parseFloat(getComputedStyle(title).fontSize) &&
          (innerWidth>470 ? rect.left>=text.right : rect.top>=text.bottom);
      })()`), lang+"/version/"+width);
      for (const name of names) {
        if (width > 1000) await click("[data-page=" + name + "]");
        else await ev("el('page-select').value=" + JSON.stringify(name) +
                      ";el('page-select').dispatchEvent(new Event('change'))");
        await loaded(name);
        assert.equal(await ev("document.querySelectorAll('.page:not([hidden])').length"), 1);
        assert.ok(await ev("['direct-open','reboot-overview'].every(id=>el(id).offsetWidth && el(id).clientWidth>=el(id).scrollWidth)"), [lang,width,name,"router actions"].join(" "));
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
    updateFixture.job=null;
    await ev("el('update-panel').open=true");
    await wait(()=>ev("!updateBusy && updateState?.current"),"app update state");
    await wait(()=>ev("el('version-items').querySelectorAll('dd').length===11"), "system component versions");
    assert.ok(await ev("el('version-items').textContent.includes('3.13.4')"));
    await ev("window.captureSave=saveFile;saveFile=(name,blob)=>window.updateTxt=[name,blob.text()]");
    await click("#update-log");
    await wait(()=>ev("!!window.updateTxt"),"download update log");
    assert.deepEqual(await ev("Promise.all(window.updateTxt)"),["udr-vless-update.txt","UDR-VLESS UTC\n"]);
    await ev("saveFile=window.captureSave");
    await ev("el('update-select').value='branch';el('update-select').onchange()");
    assert.ok(await ev("!el('update-branch-box').hidden && el('update-check').disabled"));
    await ev("el('update-branch').value='feat/test';el('update-branch').oninput()");
    await click("#update-check");
    await wait(()=>ev("!updateBusy && !el('update-verify').disabled && el('update-kit').textContent.includes('c'.repeat(40))"), "branch CI commit");
    assert.ok(await ev("!el('update-notes').hidden && el('update-kit').textContent.includes('refs/heads/feat/test')" +
      " && el('update-notes-text').textContent==='<i>Notes</i>\\n'+'b'.repeat(128) && !el('update-notes-text').childElementCount"));
    await click("#update-notes summary");
    await checkWrappedText("update-notes-text");
    await click("#update-notes summary");
    await click("#update-verify");
    await wait(()=>ev("!updateBusy && !el('update-apply').disabled"),"branch verification");
    await ev("el('update-password').value='fixture';el('update-branch').value='feat/new';el('update-branch').oninput()");
    assert.ok(await ev("el('update-verify').disabled && el('update-apply').disabled && !el('update-password').value"));
    assert.ok(await ev("el('update-notes').hidden && !el('update-notes-text').textContent"));
    await ev("el('update-panel').open=false");
    await ev("el('transfer-panel').open=true;el('transfer-target').value='settings';el('transfer-target').onchange()");
    await wait(()=>ev("!occupied() && !el('transfer-format-label').hidden"),"settings file type");
    assert.ok(await ev("el('transfer-format').value==='sealed' && el('transfer-pass').required"));
    await ev("el('transfer-format').value='json';el('transfer-format').onchange();el('transfer-admin').value='fixture';" +
      "saveFile=(name,blob)=>window.jsonSave=[name,blob.type,blob.text()]");
    assert.ok(await ev("!el('transfer-json').hidden && el('transfer-pass').disabled && el('transfer-repeat').disabled"));
    await click("#transfer-submit");
    await wait(()=>ev("!busy && !!window.jsonSave"),"JSON export");
    const [jsonName,jsonType,jsonData]=await ev("Promise.all(window.jsonSave)");
    assert.match(jsonName,/^udr-vless-settings-.*\.json$/);
    assert.equal(jsonType,"application/json");
    assert.equal(JSON.parse(jsonData).quality.recover,321);
    await ev("saveFile=window.captureSave;el('transfer-action').value='preview';el('transfer-action').onchange()");
    assert.ok(await ev("el('transfer-source').accept==='.json' && el('transfer-admin').disabled && !el('transfer-admin').value"));
    await ev("(()=>{const dt=new DataTransfer();dt.items.add(new File([JSON.stringify({format:'udr-amnezia-settings'," +
      "settings:{RECOVER_SEC:'330',LIST_URLS:'https://example.org/private'},labels:{awgmain:'Demo'}})],'old.json'));" +
      "el('transfer-source').files=dt.files;})()");
    await click("#transfer-submit");
    await wait(()=>ev("!busy && el('transfer-result').textContent.includes('awgmain → main')"),"JSON label mapping");
    assert.ok(await ev("el('transfer-result').textContent.includes('LIST_URLS') && !el('transfer-result').textContent.includes('private')"));
    assert.ok(await ev("!el('transfer-sources').checked && el('transfer-result').textContent.includes('IPv4 + IPv6')"));
    await click("#transfer-sources");
    await click("#transfer-submit");
    await wait(()=>ev("!busy && el('transfer-result').textContent.includes('awgmain → main')"),"explicit source import");
    assert.ok(await ev("!el('transfer-sources').checked && !el('transfer-result').textContent.includes('LIST_URLS') && !el('transfer-result').textContent.includes('private')"));
    await viewport(320);
    assert.ok(await ev("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), lang + "/json");
    await viewport(1280);
    await ev("el('transfer-target').value='primary';el('transfer-target').onchange()");
    assert.ok(await ev("el('transfer-format').value==='sealed' && el('transfer-format').disabled && el('transfer-pass').required" +
      " && !el('transfer-source').files.length && el('transfer-source').accept==='.udrvless'"));
    await ev("el('transfer-panel').open=false");
    await ev("el('notify-panel').open=true");
    await wait(()=>ev("!notificationBusy && el('notify-scope').options.length===3"),"notification targets");
    assert.ok(await ev("el('notify-at').value==='09:45' && el('notify-clock').value==='router' && el('notify-daily').checked"));
    await ev("el('notify-kind').value='webhook';el('notify-kind').onchange();el('notify-wan').checked=true;" +
      "el('notify-lan').value='192.168.10.8';el('notify-lan').oninput()");
    assert.ok(await ev("!el('notify-lan-label').hidden && el('notify-wan').disabled && !el('notify-wan').checked"));
    assert.ok(await ev("!el('notify-spki-label').hidden && !el('notify-http-label').hidden && !el('notify-http').checked"));
    await ev("el('notify-spki').value='fixture';el('notify-value').value='secret';el('notify-http').click()");
    assert.ok(await ev("el('notify-spki-label').hidden && !el('notify-spki').value && !el('notify-value').value && el('notify-value').disabled"));
    await ev("el('notify-lan').value='192.168.10.9';el('notify-lan').oninput()");
    assert.ok(await ev("!el('notify-http').checked && !el('notify-value').disabled"));
    await ev("el('notify-kind').value='telegram';el('notify-kind').onchange()");
    assert.ok(await ev("el('notify-lan-label').hidden && !el('notify-wan').disabled && !el('notify-lan').value"));
    assert.ok(await ev("el('notify-http-label').hidden && el('notify-spki-label').hidden"));
    await ev("el('notify-scope').value='2';el('notify-scope').dispatchEvent(new Event('change'));el('bot-panel').open=true");
    assert.ok(await ev("notificationPause() && el('bot-group-read').checked && !el('bot-extended').checked"));
    await ev("el('bot-admins').value='555555';el('notify-recipients').value='555555';el('notify-confirm').value='fixture';window.confirm=()=>false");
    await click("#notify-bot");
    assert.ok(await ev("!el('bot-admins').value && !el('notify-recipients').value && !el('notify-confirm').value"));
    await ev("delete window.confirm;el('notify-panel').open=false");
    await ev("el('mqtt-panel').open=true");
    await wait(()=>ev("!mqttBusy && el('mqtt-prefix').value==='home/lab'"),"MQTT Discovery");
    assert.ok(await ev("el('mqtt-interval').value==='45' && !el('mqtt-reboot').disabled && !el('mqtt-reboot').checked"));
    await click("#mqtt-reboot");
    assert.ok(await ev("!el('mqtt-reboot-label').hidden"));
    await ev("el('mqtt-confirm').value='fixture';el('mqtt-password').value='synthetic-only';window.confirm=()=>true");
    await click("#mqtt-test");
    await wait(()=>ev("!mqttBusy && !el('mqtt-password').value && !el('mqtt-confirm').value"),"MQTT test");
    await click("#mqtt-tls");
    assert.ok(await ev("!el('mqtt-reboot').checked && el('mqtt-reboot').disabled && !el('mqtt-control').checked"));
    await ev("delete window.confirm;el('mqtt-panel').open=false");
    await click("#exporter-panel summary");
    await wait(()=>ev("!busy && !el('exporter-draft').hidden"),"Prometheus draft");
    assert.ok(await ev("el('exporter-mode').value==='file' && el('exporter-http').hidden"));
    await click("#exporter-copy");
    assert.ok(await ev("el('exporter-port').value==='9121' && el('exporter-compat').checked && !el('exporter-bind').value && !el('exporter-allow').value"));
    await ev("el('exporter-bind').value='192.168.10.1';el('exporter-allow').value='192.168.10.4/32';el('exporter-password').value='fixture';exporterButtons()");
    assert.ok(await ev("el('exporter-save').disabled"));
    await click("#exporter-confirm");
    assert.ok(await ev("!el('exporter-save').disabled"));
    await ev("el('exporter-allow').dispatchEvent(new Event('input',{bubbles:true}))");
    assert.ok(await ev("!el('exporter-confirm').checked && el('exporter-save').disabled"));
    await click("#exporter-confirm");
    const written = writes.length;
    await click("#exporter-save");
    await wait(()=>ev("!busy && el('exporter-state').textContent.includes('9121/metrics')"),"Prometheus settings");
    assert.deepEqual(writes.splice(written), ["/api/exporter"]);
    assert.ok(await ev("!el('exporter-password').value && !el('exporter-confirm').checked"));
    for (const width of [320,375,721,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), lang + "/metrics/" + width);
    }
    await click("#exporter-panel summary");
    await ev("el('access-panel').open=true");
    await wait(() => ev("!accessBusy && el('account-status').textContent.includes('example')"),"account");
    assert.ok(await ev("el('access-role').lastElementChild.disabled && !el('panel-network').hidden"));
    assert.ok(await ev("el('session-total').value==='900' && el('session-posts').value==='100' && el('session-long-box').hidden"));
    await ev("el('session-lifetime').value='43200';el('session-lifetime').oninput()");
    await click("#session-save");
    assert.ok(await ev("!el('session-long-box').hidden && !el('session-long').checked"));
    assert.match(await ev("el('access-result').textContent"), lang==="ru" ? /подтверждение/ : /Confirm sessions/);
    await click("#session-long");
    await ev("el('session-lifetime').value='30';el('session-lifetime').oninput()");
    assert.ok(await ev("el('session-long-box').hidden && !el('session-long').checked"));
    await ev("el('api-token-name').value='synthetic';el('access-password').value='fixture'");
    await click("#api-token-compat");
    assert.ok(await ev("!el('api-token-extended-wrap').hidden && !el('api-token-extended').checked"));
    await click("#api-token-extended");
    await click("#api-token-compat");
    assert.ok(await ev("el('api-token-extended-wrap').hidden && !el('api-token-extended').checked"));
    await click("#api-token-compat");
    await click("#api-token-extended");
    await click("#api-token-forever");
    await click("#api-token-issue");
    assert.ok(await ev("el('api-token-days').disabled && el('access-result').textContent.includes('PERMANENT')"));
    await ev("el('api-token-ack').value='PERMANENT'");
    await click("#api-token-issue");
    await wait(()=>ev("!accessBusy && el('api-token-secret').textContent==='example-only'"), "REST token issued");
    assert.ok(await ev("!el('access-password').value && !el('api-token-ack').value && !el('api-token-days').disabled && !el('api-token-compat').checked"));
    assert.ok(await ev("el('api-token-extended-wrap').hidden && !el('api-token-extended').checked"));
    await click("#api-token-hide");
    assert.ok(await ev("!el('api-token-secret').textContent"));
    await click("#user-list button:last-of-type");
    assert.ok(await ev("el('access-name').value==='guest' && el('access-role').value==='operator'"));
    await ev("el('panel-network').open=true;window.confirm=()=>false");
    assert.ok(await ev("el('panel-source').textContent.includes('192.168.1.3') && el('panel-hosts').value==='r.home'"));
    await click("#panel-network-save");
    await ev("el('panel-network').open=false;el('password-panel').open=true");
    const edit = (id, value) => ev("el('" + id + "').value=" + JSON.stringify(value) +
      ";el('" + id + "').dispatchEvent(new Event('input',{bubbles:true}))");
    await edit("own-password","synthetic-example");
    await edit("own-repeat","synthetic-example");
    await click("#own-save");
    await ev("el('password-panel').open=false;delete window.confirm");
    await wait(()=>ev("!el('own-password').value && !el('own-repeat').value"), "erased password fields");
    assert.deepEqual(writes,[]);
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
    const comparisonsBefore = siteComparisons;
    await ev("el('domain-policy').open=true;el('rt-check-domain').value='probe.example';window.confirm=()=>false");
    await click("#rt-compare");
    assert.equal(siteComparisons, comparisonsBefore);
    await ev("window.confirm=()=>true");
    await click("#rt-compare");
    await wait(()=>ev("el('rt-check-result').textContent.includes('HTTP 302')"), "explicit HTTPS comparison");
    assert.equal(siteComparisons, comparisonsBefore + 1);
    await ev("delete window.confirm");
    await click("[data-page=dns]");
    await loaded("dns");
    const dnsReuse = await ev("el('dns-status').textContent");
    assert.ok(await ev("el('dns-doh_backoff').checked && dnsValue().doh_backoff"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "временных переходов на резервный DoH 13" : "temporary switches to backup DoH 13"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "источников на резервном DoH сейчас 4" : "sources currently using backup DoH 4"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "ответов без ожидания основного DoH 104" : "responses without waiting for primary DoH 104"));
    await click("#dns-doh_backoff");
    assert.ok(await ev("dnsDirty && !dnsValue().doh_backoff && el('doh-run').disabled"));
    await ev("dnsDirty=false;showDNS(latest);dnsButtons()");
    assert.ok(await ev("dnsValue().doh_backoff"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "обновлено записей UDP/53 9" : "UDP/53 entries refreshed 9"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "объединено запросов 12" : "coalesced lookups 12"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "ответов DoH через новый канал 4" : "DoH responses via the new tunnel 4"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "ожидали готовности канала 7" : "waited for the tunnel 7"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "получили ответ после ожидания 6" : "answered after waiting 6"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "до готовности DNS при запуске, мс 3467" : "DNS ready at startup, ms 3467"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "максимальное ожидание, мс 3150" : "longest wait, ms 3150"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "не дождались канала 1" : "tunnel wait expired 1"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "ответил запасной DNS 8" : "resolved by fallback DNS 8"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "истекло время 3" : "timed out 3"));
    for (const item of ["SERVFAIL 11", "REFUSED 12", "HTTP 429 6"]) assert.ok(dnsReuse.includes(item));
    assert.ok(dnsReuse.includes(lang === "ru" ? "неполный ответ DNS 2" : "truncated DNS response 2"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "другие ошибки HTTP 7" : "other HTTP errors 7"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "запросов по готовому TLS 101" : "requests over reused TLS 101"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "из них параллельно 37" : "including concurrent requests 37"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "свободных соединений 3" : "idle connections 3"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "ответов DoH через новое соединение 24" : "DoH responses over new connections 24"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "из них при параллельных запросах 17" : "of which concurrent 17"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "максимум одновременных запросов к одному DoH 6" : "peak concurrent requests to one DoH resolver 6"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "ответов по HTTP/2 35" : "HTTP/2 responses 35"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "повторно по HTTP/2 32" : "over reused HTTP/2 connections 32"));
    assert.ok(dnsReuse.includes(lang === "ru" ? "нет поддержки HTTP/2 2" : "HTTP/2 unavailable 2"));
    await click("#doh-run");
    await wait(() => ev("!busy && el('doh-rounds').childElementCount===2"), "both DoH resolvers");
    const headings = await ev("[...el('doh-rounds').querySelectorAll('strong')].map(e=>e.textContent)");
    assert.deepEqual(headings, [(lang === "ru" ? "Основной DoH" : "Primary DoH") + " · 9 / 9 · HTTP/1.1",
                                (lang === "ru" ? "Резервный DoH" : "Backup DoH") + " · 9 / 9 · HTTP/2"]);
    assert.equal(await ev("el('doh-rounds').querySelectorAll('.doh-grid>div').length"), 6);
    assert.ok(await ev("dohGroup('test',[{max_ms:null,samples:{A:4,AAAA:5,HTTPS:null},errors:{HTTPS:'doh_limited'},reused:1}]).textContent.includes('HTTP 429')"));
    assert.ok(await ev("el('doh-rounds').lastElementChild.textContent.includes('192') && el('doh-message').dataset.ok==='true'"));
    assert.ok(await ev("el('doh-rounds').lastElementChild.textContent.includes('3 / 3')"));
    assert.ok(await ev("el('doh-rounds').firstElementChild.textContent.includes('1 / 3')"));
    for (const width of [320,375,721,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), lang + "/doh/" + width);
    }
    const previousDohTests = dohSelected;
    dohCatalog = Object.fromEntries(["primary","1","2"].map((id,i)=>[id,{rail:"wgclt"+(i+1),
      current:String(i+1).repeat(64), shared:i===2, channels:Object.fromEntries(["main","backup"].map((role,n)=>
        [role,{host:"doh-"+(n+1)+".example.net",port:443,id:String(1+n+2*i).repeat(32)}]))}]));
    await ev("refresh()");
    assert.deepEqual(await ev("[...el('doh-channel').options].map(o=>o.value)"),
      ["","primary/main","primary/backup","1/main","1/backup","2/main","2/backup"]);
    const chooseDoh = value => ev("(()=>{const s=el('doh-channel');s.value=" + JSON.stringify(value) +
      ";for (const k of ['input','change']) s.dispatchEvent(new Event(k,{bubbles:true}));})()");
    await chooseDoh("1/backup");
    assert.ok(await ev("!dnsDirty && el('dns-apply').disabled && !el('doh-run').disabled && !el('doh-rounds').childElementCount"));
    await click("#doh-run");
    await wait(() => ev("!busy && el('doh-rounds').childElementCount===2 && el('doh-message').innerText.includes('vlr1b')"), "alternate DoH path");
    assert.equal(dohSelected, previousDohTests + 1);
    await ev("refresh()");
    assert.ok(await ev("el('doh-channel').value==='1/backup' && el('doh-message').innerText.includes('vlmain') && !dnsDirty"));
    assert.ok((await ev("el('doh-message').innerText")).includes(lang==="ru" ? "Тест доступности" : "Connectivity test"));
    for (const width of [320,375,721,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), lang + "/doh-channel/" + width);
    }
    dohCatalog["1"].current = "e".repeat(64);
    await ev("refresh()");
    assert.ok(await ev("!el('doh-rounds').childElementCount && el('doh-channel').value==='1/backup'"));
    delete dohCatalog["1"];
    await ev("refresh()");
    assert.ok(await ev("el('doh-run').disabled && el('doh-channel').value==='missing'"));
    await chooseDoh("");
    dohCatalog = null;
    await ev("refresh()");
    assert.ok(await ev("el('doh-channel').disabled && !el('doh-run').disabled"));
    const pending = await ev("showDNS({...latest, dns:{}, dns_status:{...latest.dns_status,udp_refresh_incomplete:true}});[el('dns-status').dataset.ok,el('dns-status').textContent]");
    assert.equal(pending[0], "false");
    assert.ok(pending[1].includes(lang === "ru" ? "Не все прежние пути DNS" : "Some old DNS paths"));
    await ev("showDNS({...latest,kill_switch:false});dnsButtons()");
    assert.ok(await ev("el('doh-run').disabled && !el('doh-rounds').childElementCount"));
    await ev("showDNS({...latest,dns:{...latest.dns,mode:'dot'}})");
    assert.ok(await ev("el('doh-test').hidden"));
    assert.ok(await ev("el('dns-status').textContent.includes('HTTP 429 6')"));
    assert.ok(!await ev("el('dns-status').textContent.includes('DoH')"));
    await ev("showDNS(latest)");
    await click("[data-page=tunnels]");
    await loaded("tunnels");
    await click("#history-panel summary");
    await wait(()=>ev("!busy && el('history-scope').options.length===3"),"individual versions");
    await ev("el('history-list').selectedIndex=1;historyButtons()");
    assert.ok(await ev("el('history-role').options.length===3 && !el('history-export').disabled"));
    await ev("el('history-password').value='fixture';el('history-scope').value='backup';el('history-scope').onchange()");
    assert.ok(await ev("!el('history-password').value && el('history-form').hidden && el('history-restore').disabled"));
    await ev("el('history-list').selectedIndex=1;historyButtons();window.confirm=()=>false");
    assert.ok(await ev("el('history-list').selectedOptions[0].text.includes('MTU 1321') && !el('history-restore').disabled"));
    await click("#history-restore");
    assert.deepEqual(writes, []);
    await ev("window.confirm=()=>true");
    await click("#history-restore");
    await wait(()=>ev("!busy && el('history-list').selectedIndex===0 && el('history-scope').value==='backup'"),"restore one backup");
    assert.deepEqual(writes.splice(0), ["/api/history/restore"]);
    await click("#history-panel summary");
    await click("#tuning .probe-settings summary");
    await click("#checks-compat");
    assert.ok(await ev("tuningValue('network_interval')===30 && tuningValue('network_samples')===3 && tuningValue('check_target')===4 && tuningValue('recover')===600 && tuningValue('doh_check')===1 && !el('tuning-apply').disabled"));
    await edit("network-interval","5");
    assert.ok(await ev("el('tuning-apply').disabled"));
    await click("#checks-classic");
    assert.ok(await ev("el('tuning-apply').disabled && !tuningDirty.size"));
    assert.ok(await ev("probeSummary({network:{valid:true,samples:5,failed:2,loss_pct:40,median_ms:132},doh:{ok:false,ms:98,age_seconds:3}}).includes('40%')"));
    const bgDoh = await ev("probeSummary({doh:{ok:false,ms:300,age_seconds:17,resolvers:{" +
      "primary:{ms:183,http2:true},secondary:{ms:null,error:'doh_http'}}}})");
    assert.ok(bgDoh.includes(lang === "ru" ? "Основной DoH · HTTP/2 · 183" : "Primary DoH · HTTP/2 · 183"));
    assert.ok(bgDoh.includes(lang === "ru" ? "Резервный DoH · ошибка HTTP" : "Backup DoH · HTTP error"));
    assert.ok(bgDoh.includes("17") && !bgDoh.includes("300") && !bgDoh.includes("null"));
    for (const width of [320,750,1250]) {
      await viewport(width);
      assert.ok(await ev("document.documentElement.scrollWidth <= document.documentElement.clientWidth"), lang + "/quality/" + width);
    }
    await click("#tuning .probe-settings summary");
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
    assert.ok(await ev("el('sub-best-row').hidden && !el('sub-compat').checked"));
    await click("#sub-add summary");
    await edit("sub-name","demo");
    await edit("sub-url","https://demo.invalid:8443/example");
    await click("#sub-compat");
    await click("#sub-recovery");
    await ev("el('sub-path').value='direct-first'");
    await click("#sub-save");
    await wait(() => ev("!busy && !el('sub-add').open && el('sub-inventory').textContent.includes('v2rayN')"), "compatibility mode");
    assert.ok(await ev("!el('sub-url').value && !el('sub-compat').checked && el('sub-inventory').textContent.includes('14')"));
    assert.deepEqual(compareHistory.splice(0).map(e=>e.action),["set"]);
    Object.assign(fixtureFeeds.sources.demo,{overflow:0});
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
    assert.ok(await ev("!el('sub-best-row').hidden && el('sub-best').disabled"));
    await edit("sub-password","synthetic");
    await ev("window.confirm=()=>false");
    await click("#sub-best");
    assert.ok(await ev("el('sub-best').disabled && !el('sub-password').value"));
    assert.equal(compareHistory.length,0);
    await edit("sub-password","synthetic");
    await ev("window.confirm=msg=>msg.includes('demo') && msg.includes('edge-2.example.net')");
    await click("#sub-best");
    await wait(()=>ev("!busy && !subRun && el('sub-result').textContent.includes('195')"),"best HTTPS applied");
    assert.deepEqual(compareHistory.map(e=>e.action),["compare","compare","confirm","confirm","confirm","assign"]);
    assert.ok(compareHistory.slice(0,-1).every(row=>!row.password));
    assert.deepEqual(compareHistory.at(-1),{action:"assign",node:"demo/"+inventory[2].id,profile:"1",
      role:"extra1",current:"b".repeat(64),revision:"a".repeat(64),follow:false,password:"synthetic"});
    compareHistory.length=0;
    await ev("delete window.confirm");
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
    await edit("sub-password","synthetic");
    await ev("window.confirm=()=>true");
    await click("#sub-best");
    await wait(() => !!finishCompare, "delayed batch");
    await click("#sub-cancel");
    finishCompare();
    await wait(() => ev("!subRun && el('sub-ranking').hidden && el('sub-cancel').hidden"), "cancel batch");
    assert.ok(!compareHistory.some(row=>row.action==="assign" || row.password));
    await ev("delete window.confirm");
    await edit("sub-password","synthetic");
    await edit("sub-url","synthetic");
    await click("[data-page=routing]");
    await loaded("routing");
    assert.ok(await ev("!el('sub-password').value && !el('sub-url').value && !el('subscriptions-panel').open"));
    assert.equal(compareHistory.length, 1);
    compareHistory.length = 0;
    await click("[data-page=tunnels]");
    await loaded("tunnels");
    await click("#display-panel summary");
    await wait(()=>ev("!!el('display-role-main')"),"channel labels");
    await edit("display-alias","office");
    await edit("display-label","Офис");
    await edit("display-role-main","Центр");
    await edit("display-role-backup","Запас");
    await click("#display-save");
    await wait(()=>ev("el('rail').textContent.includes('Офис') && el('channels').textContent.includes('Центр')"), "separate display labels");
    assert.deepEqual(writes.splice(0),["/api/display"]);
    assert.ok(await ev("el('display-slot').selectedOptions[0].textContent.includes('office')"));
    await click("#display-panel summary");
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
    await ev("el('route-options').open=true;el('profiles-panel').open=true");
    await wait(() => ev("!el('profile-fields').disabled && el('profile-id').value==='1'"),"profile ready");
    assert.ok(await ev("!el('profile-switches').hidden && el('profile-switch-history').textContent.includes('TLS × 4')"));
    await ev("el('profile-switches').open=true");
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
    await ev("el('profile-id').value='3';el('profile-id').dispatchEvent(new Event('change'))");
    assert.ok(await ev("!el('profile-switches').open && el('profile-switches').hidden && !el('profile-switch-history').textContent"));
    await click("#profile-share");
    assert.ok(await ev("el('profile-main').disabled && el('profile-main-draft').closest('[hidden]') !== null"));
    await click("#profile-shared-order>div:first-child button:nth-of-type(2)");
    assert.deepEqual(await ev("sharedOrder"), ["backup","main"]);
    await click("#profile-only");
    await ev("window.confirm=()=>false");
    await click("#profile-save");
    assert.deepEqual(writes, []);
    await ev("window.confirm=()=>true");
    await click("#profile-save");
    await wait(() => ev("!busy && selectedProfile()?.shared?.[0]==='backup'"), "shared route");
    await ev("delete window.confirm");
    await wait(() => ev("latest.route_only?.includes('backup') && !el('reserved-channels').hidden"), "route-only note");
    assert.ok(await ev("el('profile-only').checked && el('tuning-swap').disabled && el('primary-priority-role').options.length===1"));
    assert.deepEqual(writes.splice(0), ["/api/profiles/share"]);
    assert.ok(await ev("el('profile-save').disabled && el('profile-priority-restart').disabled && el('profile-swap').disabled"));
    assert.ok(await ev("el('profile-priority-pause').disabled"));
    assert.ok(await ev("!Array.from(el('transfer-target').options).some(o=>o.value==='3')"));
    await ev("el('tool-kind').value='path-ping';el('tool-profile').value='3';toolButtons();el('tool-role').value='main';toolButtons()");
    assert.ok(await ev("el('tool-profile').value==='3' && el('tool-hint').textContent.includes(channelName('3','main')+' → '+channelName('primary','backup')) && !el('tool-start').disabled"));
    for (const kind of ["switch-check","mtu"]) {
      await ev("el('tool-kind').value='"+kind+"';toolButtons()");
      assert.ok(await ev("el('tool-start').disabled && el('switch-preview').hidden"));
    }
    await ev("el('tool-profile').value='primary';el('tool-kind').value='diagnose';toolButtons()");
    await ev("el('profile-id').value='1';el('profile-id').dispatchEvent(new Event('change'))");
    delete profiles["3"];
    delete primary.route_only;
    await click("[data-page=tunnels]");
    await loaded("tunnels");
    await click("#fleet-panel summary");
    await wait(() => ev("!fleetBusy && el('fleet-id').value==='vps-synthetic'"), "fleet ready");
    await ev("el('fleet-action').value='register';el('fleet-action').dispatchEvent(new Event('change'))");
    assert.deepEqual(await ev("serverBuild()"), {});
    await ev("el('fleet-built').open=true;el('fleet-built-version').value='28.1.1'");
    assert.equal(await ev("serverBuild()"), null);
    await ev("el('fleet-built-arch').value='arm64';el('fleet-built-sha').value='F'.repeat(64)");
    assert.deepEqual(await ev("serverBuild()"), {arch:"arm64",version:"28.1.1",sha256:"f".repeat(64)});
    await ev("el('fleet-action').value='versions';el('fleet-action').dispatchEvent(new Event('change'))");
    assert.ok(await ev("!el('fleet-verify-box').hidden && !el('fleet-verify').checked"));
    await click("#fleet-verify");
    await ev("el('fleet-password').value='synthetic';fleetSelect()");
    assert.ok(await ev("!el('fleet-built').open && !Object.keys(serverBuild()).length"));
    await click("#fleet-execute");
    await wait(()=>ev("!fleetBusy && serverReleasePlan && el('fleet-result').textContent.includes('SHA-256')"), "VPS stable release");
    assert.ok(await ev("el('fleet-result').textContent.includes('ELF · amd64') && el('fleet-result').textContent.includes('e'.repeat(64))"));
    assert.ok(await ev("el('fleet-execute').disabled && !el('fleet-password').value && !el('fleet-maintenance').hidden"));
    await ev("el('fleet-password').value='synthetic';el('fleet-confirm').checked=true;fleetSelect();window.confirm=()=>false");
    await click("#fleet-execute");
    await ev("delete window.confirm");
    assert.ok(await ev("!serverReleasePlan && !el('fleet-password').value && !el('fleet-confirm').checked"));
    assert.deepEqual(writes.splice(0), ["/api/vps/manage"]);
    await ev("el('fleet-action').value='route';el('fleet-action').dispatchEvent(new Event('change'))");
    await ev("el('fleet-path').value='primary/backup';el('fleet-path').dispatchEvent(new Event('change'));el('fleet-password').value='synthetic';fleetSelect();window.confirm=()=>false");
    assert.ok(await ev("!el('fleet-execute').disabled && el('fleet-login-box').hidden"));
    await click("#fleet-execute");
    await ev("delete window.confirm");
    assert.ok(await ev("el('fleet-execute').disabled && !el('fleet-password').value"));
    await ev("el('fleet-action').value='key-preview';el('fleet-action').dispatchEvent(new Event('change'));el('fleet-password').value='synthetic';fleetSelect()");
    assert.ok(await ev("el('fleet-login-box').hidden"));
    await click("#fleet-execute");
    await wait(()=>ev("!fleetBusy && keyPlan && !el('fleet-login-box').hidden && el('fleet-result').textContent.includes('ssh-ed25519')"), "SSH install preview");
    assert.ok(await ev("el('fleet-execute').disabled && !el('fleet-password').value"));
    await ev("el('fleet-password').value='synthetic';el('fleet-login').value='once';el('fleet-confirm').checked=true;fleetSelect();window.confirm=()=>false");
    await click("#fleet-execute");
    await ev("delete window.confirm");
    assert.ok(await ev("!keyPlan && !el('fleet-password').value && !el('fleet-login').value && !el('fleet-confirm').checked"));
    assert.deepEqual(writes.splice(0), ["/api/vps/manage"]);
    await ev("el('fleet-action').value='key-only-check';el('fleet-action').dispatchEvent(new Event('change'));el('fleet-password').value='synthetic';fleetSelect()");
    assert.ok(await ev("el('fleet-login-box').hidden && el('fleet-console-box').hidden"));
    await click("#fleet-execute");
    await wait(()=>ev("!fleetBusy && keyOnlyPlan && !el('fleet-console-box').hidden && el('fleet-result').textContent.includes('PasswordAuthentication')"), "SSH policy preview");
    await ev("el('fleet-password').value='synthetic';el('fleet-confirm').checked=true;fleetSelect()");
    assert.ok(await ev("el('fleet-execute').disabled"));
    await ev("el('fleet-console').checked=true;fleetSelect();window.confirm=()=>false");
    assert.ok(await ev("!el('fleet-execute').disabled && el('fleet-login-box').hidden"));
    await click("#fleet-execute");
    await ev("delete window.confirm");
    assert.ok(await ev("!keyOnlyPlan && !el('fleet-console').checked && !el('fleet-password').value && !el('fleet-confirm').checked"));
    assert.deepEqual(writes.splice(0), ["/api/vps/manage"]);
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
    await setFilter("kind","update");
    assert.equal(await ev("el('events-text').disabled"),true);
    await setFilter("kind","event");
    await click("#events-text");
    assert.equal(await ev("files[1].name"), "udr-vless-events.txt");
    assert.match(await ev("files.pop().text"), /Z\terror\tmonitor\t1\tswitch.extra6.loss\n$/);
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
    await click("[data-page=settings]");
    await loaded("settings");
    await click("#copies-panel summary");
    await wait(()=>ev("!!copiesView"), "backup status");
    assert.ok(await ev("el('copies-info').textContent.split('OpenSSL 3').length===3 && el('copies-crypto').hidden"));
    await ev("window.allCopies=copiesView;showCopies({...copiesView,enabled:true,format:'udrbak',remote:{},can_schedule_udrbak:false,udrbak_support:{manual:true,scheduled:false,aes256_gcm:'OpenSSL 3',x25519_hkdf:null}})");
    assert.ok(await ev("!el('copies-crypto').hidden && el('copies-info').textContent.split('OpenSSL 3').length===2 && el('copies-action').value==='set'"));
    assert.ok(await ev("['run','set-password'].every(key=>[...el('copies-action').options].find(o=>o.value===key).disabled)"));
    assert.ok(await ev("canInspectPassword({manual:true,sha256:'demo',password_format:true}) && !canInspectPassword({manual:false,sha256:'demo',password_format:true})"));
    await ev("showCopies(window.allCopies);delete window.allCopies");
    await click("#archives-panel summary");
    await wait(()=>ev("!!archiveSelected()"), "encrypted archive list");
    await click("#archives-submit");
    await wait(()=>ev("!busy && el('archives-result').dataset.ok==='true'"), "selected SHA-256");
    assert.ok(await ev("el('archives-command').textContent.includes('backup inspect /data/udr-vless/backups/manual/')"));
    await click("#archives-owner summary");
    await checkWrappedText("archives-command");
    await click("#archives-owner summary");
    await checkWrappedText("archives-result");
    await ev("el('archives-action').value='download';el('archives-action').onchange();window.confirm=()=>true");
    await edit("archives-password","panel-test");
    await click("#archives-submit");
    await wait(()=>ev("files.length===3 && !busy"), "verified CMS download");
    assert.equal(await ev("files[2].name"),cmsRow.name);
    assert.equal(await ev("files[2].text"),cmsData.toString());
    assert.ok(await ev("!el('archives-password').value"));
    const callsBefore = passwordBackups;
    await ev("el('archives-action').value='once-password';el('archives-action').onchange()");
    assert.ok(await ev("!el('archives-secret').hidden && el('archive-repeat').required && el('archives-recipient').disabled"));
    await edit("archives-password","panel-test");
    await edit("archive-key","archive-test-pass");
    await edit("archive-repeat","other-test-pass");
    await click("#archives-submit");
    assert.ok(await ev("!busy && el('archives-result').dataset.ok==='false' && !el('archive-key').value && !el('archive-repeat').value"));
    assert.equal(passwordBackups,callsBefore);
    await edit("archives-password","panel-test");
    await edit("archive-key","archive-test-pass");
    await edit("archive-repeat","archive-test-pass");
    await click("#archives-submit");
    await wait(()=>ev("!busy && archiveSelected() && el('copies-result').textContent.endsWith('.udrbak')"),"create password backup");
    assert.equal(passwordBackups,callsBefore+1);
    await ev("el('archives-file').selectedIndex=1;el('archives-file').onchange();el('archives-action').value='inspect-password';el('archives-action').onchange()");
    assert.ok(await ev("el('archive-repeat').disabled && el('archives-command').textContent.endsWith('--password')"));
    await edit("archives-password","panel-test");
    await edit("archive-key","archive-test-pass");
    await click("#archives-submit");
    await wait(()=>ev("!busy && archiveSelected()?.inspected?.files===5"),"verify password backup");
    assert.equal(passwordBackups,callsBefore+2);
    await checkWrappedText("archives-result");
    assert.ok(await ev("!el('archives-password').value && !el('archive-key').value && !document.body.innerText.includes('archive-test-pass')"));
    await ev("el('archives-action').value='sftp-set';el('archives-action').onchange();delete window.confirm");
    await viewport(320);
    assert.ok(await ev("document.documentElement.scrollWidth <= 320"),lang+"/archives");
    await viewport(1280);
    await click("#archives-panel summary");
    await wait(()=>ev("!archiveView"), "clear archive for Telegram grant");
    await ev("el('copies-action').value='set-password';el('copies-action').onchange();window.confirm=()=>true");
    assert.ok(await ev("!el('copies-key-box').hidden && el('copies-recipient').disabled && !el('copies-key').disabled"));
    await edit("copies-key","schedule-test-only");
    await edit("copies-repeat","schedule-test-other");
    await edit("copies-password","panel-test");
    await click("#copies-submit");
    await wait(()=>ev("!busy && el('copies-result').dataset.ok==='false'"),"schedule rejects mismatched passphrases");
    assert.ok(await ev("!el('copies-password').value && !el('copies-key').value && !el('copies-repeat').value && !copiesView.enabled"));
    for (const id of ["copies-key","copies-repeat"]) await edit(id,"schedule-test-only");
    await edit("copies-password","panel-test");
    await click("#copies-submit");
    await wait(()=>ev("!busy && copiesView?.format==='udrbak' && el('copies-info').textContent.includes('.udrbak')"),"scheduled password backup");
    assert.ok(await ev("!el('copies-password').value && !el('copies-key').value && !el('copies-repeat').value && !document.body.innerText.includes('schedule-test-only')"));
    await ev("el('copies-action').value='retime';el('copies-action').onchange()");
    assert.ok(await ev("el('copies-key').disabled && el('copies-recipient').disabled && !el('copies-hours').disabled"));
    await edit("copies-hours","48");
    await edit("copies-password","panel-test");
    await click("#copies-submit");
    await wait(()=>ev("!busy && copiesView?.hours===48"),"retime without changing key");
    await ev("showCopies({...copiesView,enabled:true,recipient_sha256:'a'.repeat(64),telegram:{enabled:false,ready:true}});el('copies-action').value='telegram-on';el('copies-action').onchange()");
    await edit("copies-chat","123456");
    await edit("copies-admins","354645,747855");
    await edit("copies-password","panel-test");
    await ev("window.confirm=text=>{window.lastConfirm=text;return false}");
    await click("#copies-submit");
    await wait(()=>ev("!busy && window.lastConfirm?.includes('354645,747855')"), "explicit Telegram recipients");
    assert.ok(await ev("window.lastConfirm.includes('123456') && window.lastConfirm.includes('a'.repeat(64)) && !el('copies-admins').value && !el('copies-password').value"));
    await ev("delete window.confirm;delete window.lastConfirm");
    await click("#copies-panel summary");
    await wait(()=>ev("!archiveView && !el('archives-command').textContent"), "cleared archive metadata");
    await click("[data-page=logs]");
    await loaded("logs");
    await wait(() => ev("!el('support-json').textContent && !supportData && el('support-download').disabled"),
               "diagnostic results cleared on close");
    await ev("el('theme').value='dark';el('theme').dispatchEvent(new Event('change'))");
    assert.ok(await ev("getComputedStyle(document.documentElement).colorScheme==='dark' && localStorage.getItem('udr-vless-theme')==='dark'"));
    await click("#language");
    await wait(() => ev("document.documentElement.lang!=='" + lang + "'"), "change language");
    await loaded("logs");
    assert.ok(await ev("el('theme').value==='dark' && getComputedStyle(document.body).backgroundColor==='rgb(16, 21, 29)'"));
    await ev("el('theme').value='light';el('theme').dispatchEvent(new Event('change'))");
    assert.ok(await ev("getComputedStyle(document.documentElement).colorScheme==='light'"));
    await ev("el('theme').value='system';el('theme').dispatchEvent(new Event('change'))");
    assert.ok(await ev("!localStorage.getItem('udr-vless-theme') && document.documentElement.dataset.theme===(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light')"));
  }
  for (const user of ["viewer", "operator"]) {
    role = user;
    await visit("/#/tools","overview");
    assert.equal(await ev("location.hash"),"#/overview");
    assert.deepEqual(await ev("Array.from(el('page-select').options,x=>x.value)"), ["overview","settings"]);
    assert.equal(await ev("el('operator-controls').hidden"),role !== "operator");
    assert.ok(await ev("el('boot-advice').hidden && !el('boot-save').offsetWidth && !el('boot-host').value"));
    assert.ok(await ev("(()=>{const save=saveFile;let sent=false;try{saveFile=()=>sent=true;" +
      "bootAdvice({lan_ipv4:'192.168.1.1'});el('boot-note').requestSubmit();return !sent}finally{saveFile=save;resetServices()}})()"));
    assert.ok(await ev("el('direct-open').hidden && el('vpn-resume').hidden"));
    modeFixture = {phase:"direct", count:3};
    await ev("refresh()");
    assert.ok(await ev("!el('traffic-banner').hidden && el('vpn-resume').hidden && el('direct-open').hidden"));
    modeFixture = null;
    await ev("refresh()");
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
  assert.ok(await ev("el('direct-open').offsetWidth && el('reboot-overview').offsetWidth && el('traffic-banner').hidden"));
  assert.deepEqual(await ev("Array.from(el('page-select').options,x=>x.value)"), ["tunnels","connections","routing","settings"]);
  await ev("navigate('routing')");
  assert.ok(await ev("!el('routing-wait').hidden && el('routing-choose').offsetWidth && el('routing-config').hidden"));
  await click("#routing-choose");
  await loaded("tunnels");
  assert.equal(await ev("el('config').getClientRects().length"),1);
  assert.ok(await ev("['chain-panel','history-panel','tuning','path-card'].every(id=>el(id).hidden)"));
  assert.ok(await ev("el('single-mode').offsetWidth <= 24"));
  await click("#same-ip");
  await click("#single-mode");
  assert.ok(await ev("el('same-ip-label').hidden && !el('same-ip').checked"));
  assert.ok(await ev("el('backup-editor').hidden && el('backup-editor').disabled"));
  assert.ok(await ev("['VLESS','VPS','Nexus','HTTP/3'].every(s=>el('hint').textContent.includes(s))"));
  assert.equal(await ev("el('main-editor').offsetWidth"), await ev("el('sources').clientWidth"));
  await viewport(320);
  assert.ok(await ev("document.documentElement.scrollWidth <= 320"));
  await click("#single-mode");
  assert.ok(await ev("!el('backup-editor').hidden && !el('backup-editor').disabled"));
  assert.ok(await ev("el('hint').textContent.includes('IPv4')"));
  await viewport(1280);
  const sampleNexus = {profile:{Host:"nexus.example", Port:8443, TLSName:"edge.example", Transport:"auto",
    Auth:"token", CA:"ca.pem", Pin:"a".repeat(64)}, ca:btoa("synthetic-public-ca"), secret:btoa("A".repeat(43))};
  const importNexus = (key, bundle) => ev(`(() => {
    const file=el(` + JSON.stringify(key+"-nexus-file") + `), dt=new DataTransfer();
    dt.items.add(new File([` + JSON.stringify(JSON.stringify(bundle)) + `],"profile.json",{type:"application/json"}));
    file.files=dt.files;file.dispatchEvent(new Event("change",{bubbles:true}));
  })()`);
  for (const key of ["main","backup"]) {
    assert.deepEqual(await ev(`[...el("` + key + `-editor").querySelectorAll(".switch button")].map(b=>b.className)`),
      ["link-mode","vps-mode","nexus-mode","saved-mode"]);
    await click("#" + key + "-editor .nexus-mode");
    assert.ok(await ev(`["logs","nexus-host","nexus-ca"].every(field=>{
      const input=el("` + key + `-"+field), note=el(input.getAttribute("aria-describedby"));
      return note && input.closest("fieldset")===note.closest("fieldset");
    })`), "Accessible connection hints " + key);
    await importNexus(key, {...sampleNexus,profile:{...sampleNexus.profile,Transport:"h2"}});
    await wait(()=>ev(`el('`+key+`-editor').querySelector('.nexus-result').dataset.ok==='false'`),"reject TCP only");
    assert.ok(await ev(`!el('`+key+`-nexus-token').value && el('apply').disabled`));
    await importNexus(key,sampleNexus);
    await wait(()=>ev(`!el('`+key+`-editor').querySelector('.nexus-probe').disabled`),"Nexus imported");
    assert.ok(await ev(`el('`+key+`-nexus-token').type==='password' && el('`+key+`-nexus-file').files.length===0`));
  }
  for (const width of [320,375,721,1280]) {
    await viewport(width);
    assert.ok(await ev("document.documentElement.scrollWidth<=innerWidth && [...document.querySelectorAll('.source .switch button')].every(b=>b.scrollWidth<=b.clientWidth)"),"Nexus layout " + width);
  }
  assert.deepEqual(nexusPosts, []);
  await click("#main-editor .nexus-probe");
  await wait(()=>ev("el('main-editor').querySelector('.nexus-result').dataset.ok==='true'"),"H3 confirmed");
  assert.ok(await ev("el('main-editor').querySelector('.nexus-result').textContent.includes('CONNECT-IP')"));
  assert.equal(nexusPosts[0][0], "/api/nexus/probe");
  assert.deepEqual(nexusPosts[0][1], {protocol:"nexus",host:"nexus.example",port:8443,sni:"edge.example",
    pin:"a".repeat(64),ca:"synthetic-public-ca",token:"A".repeat(43)});
  await click("#backup-editor .vps-mode");
  assert.ok(await ev("!el('backup-nexus-token').value && !el('backup-nexus-ca').value && !el('install-info').hidden"));
  await click("#backup-editor .link-mode");
  await ev("el('backup').value='vless://11111111-2222-3333-4444-555555555555@backup.example:443';el('backup').dispatchEvent(new Event('input',{bubbles:true}))");
  assert.ok(await ev("!el('apply').disabled && el('install-info').hidden"));
  await click("#apply");
  await wait(()=>ev("!busy && !el('main-nexus-token').value && !el('main-nexus-ca').value && !el('main').disabled"),"Nexus secrets cleared");
  assert.equal(nexusPosts.length, 2);
  assert.equal(nexusPosts[1][0],"/api/configure");
  assert.deepEqual(nexusPosts[1][1].main,nexusPosts[0][1]);
  assert.ok(nexusPosts[1][1].backup.startsWith("vless://"));
  assert.ok(!("password" in nexusPosts[1][1]));
  assert.ok(touches.length >= 2 && touches.every(token => token === "test-session"));
  assert.deepEqual(writes, []);
  assert.deepEqual(priorityPosts, []);
  await click("#logout");
  await wait(() => ev("!el('login').hidden"), "signed out");
  assert.deepEqual(writes, ["/api/logout"]);
  assert.equal(await ev("el('page-select').length"),0);
  assert.equal(await ev("el('dashboard').hidden"),true);
  assert.ok(await ev("el('brand-version').hidden && !el('brand-version').textContent"));
  assert.ok(await ev("!el('path-profile').childElementCount && !el('path-rail').textContent"));
  assert.deepEqual(errors, []);
  console.log("Chrome passed 10 sections, RU/EN, WAN and VPN, subscriptions, role swaps, VLESS, Nexus H3 profile import, probe and mixed pair, profiles, history, roles, first run, sign out");
}
try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  await withChrome(verify);
} finally {
  server.closeAllConnections();
  server.close();
}
