// Test argument handling and page measurements without contacting Google or any proxy.
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {once} from "node:events";
import {withChrome} from "../tools/chrome_session.mjs";
import {parse, order, openingPair, measurePath, summarize, paired} from "../tools/translate_chrome.mjs";

assert.equal(parse([]), null);
assert.equal(parse(["--help"]), null);
assert.deepEqual(parse(["--direct","--runs","1","--json"]), {modes:["direct"], runs:1, json:true});
const options = parse(["--socks5","192.168.10.1:1079","--include-tcp"]);
assert.equal(options.runs, 4);
assert.ok(parse(["--socks5","127.0.0.1:1079","--returning"]).returning);
assert.ok(parse(["--returning","--direct"]).returning);
assert.throws(() => parse(["--direct","--returning","--returning"]), /arguments/);
await assert.rejects(measurePath({returning:true}, "https://example.net/"), /target/);
assert.ok(!options.json);
assert.equal(options.proxy, "192.168.10.1:1079");
for (const s of ["10.0.0.1:1","127.0.0.1:9000","172.16.0.1:65535","172.31.0.1:5000"]) {
  assert.equal(parse(["--socks5",s]).proxy, s);
}
for (const s of ["--runs 0","--direct --runs 9","--runs 3","--socks5", "--include-tcp", "--json",
                 "--direct --direct","--direct --socks5 10.0.0.1:1","--url http://127.0.0.1:1234/",
                 "--socks5 admin@127.0.0.1:9050","--socks5 localhost:1080","--socks5 10.0.0.1:0",
                 "--socks5 192.168.0.1:65536","--socks5 203.0.113.1:3128", "--socks5 172.32.0.1:1080",
                 "--socks5 127.0.0.256:1","--socks5 127.0.0.1:1/","--socks5 --proxy-server=127.0.0.1:1234"]) {
  assert.throws(() => parse(s.split(" ")), /arguments/);
}
assert.equal(new Set(Array.from({length:6}, (_, i) => order(options.modes, i).join("-"))).size, 6);
assert.deepEqual(order(options.modes.slice(0,2),1), ["socks5","direct"]);
const [cold,warm] = summarize([
  {mode:"direct", cold:{error:"consent"}},
  {mode:"direct", cold:{load_ms:400, paint_ms:null, protocol:"h2", tcp_ms:11, tls_ms:450}, warm:{load_ms:90}},
  {mode:"direct", cold:{load_ms:250, paint_ms:101, protocol:"h2", tcp_ms:null, tls_ms:220}, warm:{error:"network"}}
]);
assert.deepEqual([cold.load_ms,cold.paint_ms,cold.total,cold.passed], [325,101,3,2]);
assert.deepEqual(warm.errors, ["skipped","network"]);
assert.deepEqual([cold.dns_ms,cold.dns_samples,cold.tcp_ms,cold.tcp_samples,cold.tls_ms,cold.tls_samples],
  [null,0,11,1,335,2]);
assert.equal(warm.load_ms, 90);
assert.equal(warm.paint_ms, null);
assert.deepEqual(paired([
  {mode:"direct", run:1, cold:{load_ms:410,input_ms:90,total_input_ms:590,total_load_ms:910}, warm:{load_ms:75}},
  {mode:"socks5", run:2, cold:{load_ms:215}, warm:{error:"status"}},
  {mode:"socks5", run:1, cold:{load_ms:400,input_ms:130,total_input_ms:230,total_load_ms:500}, warm:{load_ms:80}},
  {mode:"direct", run:2, cold:{load_ms:219}, warm:{load_ms:105}},
  {mode:"direct", run:3, cold:{load_ms:999}}
]), [
  {other:"socks5", phase:"cold", pairs:2, direct_minus_other_ms:7, input_pairs:1, direct_minus_other_input_ms:-40,
    input_gap_pairs:0, direct_minus_other_total_input_range_ms:null,
    total_pairs:1, direct_minus_other_total_input_ms:360, direct_minus_other_total_ms:410},
  {other:"socks5", phase:"warm", pairs:1, direct_minus_other_ms:-5, input_pairs:0, direct_minus_other_input_ms:null,
    input_gap_pairs:0, direct_minus_other_total_input_range_ms:null,
    total_pairs:0, direct_minus_other_total_input_ms:null, direct_minus_other_total_ms:null}
]);
// Match by run. A failed visit is excluded, an unknown gap cannot silently
// narrow the median range, and a zero-width interval is still a measurement.
const visit = (ms, gap) => ({input_ms:ms, input_gap_ms:gap, total_input_ms:ms+10, load_ms:330, total_load_ms:340});
const observations = [
  {mode:"direct", run:1, cold:visit(120,12), warm:visit(100,null)},
  {mode:"direct", run:2, cold:visit(100,20), warm:visit(120,10)},
  {mode:"socks5", run:2, cold:visit(130,24), warm:visit(130,0)},
  {mode:"socks5", run:1, cold:visit(100,10), warm:visit(80,10)},
  {mode:"direct", run:3, cold:visit(190,85), warm:visit(195,51)},
  {mode:"socks5", run:3, cold:{error:"consent_again"}}
];
const [initial,repeat] = paired(observations);
assert.equal(initial.total_pairs,2);
assert.equal(initial.input_gap_pairs,2);
assert.equal(initial.direct_minus_other_total_input_ms,-5);
assert.deepEqual(initial.direct_minus_other_total_input_range_ms,[-21,12]);
assert.equal(repeat.total_pairs,2);
assert.equal(repeat.input_gap_pairs,1);
assert.equal(repeat.direct_minus_other_total_input_range_ms,null);
const [gaps,partial] = summarize(observations);
assert.deepEqual([gaps.input_gap_samples,gaps.input_gap_ms,gaps.input_gap_max_ms],[3,20,85]);
assert.deepEqual([partial.input_gap_samples,partial.input_gap_ms,partial.input_gap_max_ms],[2,30.5,51]);
assert.deepEqual([cold.input_gap_samples,cold.input_gap_ms,cold.input_gap_max_ms],[0,null,null]);
for (const gap of [null,undefined,-1,101,NaN,Infinity,"12"]) {
  const incomplete = [
    {mode:"direct", run:1, cold:visit(100,gap)},
    {mode:"tcp", run:1, cold:visit(110,16)}
  ];
  const [unbounded] = paired(incomplete);
  const [unknown] = summarize(incomplete);
  assert.deepEqual([unknown.input_gap_samples,unknown.input_gap_ms,unknown.input_gap_max_ms],[0,null,null]);
  assert.equal(unbounded.total_pairs,1);
  assert.equal(unbounded.direct_minus_other_total_input_ms,-10);
  assert.equal(unbounded.input_gap_pairs,0);
  assert.equal(unbounded.direct_minus_other_total_input_range_ms,null);
}
await assert.rejects(() => openingPair({}, "https://example.net/"), /target/);

// Separate observation of the consent page from a successful translator load.
const navigation = [
  [10,100],
  {origin:"https://consent.google.com", start:110, observed:490, ready:false, timing:{load_ms:475}},
  true,
  {origin:"https://translate.google.com", start:1000, observed:710, ready:true, input_gap_ms:17},
  {origin:"https://translate.google.com", start:1000, observed:813, ready:true, timing:{load_ms:801,http:200}},
  [1000,2150],
  {origin:"https://translate.google.com", start:2160, observed:390, ready:true, timing:{load_ms:380,http:200}}
];
const measured = await openingPair({call:async () => ({}), ev:async () => navigation.shift()});
assert.equal(navigation.length, 0);
assert.deepEqual([measured.cold.consent_seen_ms,measured.cold.consent_load_ms,measured.cold.before_document_ms,
                  measured.cold.total_input_ms,measured.warm.consent_seen_ms], [500,475,900,1610,null]);
assert.equal(measured.cold.input_gap_ms,17);
assert.equal(measured.warm.input_gap_ms,null);
const redirected = [
  [10,100],
  {origin:"https://translate.google.com", start:110, observed:50, ready:true, input_gap_ms:13},
  {origin:"https://translate.google.com", start:200, observed:130, ready:true, timing:{load_ms:125,http:200}},
  [200,450],
  {origin:"https://translate.google.com", start:455, observed:120, ready:true, timing:{load_ms:115,http:200}}
];
const result = await openingPair({call:async () => ({}), ev:async () => redirected.shift()});
assert.equal(result.cold.input_ms,130);
assert.equal(result.cold.input_gap_ms,null);
assert.equal(result.cold.total_input_ms,230);
const stages = summarize([{mode:"direct", ...measured}]);
assert.equal(stages[0].consent_seen_ms,500);
assert.equal(stages[0].consent_load_ms,475);
assert.equal(stages[1].consent_load_ms,null);
assert.equal(stages[0].after_consent_ms,400);
assert.equal(stages[1].after_consent_ms,null);
const consentAgain = [[10,100],
  {origin:"https://consent.google.com", start:110, observed:490, ready:false, timing:{load_ms:475}}];
assert.deepEqual(await openingPair({call:async () => ({}), ev:async () => consentAgain.shift()},
  undefined, 2000, true), {cold:{error:"consent_again"}});
assert.equal(consentAgain.length,0);

let visits = 0, cachedResources = 0;
const cookies = [], sockets = [];
const server = createServer((req, res) => {
  if (req.url === "/delayed") {
    res.writeHead(200, {"Content-Type":"text/html", "Cache-Control":"no-store"});
    res.end(`<!doctype html><textarea disabled></textarea><textarea readonly></textarea>
      <div inert><textarea></textarea></div><textarea style="opacity:0"></textarea>
      <textarea id="target" hidden>DELAYED-PRIVATE</textarea>
      <script>addEventListener("load", () => setTimeout(() => {
        document.getElementById("target").hidden = false;
      }, 450));</script>`);
    return;
  }
  if (req.url === "/returning") {
    cookies.push(req.headers.cookie || "");
    sockets.push(req.socket);
    res.writeHead(200, {
      "Content-Type":"text/html", "Cache-Control":"no-store",
      "Set-Cookie":"fixture=TEMPORARY-ONLY; Path=/; Max-Age=600; HttpOnly; SameSite=Lax"
    });
    res.end('<!doctype html><textarea></textarea><img alt="" src="/cached">');
    return;
  }
  if (req.url === "/cached") {
    cachedResources++;
    res.writeHead(200, {"Content-Type":"image/svg+xml","Cache-Control":"public,max-age=3600"});
    res.end('<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>');
    return;
  }
  if (req.url.startsWith("/resource?")) {
    res.writeHead(200, {"Content-Type":"image/svg+xml","Cache-Control":"no-store"});
    setTimeout(() => res.end('<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'), 900);
    return;
  }
  if (req.url === "/intermediate") {
    res.writeHead(200, {"Content-Type":"text/html", "Cache-Control":"no-store"});
    res.end('<!doctype html><meta http-equiv="refresh" content="1;url=/ok"><title>Wait</title>');
    return;
  }
  const page = req.url === "/ok";
  if (page) visits++;
  res.writeHead(req.url === "/error" ? 503 : 200,
    {"Content-Type":"text/html; charset=utf-8", "Cache-Control":"no-store", "Content-Security-Policy":"default-src 'none'; img-src 'self'"});
  res.end("<!doctype html><title>demo</title><textarea" + (req.url === "/hidden" ? " hidden" : "") +
    '>This should never appear in results</textarea><textarea readonly></textarea>' +
    (page ? '<img alt="" src="/resource?test=PRIVATE-FIXTURE">' : ""));
});
try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const home = "http://127.0.0.1:" + server.address().port;
  await withChrome(async session => {
    const pair = await openingPair(session, home + "/ok", 8000);
    for (const timing of [pair.cold,pair.warm]) {
      assert.equal(timing.http, 200);
      assert.equal(timing.protocol, "http/1.1");
      assert.equal(timing.tls_ms, null);
      assert.ok(timing.load_ms >= timing.first_byte_ms);
      assert.equal(timing.consent, false);
      assert.equal(timing.consent_seen_ms, null);
      assert.equal(timing.consent_load_ms, null);
      assert.equal(timing.after_consent_ms, null);
      assert.ok(timing.input_ms > 0);
      assert.ok(timing.before_document_ms >= 0);
      assert.equal(timing.total_input_ms, timing.before_document_ms + timing.input_ms);
      assert.equal(timing.total_load_ms, timing.before_document_ms + timing.load_ms);
      assert.equal(timing.slowest_resource.type, "img");
      assert.ok(timing.last_resources.some(r => r.type === "img" && r.duration_ms >= 800));
      assert.ok(timing.last_resources.length <= 3);
    }
    assert.ok([pair.cold,pair.warm].some(t => t.load_ms > t.input_ms));
    assert.ok(!JSON.stringify(pair).includes("PRIVATE-FIXTURE"));
    assert.equal(visits, 2);
    const intermediate = await openingPair(session, home + "/intermediate", 8000);
    for (const timing of [intermediate.cold, intermediate.warm]) {
      assert.ok(timing.before_document_ms >= 800, JSON.stringify(timing));
      assert.ok(timing.total_input_ms >= timing.input_ms + 800);
      assert.ok(timing.total_load_ms >= timing.load_ms + 800);
    }
    const [summary] = summarize([{mode:"direct", ...intermediate}]);
    assert.equal(summary.total_input_ms, intermediate.cold.total_input_ms);
    assert.equal(summary.total_load_ms, intermediate.cold.total_load_ms);
    assert.equal(summary.before_document_ms, intermediate.cold.before_document_ms);
    assert.equal(visits, 4);
    assert.ok(!JSON.stringify(pair).includes("This should never"));
    const late = await openingPair(session, home + "/delayed", 8000);
    for (const timing of [late.cold,late.warm]) {
      assert.equal(timing.http,200);
      assert.ok(timing.input_ms >= timing.load_ms + 440, JSON.stringify(timing));
      assert.ok(Number.isFinite(timing.input_gap_ms) && timing.input_gap_ms >= 0);
      assert.ok(timing.input_gap_ms <= timing.input_ms);
    }
    assert.ok(!JSON.stringify(late).includes("DELAYED-PRIVATE"));
    assert.deepEqual(await openingPair(session, home + "/error", 8000), {cold:{error:"http_503"}});
    assert.deepEqual(await openingPair(session, home + "/hidden", 2000), {cold:{error:"no_input"}});
  });
  const timeline = {}, start = Date.now();
  const restored = await measurePath({returning:true, timeline}, home + "/returning", 8000);
  assert.deepEqual(Object.keys(timeline), ["prepare","cold","warm"]);
  let previous = start;
  for (const interval of Object.values(timeline)) {
    assert.deepEqual(Object.keys(interval), ["start_unix_ms","end_unix_ms"]);
    assert.ok(previous <= interval.start_unix_ms && interval.start_unix_ms <= interval.end_unix_ms);
    previous = interval.end_unix_ms;
  }
  assert.ok(previous <= Date.now());
  assert.deepEqual(restored.preparation, {declined:false});
  assert.equal(restored.cold.http, 200);
  assert.equal(restored.warm.http, 200);
  assert.ok(!JSON.stringify(restored).includes("TEMPORARY-ONLY"));
  assert.deepEqual(cookies, ["", "fixture=TEMPORARY-ONLY", "fixture=TEMPORARY-ONLY"]);
  assert.notEqual(sockets[0], sockets[1]);
  // One resource in preparation, one after the restart. The revisit uses cache.
  assert.equal(cachedResources, 2);
  const failed = {};
  assert.deepEqual(await measurePath({returning:true, timeline:failed}, home + "/error", 8000),
    {cold:{error:"prepare_http_503"}});
  assert.deepEqual(Object.keys(failed), ["prepare"]);
  assert.ok(failed.prepare.end_unix_ms >= failed.prepare.start_unix_ms);
  const fresh = await measurePath({}, home + "/returning", 8000);
  assert.equal(fresh.cold.http, 200);
  assert.equal(cookies[3], "");
  assert.equal(cachedResources, 3);
  assert.ok(!("preparation" in fresh));
  console.log("LAN timing test passed: frame intervals, paired ranges, consent, restart, cache clearing and profile isolation");
} finally {
  server.closeAllConnections();
  server.close();
}
