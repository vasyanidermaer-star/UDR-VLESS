// Test argument handling and page measurements without contacting Google or any proxy.
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {once} from "node:events";
import {withChrome} from "../tools/chrome_session.mjs";
import {parse, order, openingPair, summarize, paired} from "../tools/translate_chrome.mjs";

assert.equal(parse([]), null);
assert.equal(parse(["--help"]), null);
assert.deepEqual(parse(["--direct","--runs","1","--json"]), {modes:["direct"], runs:1, json:true});
const options = parse(["--socks5","192.168.10.1:1079","--include-tcp"]);
assert.equal(options.runs, 4);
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
  {mode:"direct", cold:{load_ms:400, paint_ms:null, protocol:"h2"}, warm:{load_ms:90}},
  {mode:"direct", cold:{load_ms:250, paint_ms:101, protocol:"h2"}, warm:{error:"network"}}
]);
assert.deepEqual([cold.load_ms,cold.paint_ms,cold.total,cold.passed], [325,101,3,2]);
assert.deepEqual(warm.errors, ["skipped","network"]);
assert.equal(warm.load_ms, 90);
assert.equal(warm.paint_ms, null);
assert.deepEqual(paired([
  {mode:"direct", run:1, cold:{load_ms:410,input_ms:90}, warm:{load_ms:75}},
  {mode:"socks5", run:2, cold:{load_ms:215}, warm:{error:"status"}},
  {mode:"socks5", run:1, cold:{load_ms:400,input_ms:130}, warm:{load_ms:80}},
  {mode:"direct", run:2, cold:{load_ms:219}, warm:{load_ms:105}},
  {mode:"direct", run:3, cold:{load_ms:999}}
]), [
  {other:"socks5", phase:"cold", pairs:2, direct_minus_other_ms:7, input_pairs:1, direct_minus_other_input_ms:-40},
  {other:"socks5", phase:"warm", pairs:1, direct_minus_other_ms:-5, input_pairs:0, direct_minus_other_input_ms:null}
]);
await assert.rejects(() => openingPair({}, "https://example.net/"), /target/);

let visits = 0;
const server = createServer((req, res) => {
  if (req.url.startsWith("/resource?")) {
    res.writeHead(200, {"Content-Type":"image/svg+xml","Cache-Control":"no-store"});
    setTimeout(() => res.end('<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'), 900);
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
      assert.ok(timing.input_ms > 0);
      assert.equal(timing.slowest_resource.type, "img");
      assert.ok(timing.last_resources.some(r => r.type === "img" && r.duration_ms >= 800));
      assert.ok(timing.last_resources.length <= 3);
    }
    assert.ok([pair.cold,pair.warm].some(t => t.load_ms > t.input_ms));
    assert.ok(!JSON.stringify(pair).includes("PRIVATE-FIXTURE"));
    assert.equal(visits, 2);
    assert.ok(!JSON.stringify(pair).includes("This should never"));
    assert.deepEqual(await openingPair(session, home + "/error", 8000), {cold:{error:"http_503"}});
    assert.deepEqual(await openingPair(session, home + "/hidden", 2000), {cold:{error:"no_input"}});
  });
  console.log("LAN timing test passed: paired navigations, visible input, status, medians and local proxy validation");
} finally {
  server.closeAllConnections();
  server.close();
}
