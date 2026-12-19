// No DOM, network, persisted keys or external inputs.
import {strict as assert} from "node:assert";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const code = readFileSync(new URL("../vless/static/link_editor.js", import.meta.url), "utf8");
const {parse, build, fromFiles} = runInNewContext(code + "\nVlessDraft", {TextDecoder});
const uuid = "11111111-2222-3333-4444-555555555555";
const prefix = "vless://" + uuid + "@edge.test:443";
const text = prefix + "/?type=WebSocket&security=TLS&path=%252Ftoken%3Fkey%3Da+b&peer=p.test&x=abc%2b#Hello%20world";
const parsed = parse(text);
assert.equal(parsed.values.type, "ws");
assert.equal(parsed.values.path, "%2Ftoken?key=a b");
assert.equal(parsed.values.sni, "p.test");
assert.equal(build(parsed, parsed.values), text);
assert.equal(build(parsed, {port:"8443"}), text.replace(":443", ":8443"));
assert.equal(build(parsed, {sni:""}), text.replace("&peer=p.test", ""));
assert.equal(parse(build(parsed, {sni:"other.test"})).values.sni, "other.test");
assert.equal(parse(build(parsed, {path:"/a?x=b#@&+"})).values.path, "/a?x=b#@&+");
assert.equal(build(parse(""), {uuid, address:"edge.test"}), prefix + "?type=tcp&security=tls");
assert.equal(parse(prefix).values.security, "none");
const complex = prefix + "?fp=firefox&security=reality&flow=xtls-rprx-vision&pbk=" + "a".repeat(43) +
                "&sid=0123&spx=%2F&pqv=" + "b".repeat(2603);
assert.equal(build(parse(complex), {address:"new.test"}), complex.replace("edge.test", "new.test"));
for (const [type, canonical] of [["raw","tcp"], ["WebSocket","ws"], ["grpc","grpc"], ["httpupgrade","httpupgrade"],
                                 ["splithttp","xhttp"]]) {
  const base = parse(prefix + "?type=" + type);
  assert.equal(base.values.type, canonical);
  assert.equal(build(base, {type:canonical}), base.link);
}
for (const data of ["vpn://key", text + "\n" + text, prefix + "?type=tcp&t%79pe=grpc", prefix + "?a=%0A",
                    prefix + "?a=%FF", prefix + "?a=%", prefix + "?a=" + "a".repeat(8192), prefix + "/bad",
                    prefix + "#vless://other", prefix + "?bad=\u0000", prefix + "?a=https://test"]) {
  assert.throws(() => parse(data));
}
assert.equal(build(parse(prefix + "?allowInsecure=true"), {port:"444"}), prefix.replace(":443", ":444") + "?allowInsecure=true");
for (const edits of [{address:"e.test?bad"}, {port:"443/"}, {path:"\n"}, {sni:"s".repeat(8192)}]) {
  assert.throws(() => build(parsed, edits));
}
const file = new Blob(["\ufeff" + text + "\r\n"]);
assert.equal((await fromFiles([file])).link, text);
for (const files of [[], [file,file], [new Blob([" "])], [new Blob([Uint8Array.of(255)])],
                     [new Blob([text + "\n" + text])], [new Blob(["[Interface]\nPrivateKey = x"])],
                     [{size:32769,arrayBuffer() { assert.fail(); }}]]) {
  await assert.rejects(() => fromFiles(files));
}
console.log("VLESS drafts verified with aliases, preserved escapes, invalid files and size limits.");
