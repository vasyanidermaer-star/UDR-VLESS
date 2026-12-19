// Golden matrices from independent Python qrcode 8.2 (byte mode, no border).
// Decoded with ZXing on test inputs. The panel and CI need neither dependency.
import {strict as assert} from "node:assert";
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";
const code = readFileSync(new URL("../vless/static/totp.js", import.meta.url), "utf8");
const matrix = runInNewContext(code + "\ntotpMatrix", {TextEncoder});
for (const [user, key, digest] of [
  ["admin","A".repeat(32),"be71a62de02c493e93c4701731ad35ae1bc3a29b469124c84d6ce8484665aefa"],
  ["u"+"x".repeat(30),"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567","4046c9f4768055b72872a5d7b053532db760eda0a9a71e5201574f77b525633e"],
  ["v","7".repeat(32),"bd1e4d6b1930d79a2ac33aabe04185163eb132ed32627ab6904890b400dbe6d3"]
]) {
  const grid = matrix(user, key);
  assert.equal(grid.length, 41);
  assert.ok(grid.every(row => row.length === 41 && row.every(v => v===0 || v===1)));
  assert.equal(createHash("sha256").update(grid.map(row => row.join("")).join("")).digest("hex"),digest);
}
for (const user of ["admin:other","user name","x".repeat(32),"admin?secret=bad","a\n",null]) {
  assert.throws(() => matrix(user, "A".repeat(32)), /TOTP/);
}
for (const key of ["A".repeat(31), "0".repeat(32),"A".repeat(32)+"&issuer=x",null]) {
  assert.throws(() => matrix("admin", key), /TOTP/);
}
console.log("TOTP QR matrices and input limits verified.");
