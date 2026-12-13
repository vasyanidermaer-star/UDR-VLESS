// Run the actual browser code using Node's Web Crypto implementation.
import assert from "node:assert/strict";
import {webcrypto as crypto, createDecipheriv, pbkdf2Sync} from "node:crypto";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("../vless/static/portable.js", import.meta.url), "utf8");
const {seal, open, maximum} = vm.runInNewContext(src + "\nportableFile", {
  crypto, Uint8Array, TextEncoder, TextDecoder, JSON
});
const password = "Пароль файла 123 👁", link = "vless://private#узел";
const payload = {format:"UDR-VLESS-profile-1", channels:[{link, mtu:1400}]};
const file = await seal(payload, password);
assert.notDeepEqual(await seal(payload, password), file);
assert.deepEqual(await open(file, password), payload);
assert.equal(Buffer.from(file).includes(Buffer.from(link)), false);
await assert.rejects(open(file, password + "x"));
await assert.rejects(seal(payload, "short"));
await assert.rejects(seal(payload, "x".repeat(257)));
await assert.rejects(seal({large:"x".repeat(maximum)}, password));
await assert.rejects(open(new Uint8Array(maximum + 1), password));
await assert.rejects(open(file.slice(0, -1), password));
for (const i of [1, 21, 39, 51, file.length - 1]) {
  const changed = file.slice();
  changed[i] ^= 1;
  await assert.rejects(open(changed, password));
}
// An independent reader must recover the same JSON, including non-ASCII text.
const magic = Buffer.from("UDR-VLESS SETTINGS 1\n");
const salt = file.slice(magic.length, magic.length + 16);
const iv = file.slice(magic.length + 16, magic.length + 28);
const key = pbkdf2Sync(password, salt, 600000, 32, "sha256");
const reader = createDecipheriv("aes-256-gcm", key, iv);
reader.setAAD(magic);
reader.setAuthTag(file.slice(-16));
const data = Buffer.concat([reader.update(file.slice(magic.length + 28, -16)), reader.final()]);
assert.deepEqual(JSON.parse(data.toString("utf8")), payload);
console.log("Encrypted browser transfer and independent GCM verification passed");
