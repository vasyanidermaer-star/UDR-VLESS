"use strict";
// This format is independent of the router's CMS backups. Only the browser
// sees the file password. The fixed version also fixes all KDF parameters.
const portableFile = (() => {
  const encoder = new TextEncoder();
  const magic = encoder.encode("UDR-VLESS SETTINGS 1\n");
  const saltLength = 16, ivLength = 12, tagLength = 128;
  const header = magic.length + saltLength + ivLength;
  const maximum = 384 * 1024 + header + tagLength / 8;

  async function key(password, salt) {
    if (typeof password !== "string" || password.trim().length < 12 || password.length > 256)
      throw new Error("password");
    const bytes = encoder.encode(password);
    try {
      const material = await crypto.subtle.importKey("raw", bytes, "PBKDF2", false, ["deriveKey"]);
      return await crypto.subtle.deriveKey({name:"PBKDF2", hash:"SHA-256", salt, iterations:600000},
        material, {name:"AES-GCM", length:256}, false, ["encrypt","decrypt"]);
    } finally {bytes.fill(0);}
  }
  async function seal(bundle, password) {
    const data = encoder.encode(JSON.stringify(bundle));
    try {
      if (data.length + header + tagLength / 8 > maximum) throw new Error("size");
      const salt = crypto.getRandomValues(new Uint8Array(saltLength));
      const iv = crypto.getRandomValues(new Uint8Array(ivLength));
      const k = await key(password, salt);
      const result = await crypto.subtle.encrypt({name:"AES-GCM", iv, additionalData:magic, tagLength}, k, data);
      const file = new Uint8Array(header + result.byteLength);
      file.set(magic); file.set(salt, magic.length); file.set(iv, magic.length + saltLength);
      file.set(new Uint8Array(result), header);
      return file;
    } finally {data.fill(0);}
  }
  async function open(bytes, password) {
    if (!(bytes instanceof Uint8Array) || bytes.length > maximum || bytes.length <= header + tagLength / 8 ||
        !magic.every((v,i) => v === bytes[i])) throw new Error("format");
    const salt = bytes.slice(magic.length, magic.length + saltLength);
    const iv = bytes.slice(magic.length + saltLength, header);
    const k = await key(password, salt);
    const plain = new Uint8Array(await crypto.subtle.decrypt(
      {name:"AES-GCM", iv, additionalData:magic, tagLength}, k, bytes.slice(header)));
    try {
      const bundle = JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(plain));
      if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) throw new Error("format");
      return bundle;
    } finally {plain.fill(0);}
  }
  return Object.freeze({maximum, seal, open});
})();
