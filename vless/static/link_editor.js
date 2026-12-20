// Local draft only. Keep the original spelling, escapes and unknown options
// unless that field was edited. The router's parse_vless is authoritative.
"use strict";
const VlessDraft = (() => {
  const keys = ["type","security","flow","sni","fp","pbk","sid","spx","pqv","alpn","pcs","vcn",
                "host","path","serviceName","authority","mode","encryption"];
  const defaults = {type:"tcp", security:"tls", port:"443"};
  const aliases = new Map([["websocket","ws"],["raw","tcp"],["splithttp","xhttp"]]);
  const check = pass => { if (!pass) throw new Error("VLESS"); };
  const clean = value => !/[\x00-\x1f\x7f-\x9f]/.test(value);
  function decode(value) {
    const text = decodeURIComponent(value.replace(/\+/g, " "));
    check(clean(text));
    return text;
  }

  function parse(raw) {
    const link = raw.trim();
    const values = {uuid:"", address:"", ...Object.fromEntries(keys.map(key => [key, ""])), ...defaults};
    const pairs = [];
    if (!link) return {link, values, pairs, tail:"", slash:""};
    check(link.length <= 8192 && clean(link) && !link.slice(8).includes("://"));
    const parts = /^vless:\/\/([^@:/?#]+)@([a-z0-9.-]+):([0-9]+)(\/?)(?:\?([^#]*))?(#.*)?$/i.exec(link);
    check(parts);
    const [,user,address,port,slash,query="",tail=""] = parts;
    const uuid = decodeURIComponent(user);
    check(clean(uuid) && !/[@:/?#]/.test(uuid));
    const seen = new Map();
    for (const rawPair of query ? query.split("&") : []) {
      const split = rawPair.indexOf("=");
      const name = decode(split < 0 ? rawPair : rawPair.slice(0, split));
      const value = split < 0 ? "" : decode(rawPair.slice(split+1));
      check(!seen.has(name) && pairs.length < 64);
      seen.set(name, value);
      pairs.push({name, rawPair});
      if (keys.includes(name)) values[name] = value;
    }
    values.security = (seen.get("security") ?? "none").toLowerCase();
    values.type = values.type.toLowerCase();
    values.type = aliases.get(values.type) ?? values.type;
    values.flow = values.flow.toLowerCase();
    values.sni ||= seen.get("serverName") || seen.get("peer") || "";
    Object.assign(values, {uuid, address, port});
    return {link, values, pairs, tail, slash, user};
  }

  function build(base, edits) {
    const draft = {...base.values, ...edits};
    const {address, port, uuid} = draft;
    check(/^[a-z0-9.-]+$/i.test(address) && /^[0-9]{1,5}$/.test(port) && uuid && clean(uuid));
    if (base.link && Object.keys(base.values).every(key => draft[key] === base.values[key])) return base.link;
    const changed = new Set(keys.filter(key => base.link ? draft[key] !== base.values[key] : draft[key]));
    if (changed.has("sni")) { changed.add("serverName"); changed.add("peer"); }
    const query = base.pairs.filter(p => !changed.has(p.name)).map(p => p.rawPair);
    for (const name of keys) {
      if (changed.has(name) && draft[name]) {
        check(clean(draft[name]));
        query.push(name + "=" + encodeURIComponent(draft[name]));
      }
    }
    const user = uuid === base.values.uuid && base.user ? base.user : encodeURIComponent(uuid);
    const link = "vless://" + user + "@" + address + ":" + port + base.slash +
                 (query.length ? "?" + query.join("&") : "") + base.tail;
    check(link.length <= 8192);
    return link;
  }

  async function fromFiles(files) {
    check(files.length === 1 && files[0].size > 0 && files[0].size <= 32768);
    const link = new TextDecoder("utf-8", {fatal:true}).decode(await files[0].arrayBuffer()).trim();
    check(link);
    return parse(link);
  }
  return Object.freeze({parse, build, fromFiles});
})();
