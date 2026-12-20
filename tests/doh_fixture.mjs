// Local DoH fixture for loopback and isolated network namespaces. The same TLS listener rejects HTTP/1.1 and
// serves binary DNS responses over HTTP/2. All data here is synthetic.
import { createSecureServer } from "node:http2";
import { readFileSync, appendFileSync } from "node:fs";

const [cert, key, trace, role] = process.argv.slice(2);
const sources = new Map([["main","198.18.253.1"],["backup","198.18.253.2"],["second","198.18.253.4"]]);
if (role && !sources.has(role)) throw Error("invalid test namespace");
const server = createSecureServer({cert:readFileSync(cert), key:readFileSync(key), allowHTTP1:true});
server.on("sessionError", () => {});
server.on("request", async (req, res) => {
  res.on("error", () => {});
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const bytes = Buffer.concat(chunks);
  const mode = req.method === "GET" && !bytes.length && req.url === "/dns-query" ?
    "get" : bytes.subarray(13, 13 + bytes[12]).toString("ascii");
  const type = "application/dns-message";
  const protocol = req.httpVersionMajor;
  appendFileSync(trace, JSON.stringify([protocol,req.socket.remotePort,req.socket.servername,mode]) + "\n");
  if (mode === "get" && req.method === "GET") {
    res.writeHead(protocol === 2 ? 400 : 505).end();
    return;
  }
  if (req.method !== "POST" || req.url !== "/dns-query" ||
      req.headers.accept !== type || req.headers["content-type"] !== type ||
      Number(req.headers["content-length"]) !== bytes.length) {
    res.writeHead(400).end();
    return;
  }
  if (role && req.socket.remoteAddress !== sources.get(role)) {
    res.writeHead(403).end();
    return;
  }
  if (mode === "limited" || mode === "refuse" || mode === "redirect") {
    const code = {limited:429, refuse:503, redirect:307}[mode];
    res.writeHead(code, {location:"/other"}).end();
    return;
  }
  // A silent, authenticated primary. No DNS response, close or HTTP error.
  if (role && mode === "silent" && req.socket.servername === "resolver.example") return;
  if (protocol === 1 && mode === "fallback") {
    res.writeHead(503).end();
    return;
  }
  if (protocol !== 2 || mode === "reject") {
    res.writeHead(mode === "upgrade" ? 426 : 505).end();
    return;
  }
  if (mode === "wait") await new Promise(resolve => setTimeout(resolve, 600));
  if (mode === "parallel") await new Promise(resolve => setTimeout(resolve, 100));
  if (res.destroyed || res.writableEnded) return;
  let answer = Buffer.from(bytes);
  answer.writeUInt16BE(mode === "fail" ? 0x8182 : 0x8180, 2);
  if (mode === "bad") answer[0] ^= 0x80;
  if (mode === "different") answer[13] ^= 0x01;
  if (role) {
    // IN A with the marker of the selected namespace.
    answer.writeUInt16BE(1, 6);
    answer = Buffer.concat([answer, Buffer.from("c00c00010001000000780004","hex"),
                            Buffer.from(role === "main" ? [8,8,4,4] : [8,8,8,8])]);
  }
  const mime = mode === "mime" ? "text/html" : type;
  res.writeHead(200, {"content-type":mime});
  res.end(mode === "large" ? Buffer.alloc(65536) : answer);
});
server.listen(role ? 443 : 0, role ? "203.0.113.53" : "127.0.0.1", () => console.log(server.address().port));
