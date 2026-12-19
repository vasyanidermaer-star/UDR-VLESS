// Launch only a disposable local Chrome. Nothing attaches to an existing user profile.
import {spawn} from "node:child_process";
import {once} from "node:events";
import * as fs from "node:fs/promises";
import {tmpdir} from "node:os";
import {basename, dirname, join, resolve} from "node:path";
import {setTimeout as delay} from "node:timers/promises";

const chrome = process.platform === "win32" ? "C:/Program Files/Google/Chrome/Application/chrome.exe" :
  process.platform === "darwin" ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : "google-chrome";

export async function wait(test, description, attempts=120) {
  let last;
  for (let i=0; i<attempts; i++) {
    try {
      const result = await test();
      if (result) return result;
    } catch (error) { last = error; }
    await delay(65);
  }
  throw Error("Timeout " + description, {cause:last});
}

function control(ws) {
  const pending = new Map(), errors = [];
  let id = 0;
  ws.addEventListener("message", event => {
    const m = JSON.parse(event.data);
    if (pending.has(m.id)) {
      const reply = pending.get(m.id);
      clearTimeout(reply.timer);
      pending.delete(m.id);
      if (m.error) reply.reject(Error(m.error.message));
      else reply.resolve(m.result);
    }
    if (m.method === "Runtime.exceptionThrown" && errors.length < 10) {
      const info = m.params.exceptionDetails;
      errors.push(info.exception?.description || info.text);
    }
  });
  ws.addEventListener("close", () => {
    for (const request of pending.values()) {
      clearTimeout(request.timer);
      request.reject(Error("Chrome closed"));
    }
    pending.clear();
  });
  const call = (method, params={}) => new Promise((resolve, reject) => {
    if (ws.readyState !== WebSocket.OPEN) return reject(Error("Chrome closed"));
    const seq = ++id;
    const timer = setTimeout(() => {
      pending.delete(seq);
      reject(Error("Timeout " + method));
    }, 35000);
    pending.set(seq,{resolve,reject,timer});
    ws.send(JSON.stringify({id:seq, method, params}));
  });
  const ev = async expression => {
    const value = await call("Runtime.evaluate", {expression, returnByValue:true, awaitPromise:true});
    const error = value.exceptionDetails;
    if (error) throw Error(error.exception?.description || error.text);
    return value.result.value;
  };
  return {call, ev, errors};
}

async function launch(folder, task, {proxy, tcp=false}) {
  // A second process may see the previous port until Chrome rewrites this file.
  const portFile = join(folder, "DevToolsActivePort");
  const prior = await fs.readFile(portFile, "utf8").catch(e => {
    if (e.code !== "ENOENT") throw e;
    return null;
  });
  let browser, ws;
  try {
    browser = spawn(chrome, ["--headless", "--disable-gpu", "--disable-background-networking",
      "--disable-crash-reporter", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
      "--disable-sync", "--disable-extensions", "--user-data-dir=" + folder,
      proxy ? "--proxy-server=socks5://" + proxy : "--no-proxy-server", ...(tcp ? ["--disable-quic"] : []),
      "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "about:blank"],
      {stdio:["ignore","ignore","pipe"], windowsHide:true});
    let log = "", startupPort = 0;
    browser.stderr.setEncoding("utf8").on("data", data => {
      if (startupPort) return;
      log = (log + data).slice(-4096);
      const entry = log.match(/(?:^|[\r\n])DevTools listening on ws:\/\/127\.0\.0\.1:(\d{2,5})\/devtools\/browser\/[a-fA-F0-9-]+(?:[\r\n]|$)/);
      if (entry) {
        startupPort = Number(entry[1]);
        log = "";
      }
    });
    await once(browser, "spawn");
    // Opening the port file for reads during startup can prevent a write on Windows.
    // Prefer this child's loopback endpoint. Allow a slower file-only startup too.
    const fallbackAfter = Date.now() + 2000;
    const port = await wait(async () => {
      // Windows launchers may hand off the profile and exit with code 0.
      if (browser.exitCode || browser.signalCode) return -1;
      if (startupPort) return startupPort;
      if (Date.now() < fallbackAfter) return 0;
      const current = await fs.readFile(portFile, "utf8");
      return current === prior ? 0 : Number(current.split(/\r?\n/)[0]);
    }, "Chrome", 900);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error("Chrome stopped");
    const endpoint = "127.0.0.1:" + port;
    const tab = await wait(async () => {
      const res = await fetch("http://" + endpoint + "/json/list", {redirect:"error", signal:AbortSignal.timeout(2000)});
      return (await res.json()).find(x => x.type === "page" && x.url === "about:blank");
    }, "browser tab", 30);
    const url = new URL(tab.webSocketDebuggerUrl);
    if (url.protocol !== "ws:" || url.host !== endpoint || !url.pathname.startsWith("/devtools/page/")) {
      throw Error("Invalid local browser endpoint");
    }
    ws = new WebSocket(url);
    await once(ws, "open", {signal:AbortSignal.timeout(6000)});
    return await task(control(ws));
  } finally {
    if (ws?.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({id:0, method:"Browser.close"}));
      // Wait for the process to finish persisting this temporary profile.
      if (browser.exitCode === null && !browser.signalCode) {
        await once(browser, "exit", {signal:AbortSignal.timeout(4000)}).catch(e => {
          if (e.name !== "AbortError") throw e;
        });
      }
    }
    ws?.close();
    if (browser?.pid && browser.exitCode === null && !browser.signalCode) {
      const stopped = once(browser, "exit", {signal:AbortSignal.timeout(5000)});
      browser.kill();
      await stopped;
    }
  }
}

export async function withChrome(task, {proxy, tcp=false, prepare}={}) {
  if (typeof WebSocket !== "function") throw Error("Use Node.js 22+ with WebSocket support");
  const parent = resolve(tmpdir());
  const prefix = "udr-chrome-";
  const folder = await fs.mkdtemp(join(parent, prefix));
  try {
    if (prepare) await launch(folder, prepare, {proxy,tcp});
    return await launch(folder, async client => {
      // Only a profile we just created and prepared, never a user's browser cache.
      if (prepare) await client.call("Network.clearBrowserCache");
      return task(client);
    }, {proxy,tcp});
  } finally {
    if (dirname(folder) !== parent || !basename(folder).startsWith(prefix) ||
        (await fs.lstat(folder)).isSymbolicLink()) throw Error("Unexpected temporary Chrome directory");
    await fs.rm(folder, {recursive:true, force:true, maxRetries:8, retryDelay:250});
  }
}
