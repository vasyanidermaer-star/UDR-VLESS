// Client-side timing for a single fixed site. No existing browser sessions or extensions.
import {isIPv4} from "node:net";
import {pathToFileURL} from "node:url";
import {setTimeout as delay} from "node:timers/promises";
import {performance} from "node:perf_hooks";
import {withChrome} from "./chrome_session.mjs";

const site = "https://translate.google.com/";
const usage = [
  "Проверка загрузки Google Переводчика с компьютера в LAN. Нужны Chrome и Node.js 22+.",
  "node tools/translate_chrome.mjs --socks5 192.168.10.1:1079 [--runs 4] [--include-tcp] [--json]",
  "node tools/translate_chrome.mjs --direct [--runs 4] [--include-tcp] [--json]",
  "Сравнение с SOCKS5 требует адрес в локальной сети без логина и пароля.",
  "Число серий от 1 до 8. Каждая пара открытий использует новый временный профиль.",
  "Флаг --include-tcp добавляет прямое подключение без QUIC. --json выводит все замеры."
].join("\n");

function localProxy(value) {
  const match = /^([0-9.]+):([1-9]\d{0,4})$/.exec(value || "");
  if (!match || !isIPv4(match[1]) || Number(match[2]) > 65535) return false;
  const [a,b] = match[1].split(".").map(Number);
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}

export function parse(argv) {
  if (!argv.length || (argv.length === 1 && argv[0] === "--help")) return null;
  const seen = new Set();
  const options = {runs:4, modes:["direct"], json:false};
  for (let i=0; i<argv.length; i++) {
    const key = argv[i];
    if (seen.has(key)) throw Error("arguments");
    seen.add(key);
    if (key === "--direct") continue;
    if (key === "--socks5" && localProxy(argv[i+1])) {
      options.proxy = argv[++i];
      options.modes.push("socks5");
    } else if (key === "--runs" && /^[1-8]$/.test(argv[i+1])) {
      options.runs = Number(argv[++i]);
    } else if (key === "--include-tcp") options.modes.push("tcp");
    else if (key === "--json") options.json = true;
    else throw Error("arguments");
  }
  if (seen.has("--direct") === seen.has("--socks5")) throw Error("arguments");
  return options;
}

export function order(modes, index) {
  // Rotate who visits first. For three modes also alternate the direction.
  const shift = index % modes.length;
  const row = [...modes.slice(shift), ...modes.slice(0, shift)];
  if (modes.length === 3 && Math.floor(index / 3) % 2) row.push(row.splice(1,1)[0]);
  return row;
}

// Executed in the temporary tab. Only timings, status and visibility leave it.
function navigation() {
  const n = performance.getEntriesByType("navigation")[0];
  const elapsed = (start, end) => start > 0 && end > start ? Math.round(end - start) : null;
  const ms = value => value > 0 ? Math.round(value) : null;
  const ready = Array.from(document.querySelectorAll("textarea")).some(input => {
    const box = input.getBoundingClientRect();
    return !input.disabled && box.width > 0 && box.height > 0 && getComputedStyle(input).visibility === "visible";
  });
  const result = {origin:location.origin, start:performance.timeOrigin, ready};
  if (n?.loadEventEnd > 0) result.timing = {
    http:n.responseStatus, protocol:n.nextHopProtocol || null,
    dns_ms:elapsed(n.domainLookupStart, n.domainLookupEnd),
    tcp_ms:elapsed(n.connectStart, n.secureConnectionStart || n.connectEnd),
    tls_ms:elapsed(n.secureConnectionStart, n.connectEnd),
    first_byte_ms:ms(n.responseStart), html_ms:ms(n.responseEnd),
    paint_ms:ms(performance.getEntriesByName("first-contentful-paint")[0]?.startTime),
    interactive_ms:ms(n.domInteractive), load_ms:ms(n.loadEventEnd),
    resources:performance.getEntriesByType("resource").length
  };
  return result;
}

function declineOptional() {
  if (location.origin !== "https://consent.google.com") return false;
  const labels = ["Отклонить все", "Reject all", "Alle ablehnen", "Tout refuser", "Rechazar todo"];
  const button = Array.from(document.querySelectorAll("button")).find(b =>
    labels.includes(b.innerText.trim()) && !b.disabled && b.getBoundingClientRect().width > 0);
  if (!button) return false;
  button.click();
  return true;
}

class VisitError extends Error {}

async function visit({call, ev}, url, deadlineMs) {
  const previous = await ev("performance.timeOrigin");
  const deadline = performance.now() + deadlineMs;
  const response = await call("Page.navigate", {url});
  if (response.errorText) throw new VisitError("network");
  let consent = false, missing = false;
  while (performance.now() < deadline) {
    await delay(80);
    let sample;
    try {
      sample = await ev("(" + navigation.toString() + ")()");
    } catch {
      continue; // execution context is replaced on a redirect
    }
    if (!sample || sample.start === previous || !sample.timing) continue;
    if (sample.origin === "https://consent.google.com" && url === site) {
      // Only decline optional cookies. A consent screen is never a successful visit.
      if (!consent && !await ev("(" + declineOptional.toString() + ")()")) throw new VisitError("consent");
      consent = true;
      continue;
    }
    if (sample.origin !== new URL(url).origin) throw new VisitError("redirect");
    if (sample.timing.http !== 200) {
      const http = sample.timing.http;
      throw new VisitError(Number.isInteger(http) && http >= 100 && http <= 599 ? "http_" + http : "status");
    }
    if (!sample.ready) {
      missing = true;
      continue;
    }
    return {...sample.timing, consent};
  }
  throw new VisitError(missing ? "no_input" : "timeout");
}

export async function openingPair(session, url=site, deadlineMs=30000) {
  // Loopback is used only by the offline test. The CLI exposes no URL option.
  if (url !== site && !/^http:\/\/127\.0\.0\.1:\d+\/[a-z]*$/.test(url)) throw Error("target");
  const row = {};
  await session.call("Page.enable");
  for (const phase of ["cold","warm"]) {
    try {
      row[phase] = await visit(session, url, deadlineMs);
    } catch (error) {
      row[phase] = {error:error instanceof VisitError ? error.message : "browser"};
      break; // a revisit requires a successful first load
    }
  }
  return row;
}

function median(samples) {
  const nums = samples.filter(Number.isFinite).sort((a,b) => a-b);
  if (!nums.length) return null;
  return (nums[(nums.length - 1) >> 1] + nums[nums.length >> 1]) / 2;
}

export function summarize(rows) {
  const output = [];
  for (const mode of new Set(rows.map(r => r.mode))) {
    for (const phase of ["cold","warm"]) {
      const group = rows.filter(r => r.mode === mode).map(r => r[phase]);
      const successes = group.filter(r => r && !r.error);
      const metrics = {};
      for (const key of ["first_byte_ms","html_ms","paint_ms","interactive_ms","load_ms"]) {
        metrics[key] = median(successes.map(r => r[key]));
      }
      const errors = group.filter(r => !r || r.error).map(r => r?.error || "skipped");
      output.push({mode, phase, passed:successes.length, total:group.length, errors,
        protocols:[...new Set(successes.map(r => r.protocol).filter(Boolean))], ...metrics});
    }
  }
  return output;
}

export function paired(rows) {
  const output = [];
  for (const other of ["socks5", "tcp"]) {
    if (!rows.some(row => row.mode === other)) continue;
    const peers = new Map(rows.filter(r => r.mode === other).map(r => [r.run,r]));
    for (const phase of ["cold","warm"]) {
      const differences = [];
      for (const row of rows.filter(r => r.mode === "direct")) {
        const a = row[phase], b = peers.get(row.run)?.[phase];
        if (Number.isFinite(a?.load_ms) && Number.isFinite(b?.load_ms)) differences.push(a.load_ms - b.load_ms);
      }
      output.push({other, phase, pairs:differences.length, direct_minus_other_ms:median(differences)});
    }
  }
  return output;
}

async function main(argv) {
  let options;
  try {
    options = parse(argv);
  } catch {
    console.error("Некорректные параметры.\n" + usage);
    process.exitCode = 2;
    return;
  }
  if (!options) return console.log(usage);
  const rows = [];
  for (let i=0; i<options.runs; i++) {
    for (const mode of order(options.modes, i)) {
      if (!options.json) console.error("Серия " + (i + 1) + "/" + options.runs + " · " + mode);
      const opts = {proxy:mode === "socks5" ? options.proxy : null, tcp:mode === "tcp"};
      try {
        const pair = await withChrome(client => openingPair(client), opts);
        rows.push({mode, run:i+1, ...pair});
      } catch {
        // Do not export browser logs, machine paths or proxy addresses.
        rows.push({mode, run:i+1, cold:{error:"chrome"}});
      }
    }
  }
  const summary = summarize(rows), comparisons = paired(rows);
  const declined = rows.filter(r => r.cold?.consent || r.warm?.consent).length;
  if (options.json) {
    console.log(JSON.stringify({site, runs:options.runs, summary, comparisons, declined, rows}));
  } else {
    console.log("Медианы в миллисекундах для успешных открытий");
    console.table(summary.map(s => ({
      "Путь":s.mode, "Открытие":s.phase === "cold" ? "первое" : "повторное",
      "Успех":s.passed + "/" + s.total, "Протокол":s.protocols.join(", ") || "—",
      "Первый байт":s.first_byte_ms ?? "—", "HTML":s.html_ms ?? "—",
      "Отрисовка":s.paint_ms ?? "—", "Загрузка":s.load_ms ?? "—",
      "Ошибки":s.errors.join(", ") || "—"
    })));
    if (declined) console.log("Профилей с отказом от необязательных cookie — " + declined + ". Время выбора исключено.");
    for (const pair of comparisons) {
      const phase = pair.phase === "cold" ? "первое" : "повторное";
      console.log("Медиана разницы за " + pair.pairs + " пар · " + phase + " · direct − " + pair.other +
        " · " + (pair.direct_minus_other_ms ?? "—") + " мс");
    }
  }
  if (summary.some(s => s.passed !== s.total)) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main(process.argv.slice(2));
}
