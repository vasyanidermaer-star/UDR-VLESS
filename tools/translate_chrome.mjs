// Client-side timing for a single fixed site. No existing browser sessions or extensions.
import {isIPv4} from "node:net";
import {pathToFileURL} from "node:url";
import {setTimeout as delay} from "node:timers/promises";
import {performance} from "node:perf_hooks";
import {withChrome} from "./chrome_session.mjs";

const site = "https://translate.google.com/";
const usage = [
  "Проверка загрузки Google Переводчика с компьютера в LAN. Нужны Chrome и Node.js 22+.",
  "node tools/translate_chrome.mjs --socks5 192.168.10.1:1079 [--runs 4] [--include-tcp] [--returning] [--json]",
  "node tools/translate_chrome.mjs --direct [--runs 4] [--include-tcp] [--returning] [--json]",
  "Сравнение с SOCKS5 требует адрес в локальной сети без логина и пароля.",
  "Число серий от 1 до 8. Каждая пара открытий использует новый временный профиль.",
  "Флаг --returning сначала проходит экран согласия и перезапускает Chrome с очищенным HTTP-кэшем.",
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
    else if (key === "--returning") options.returning = true;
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

// Executed in the temporary tab. Do not copy any resource URL, name, headers or input.
async function navigation(target, previous, remaining) {
  if (performance.timeOrigin === previous) return null;
  const n = performance.getEntriesByType("navigation")[0];
  const elapsed = (start, end) => start > 0 && end > start ? Math.round(end - start) : null;
  const ms = value => value > 0 ? Math.round(value) : null;
  const hasInput = () => Array.from(document.querySelectorAll("textarea")).some(input => {
    const box = input.getBoundingClientRect();
    return !input.matches(":disabled, [readonly]") && !input.closest("[inert]") &&
      box.width > 0 && box.height > 0 && box.bottom > 0 && box.right > 0 &&
      box.top < innerHeight && box.left < innerWidth &&
      input.checkVisibility({checkOpacity:true, checkVisibilityCSS:true});
  });
  // Sample in the document, without a DevTools round trip per frame. Never
  // infer a frame interval if the input was visible on our very first check.
  let ready = false, observed = Math.round(performance.now()), lastMissing = null;
  if (location.origin === target) {
    await new Promise(resolve => {
      let frame;
      const timer = setTimeout(() => {
        cancelAnimationFrame(frame);
        resolve();
      }, remaining);
      function check() {
        ready = hasInput();
        observed = Math.round(performance.now());
        if (ready || (n?.loadEventEnd && n.responseStatus !== 200)) {
          clearTimeout(timer);
          resolve();
          return;
        }
        lastMissing = observed;
        frame = requestAnimationFrame(check);
      }
      check();
    });
  }
  const result = {origin:location.origin, start:performance.timeOrigin, ready, observed,
    input_gap_ms:ready && lastMissing !== null ? observed - lastMissing : null};
  if (!n?.loadEventEnd) return result;
  const types = ["script", "link", "img", "iframe", "css", "fetch", "xmlhttprequest", "beacon"];
  const resources = performance.getEntriesByType("resource")
    .filter(r => r.responseEnd > 0 && r.responseEnd <= n.loadEventEnd)
    .map(r => ({
      type:types.includes(r.initiatorType) ? r.initiatorType : "other",
      start_ms:Math.round(r.startTime), duration_ms:Math.round(r.duration), end_ms:Math.round(r.responseEnd)
    }));
  result.timing = {
    http:n.responseStatus, protocol:n.nextHopProtocol || null,
    dns_ms:elapsed(n.domainLookupStart, n.domainLookupEnd),
    tcp_ms:elapsed(n.connectStart, n.secureConnectionStart || n.connectEnd),
    tls_ms:elapsed(n.secureConnectionStart, n.connectEnd),
    first_byte_ms:ms(n.responseStart), html_ms:ms(n.responseEnd),
    paint_ms:ms(performance.getEntriesByName("first-contentful-paint")[0]?.startTime),
    interactive_ms:ms(n.domInteractive), load_ms:ms(n.loadEventEnd),
    resources:performance.getEntriesByType("resource").length,
    last_resources:resources.sort((a,b) => b.end_ms - a.end_ms).slice(0,3),
    slowest_resource:resources.sort((a,b) => b.duration_ms - a.duration_ms)[0] ?? null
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

async function visit({call, ev}, url, deadlineMs, returning=false) {
  // timeOrigin + now gives a shared browser clock across documents. Keep the
  // final navigation timing separate from any intermediate consent page.
  const [previous, entered] = await ev("[performance.timeOrigin, performance.timeOrigin + performance.now()]");
  const deadline = performance.now() + deadlineMs;
  const response = await call("Page.navigate", {url});
  if (response.errorText) throw new VisitError("network");
  const target = new URL(url).origin;
  let consent = false, consentSeen = null, consentLoad = null;
  let missing = false, observedPage = null, input = null, inputGap = null;
  for (let attempt = 0; performance.now() < deadline; attempt++) {
    if (attempt) await delay(80);
    const remaining = Math.ceil(deadline - performance.now());
    if (remaining <= 0) break;
    let sample;
    try {
      const args = JSON.stringify([target, previous, remaining]);
      sample = await ev("(" + navigation.toString() + ")(..." + args + ")");
    } catch {
      continue; // execution context is replaced on a redirect
    }
    if (!sample || sample.start === previous) continue;
    // Do not attribute a timestamp from a redirect or the consent page to the translator.
    if (observedPage !== sample.start) {
      observedPage = sample.start;
      input = null;
      inputGap = null;
      missing = false;
    }
    if (sample.ready && input === null) {
      input = sample.observed;
      inputGap = sample.input_gap_ms ?? null;
    }
    if (!sample.timing) continue;
    if (sample.origin === "https://consent.google.com" && url === site) {
      if (returning) throw new VisitError("consent_again");
      // Only decline optional cookies. A consent screen is never a successful visit.
      if (!consent) {
        consentSeen = Math.max(0, Math.round(sample.start - entered + sample.observed));
        consentLoad = sample.timing.load_ms;
        if (!await ev("(" + declineOptional.toString() + ")()")) throw new VisitError("consent");
        consent = true;
      }
      continue;
    }
    if (sample.origin !== target) throw new VisitError("redirect");
    if (sample.timing.http !== 200) {
      const http = sample.timing.http;
      throw new VisitError(Number.isInteger(http) && http >= 100 && http <= 599 ? "http_" + http : "status");
    }
    if (!sample.ready) {
      missing = true;
      continue;
    }
    const before = Math.max(0, Math.round(sample.start - entered));
    return {...sample.timing, input_ms:input, input_gap_ms:inputGap,
      consent, consent_seen_ms:consentSeen, consent_load_ms:consentLoad,
      after_consent_ms:consent ? Math.max(0, before - consentSeen) : null,
      before_document_ms:before,
      total_input_ms:before + input, total_load_ms:before + sample.timing.load_ms};
  }
  throw new VisitError(missing ? "no_input" : "timeout");
}

function checkSite(url) {
  // Loopback is used only by the offline test. The CLI exposes no URL option.
  if (url !== site && !/^http:\/\/127\.0\.0\.1:\d+\/[a-z]*$/.test(url)) throw Error("target");
}

async function timedVisit(session, url, deadlineMs, returning, timeline, phase) {
  // Wall clock for matching router events only. Durations still come from
  // Navigation Timing and performance.now(), even when the clock is adjusted.
  if (!timeline) return visit(session, url, deadlineMs, returning);
  const interval = timeline[phase] = {start_unix_ms:Date.now()};
  try {
    return await visit(session, url, deadlineMs, returning);
  } finally {
    interval.end_unix_ms = Date.now();
  }
}

export async function openingPair(session, url=site, deadlineMs=30000, returning=false, timeline) {
  checkSite(url);
  const row = {};
  await session.call("Page.enable");
  for (const phase of ["cold","warm"]) {
    try {
      row[phase] = await timedVisit(session, url, deadlineMs, returning, timeline, phase);
    } catch (error) {
      row[phase] = {error:error instanceof VisitError ? error.message : "browser"};
      break; // a revisit requires a successful first load
    }
  }
  return row;
}

export async function measurePath({proxy, tcp, returning=false, timeline}, url=site, deadlineMs=30000) {
  checkSite(url);
  let preparation;
  const prepare = async session => {
    await session.call("Page.enable");
    const first = await timedVisit(session, url, deadlineMs, false, timeline, "prepare");
    preparation = {declined:first.consent};
  };
  try {
    const pair = await withChrome(client => openingPair(client, url, deadlineMs, returning, timeline),
      {proxy, tcp, prepare:returning ? prepare : undefined});
    return returning ? {preparation, ...pair} : pair;
  } catch (error) {
    // Don't store browser logs, machine paths, proxy addresses or cookies.
    const reason = error instanceof VisitError ? error.message : "chrome";
    const failed = {cold:{error:returning && !preparation ? "prepare_" + reason : reason}};
    return preparation ? {preparation, ...failed} : failed;
  }
}

function median(samples) {
  const nums = samples.filter(Number.isFinite).sort((a,b) => a-b);
  if (!nums.length) return null;
  return (nums[(nums.length - 1) >> 1] + nums[nums.length >> 1]) / 2;
}

function hasInputGap(timing) {
  const {input_gap_ms:gap, input_ms:input} = timing;
  return Number.isFinite(input) && Number.isFinite(gap) && gap >= 0 && gap <= input;
}

export function summarize(rows) {
  const output = [];
  for (const mode of new Set(rows.map(r => r.mode))) {
    for (const phase of ["cold","warm"]) {
      const group = rows.filter(r => r.mode === mode).map(r => r[phase]);
      const successes = group.filter(r => r && !r.error);
      const metrics = {};
      for (const key of ["first_byte_ms","html_ms","paint_ms","interactive_ms","input_ms","load_ms",
                         "consent_seen_ms","consent_load_ms","after_consent_ms","before_document_ms","total_input_ms","total_load_ms"]) {
        metrics[key] = median(successes.map(r => r[key]));
      }
      // A cached lookup, reused connection or proxy may not expose this phase.
      for (const stage of ["dns", "tcp", "tls"]) {
        const times = successes.map(r => r[stage + "_ms"]).filter(Number.isFinite);
        metrics[stage + "_ms"] = median(times);
        metrics[stage + "_samples"] = times.length;
      }
      const gaps = successes.filter(hasInputGap).map(r => r.input_gap_ms);
      metrics.input_gap_ms = median(gaps);
      metrics.input_gap_samples = gaps.length;
      metrics.input_gap_max_ms = gaps.length ? Math.max(...gaps) : null;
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
      const differences = [], inputs = [], totals = [], totalInputs = [];
      const lows = [], highs = [];
      for (const row of rows.filter(r => r.mode === "direct")) {
        const a = row[phase], b = peers.get(row.run)?.[phase];
        if (a?.error || b?.error || !Number.isFinite(a?.load_ms) || !Number.isFinite(b?.load_ms)) continue;
        differences.push(a.load_ms - b.load_ms);
        if (Number.isFinite(a.input_ms) && Number.isFinite(b.input_ms)) inputs.push(a.input_ms - b.input_ms);
        if ([a.total_input_ms, b.total_input_ms, a.total_load_ms, b.total_load_ms].every(Number.isFinite)) {
          totals.push(a.total_load_ms - b.total_load_ms);
          const delta = a.total_input_ms - b.total_input_ms;
          totalInputs.push(delta);
          // Use the last absent and first visible checks in each document.
          // This describes sampling resolution only, not network variability.
          if (hasInputGap(a) && hasInputGap(b)) {
            lows.push(delta - a.input_gap_ms);
            highs.push(delta + b.input_gap_ms);
          }
        }
      }
      // Do not compare a subset's interval to the median of the full set.
      const range = lows.length > 0 && lows.length === totalInputs.length ? [median(lows),median(highs)] : null;
      output.push({other, phase, pairs:differences.length, direct_minus_other_ms:median(differences),
        input_pairs:inputs.length, direct_minus_other_input_ms:median(inputs),
        total_pairs:totals.length, direct_minus_other_total_input_ms:median(totalInputs),
        input_gap_pairs:lows.length, direct_minus_other_total_input_range_ms:range,
        direct_minus_other_total_ms:median(totals)});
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
      const timeline = options.json ? {} : undefined;
      const pair = await measurePath({proxy:mode === "socks5" ? options.proxy : null,
        tcp:mode === "tcp", returning:options.returning, timeline});
      rows.push({mode, run:i+1, timeline, ...pair});
    }
  }
  const summary = summarize(rows), comparisons = paired(rows);
  const declined = rows.filter(r => r.preparation?.declined || r.cold?.consent || r.warm?.consent).length;
  if (options.json) {
    console.log(JSON.stringify({site, runs:options.runs, returning:!!options.returning, summary, comparisons, declined, rows}));
  } else {
    if (options.returning) console.log("После предварительного посещения · новый процесс Chrome и пустой HTTP-кэш");
    console.log("Страница переводчика · медианы успешных открытий, мс");
    console.table(summary.map(s => ({
      "Путь":s.mode, "Открытие":s.phase === "cold" ? "первое" : "повторное",
      "Успех":s.passed + "/" + s.total, "Протокол":s.protocols.join(", ") || "—",
      "Первый байт":s.first_byte_ms ?? "—", "HTML":s.html_ms ?? "—",
      "Отрисовка":s.paint_ms ?? "—", "Поле ввода":s.input_ms ?? "—", "Загрузка":s.load_ms ?? "—",
      "Ошибки":s.errors.join(", ") || "—"
    })));
    console.log("Этапы соединения · медиана в мс и число открытий с измеримым этапом");
    const timing = (sample, stage) => sample[stage + "_samples"]
      ? sample[stage + "_ms"] + " (" + sample[stage + "_samples"] + "/" + sample.passed + ")" : "—";
    console.table(summary.map(s => ({
      "Путь":s.mode, "Открытие":s.phase === "cold" ? "первое" : "повторное",
      DNS:timing(s,"dns"), TCP:timing(s,"tcp"), TLS:timing(s,"tls")
    })));
    if (declined) console.log("Профилей с отказом от необязательных cookie — " + declined + ".");
    console.log("От начала перехода с учётом промежуточных страниц · медианы, мс");
    console.table(summary.map(s => ({
      "Путь":s.mode, "Открытие":s.phase === "cold" ? "первое" : "повторное",
      "До экрана согласия":s.consent_seen_ms ?? "—", "После экрана":s.after_consent_ms ?? "—",
      "До страницы":s.before_document_ms ?? "—",
      "До поля ввода":s.total_input_ms ?? "—",
      "До полной загрузки":s.total_load_ms ?? "—"
    })));
    console.log("Интервал между последней проверкой без поля ввода и первой с полем, мс");
    console.table(summary.map(s => ({
      "Путь":s.mode, "Открытие":s.phase === "cold" ? "первое" : "повторное",
      "Измерено":s.input_gap_samples + "/" + s.passed, "Медиана":s.input_gap_ms ?? "—",
      "Максимум":s.input_gap_max_ms ?? "—"
    })));
    for (const pair of comparisons) {
      const phase = pair.phase === "cold" ? "первое" : "повторное";
      console.log("Медиана разницы за " + pair.pairs + " пар · " + phase + " · direct − " + pair.other +
        " · поле ввода " + (pair.direct_minus_other_input_ms ?? "—") +
        " мс · полная загрузка " + (pair.direct_minus_other_ms ?? "—") + " мс");
      if (pair.total_pairs) console.log("  От начала перехода · поле ввода " +
        pair.direct_minus_other_total_input_ms + " мс · полная загрузка " + pair.direct_minus_other_total_ms + " мс");
      const range = pair.direct_minus_other_total_input_range_ms;
      if (range) console.log("  Разница до поля с учётом интервалов проверки от " +
        range[0] + " до " + range[1] + " мс" +
        (range[0] <= 0 && range[1] >= 0 ? " · диапазон включает ноль" : ""));
      else if (pair.total_pairs) console.log("  Интервалы проверки известны для " +
        pair.input_gap_pairs + " из " + pair.total_pairs + " пар. Общий диапазон не рассчитан.");
    }
  }
  if (summary.some(s => s.passed !== s.total)) process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main(process.argv.slice(2));
}
