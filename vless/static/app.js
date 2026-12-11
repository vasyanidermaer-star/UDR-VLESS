"use strict";
const el = id => document.getElementById(id);
const names = {main:"Основной", backup:"Резервный"};
const channels = {}, sources = {};
let token = "", timer, busy = false, running = false, sequence = 0;
let previousJob = null;
const tuningIds = {mtu_main:"mtu_main", mtu_backup:"mtu_backup", recover:"recover-input"};
const tuningDirty = new Set();
let tuningSaved = null, toolRunning = false, toolAvailable = false, lastTool = null;

function tuningResult(text, ok = null) {
  const output = el("tuning-result");
  output.textContent = text;
  output.dataset.ok = ok;
}

function tuningButtons() {
  const disabled = busy || running || toolRunning || !tuningSaved;
  el("tuning-fields").disabled = disabled;
  const changed = [...tuningDirty].some(key => el(tuningIds[key]).valueAsNumber !== tuningSaved?.[key]);
  el("tuning-apply").disabled = disabled || !changed ||
    [...tuningDirty].some(key => !el(tuningIds[key]).validity.valid);
  el("tool-fields").disabled = busy || running || toolRunning || !toolAvailable;
  el("tool-bench").disabled = el("tool-diagnostics").disabled = el("tool-fields").disabled;
}

function showTuning(data) {
  el("tuning").hidden = !data.rail;
  tuningSaved = data.rail ? {mtu_main:data.main.mtu, mtu_backup:data.backup.mtu, recover:data.recover} : null;
  toolAvailable = Boolean(data.running && data.main.host && data.backup.host);
  el("tools").hidden = !(data.main.host && data.backup.host);
  if (!tuningSaved) return;
  for (const [key, id] of Object.entries(tuningIds)) {
    if (!tuningDirty.has(key)) el(id).value = tuningSaved[key];
  }
}

function showTool(job) {
  const finished = toolRunning && !job.running;
  toolRunning = job.running;
  const fingerprint = JSON.stringify(job);
  if (lastTool === fingerprint && !finished) return;
  lastTool = fingerprint;
  if (!job.task) return;
  const output = (job.lines || []).join("\n");
  if (job.task === "tuning") {
    if (finished || job.running) {
      tuningDirty.clear();
      if (tuningSaved) for (const [key, id] of Object.entries(tuningIds)) el(id).value = tuningSaved[key];
    }
    tuningResult(output, job.ok);
  } else {
    el("tool-result").hidden = false;
    el("tool-result").textContent = output;
    el("tool-result").dataset.ok = job.ok;
  }
}

async function startTool(path, payload, task) {
  sequence++;
  clearTimeout(timer);
  busy = el("logout").disabled = true;
  buttons();
  if (task === "tuning") tuningResult("Проверяю и сохраняю параметры…");
  else {
    el("tool-result").hidden = false;
    el("tool-result").textContent = "Запускаю…";
    el("tool-result").dataset.ok = "";
  }
  try {
    const data = await api(path, payload);
    if (!data) return;
    toolRunning = true;
    if (task === "tuning") tuningDirty.clear();
  } catch (e) {
    if (task === "tuning") tuningResult(e.message, false);
    else {
      el("tool-result").textContent = e.message;
      el("tool-result").dataset.ok = false;
    }
  } finally {
    busy = el("logout").disabled = false;
    buttons();
    if (token) refresh();
  }
}

function message(text) {
  el("notice").textContent = text;
  el("notice").hidden = !text;
}

function result(text, ok = null, waiting = false) {
  const output = el("result");
  output.textContent = text;
  output.dataset.ok = ok;
  output.toggleAttribute("data-running", waiting);
}

async function api(path, body) {
  const signal = new AbortController();
  const timeout = setTimeout(() => signal.abort(), body ? 90000 : 12000);
  try {
    const options = {cache:"no-store", mode:"same-origin", signal:signal.signal};
    if (body) Object.assign(options, {method:"POST", body:JSON.stringify(body),
      headers:{"Content-Type":"application/json", "X-CSRF":token}});
    const res = await fetch("/api/" + path, options);
    const data = await res.json();
    if (res.status === 401 && path !== "login") {
      const expired = Boolean(token);
      signedOut();
      message(expired ? "Сеанс истёк. Войдите заново." : "");
      return null;
    }
    if (!res.ok) throw new Error(data.error || "Ошибка запроса.");
    return data;
  } finally {
    clearTimeout(timeout);
  }
}

function editor(key, name) {
  const block = el("source").content.firstElementChild.cloneNode(true);
  const get = css => block.querySelector(css);
  const link = get(".link-block input"), ssh = get(".ssh");
  link.id = key;
  block.id = key + "-editor";
  get("legend").textContent = name;
  get(".switch").setAttribute("aria-label", "Способ подключения · " + name);
  const fields = {};
  for (const input of block.querySelectorAll("[data-name]")) {
    fields[input.dataset.name] = input;
    input.id = key + "-" + input.dataset.name;
  }
  const logHint = get(".log-hint");
  logHint.id = key + "-logs-hint";
  fields.logs.setAttribute("aria-describedby", logHint.id);
  function resetOptions() {
    fields.logs.checked = false;
    fields.bbr.value = "system";
  }
  const scan = get(".scan"), info = get(".scan-result"), connection = get(".connection");
  // Only trust a scan for this exact SSH host and port. An outstanding scan
  // may return after a role was edited, switched to a URL, or signed out.
  let verified = null, version = 0, scanning = false;
  function invalidate() {
    verified = null;
    version++;
    scanning = false;
    el("confirm").checked = false;
    fields.password.value = "";
    connection.hidden = connection.disabled = info.hidden = true;
    info.replaceChildren();
  }
  function select(vps) {
    invalidate();
    resetOptions();
    link.value = "";
    ssh.disabled = ssh.hidden = !vps;
    link.disabled = get(".link-block").hidden = vps;
    get(".link-mode").setAttribute("aria-pressed", !vps);
    get(".vps-mode").setAttribute("aria-pressed", vps);
    if (!running && !busy) result("");
    buttons();
  }
  const endpoint = () => ({host:fields.host.value.trim(), ssh_port:fields.ssh_port.valueAsNumber});
  const matches = target => target && target.host === endpoint().host && target.ssh_port === endpoint().ssh_port;
  const valid = field => Boolean(field.value.trim()) && field.validity.valid;
  const canScan = () => !scanning && valid(fields.host) && valid(fields.ssh_port);
  fields.host.oninput = fields.ssh_port.oninput = () => {
    invalidate();
    resetOptions();
  };
  get(".link-mode").onclick = () => {if (!ssh.hidden) select(false);};
  get(".vps-mode").onclick = () => {if (ssh.hidden) select(true);};
  scan.onclick = async () => {
    if (busy || running || toolRunning || !canScan()) return;
    invalidate();
    const attempt = version, target = endpoint();
    scanning = true;
    result("");
    buttons();
    try {
      const data = await api("vps/scan", target);
      if (!data || attempt !== version || !matches(target)) return;
      if (!data.ip || !data.fingerprint) throw new Error("Не удалось получить ключ SSH.");
      verified = {...target, ip:data.ip, fingerprint:data.fingerprint};
      const title = document.createElement("strong"), code = document.createElement("code");
      title.textContent = data.ip + (data.known ? " · Ключ SSH совпадает" : " · Сверьте ключ SSH");
      code.textContent = data.fingerprint;
      info.dataset.ok = data.known ? "true" : "";
      info.replaceChildren(title, code);
      info.hidden = connection.hidden = connection.disabled = false;
    } catch (e) {
      if (attempt !== version) return;
      info.textContent = e.message;
      info.dataset.ok = false;
      info.hidden = false;
    } finally {
      if (attempt === version) {
        scanning = false;
        buttons();
      }
    }
  };
  el("sources").append(block);
  return {
    link, fields,
    reset:() => select(false),
    isVps:() => !ssh.hidden,
    checked:() => Boolean(matches(verified)),
    ready() {
      scan.textContent = scanning ? "Проверяем SSH…" : verified ? "Проверить SSH ещё раз" : "Проверить SSH";
      scan.disabled = !canScan();
      if (ssh.hidden) return !link.required || valid(link);
      return this.checked() && valid(fields.user) && valid(fields.port) && valid(fields.sni);
    },
    payload() {
      if (ssh.hidden) return link.value.trim();
      return {...verified, user:fields.user.value.trim(), password:fields.password.value,
              port:fields.port.valueAsNumber, sni:fields.sni.value.trim(),
              logs:fields.logs.checked, bbr:fields.bbr.value === "bbr"};
    }
  };
}

for (const [key, name] of Object.entries(names)) {
  const card = el("channel").content.firstElementChild.cloneNode(true);
  card.querySelector("h2").textContent = name;
  channels[key] = card;
  el("channels").append(card);
  sources[key] = editor(key, name);
}

function clearSecrets() {
  for (const source of Object.values(sources)) {
    source.fields.password.value = source.link.value = "";
  }
  el("confirm").checked = false;
}

function resetEditors() {
  el("config").reset();
  for (const source of Object.values(sources)) source.reset();
}

function signedOut() {
  token = "";
  sequence++;
  clearTimeout(timer);
  running = false;
  previousJob = null;
  toolRunning = false;
  lastTool = null;
  toolAvailable = false;
  tuningSaved = null;
  tuningDirty.clear();
  el("tuning").reset();
  tuningResult("");
  el("tool-result").textContent = "";
  el("tool-result").hidden = true;
  resetEditors();
  clearSecrets();
  result("");
  el("dashboard").hidden = el("logout").hidden = true;
  el("login").hidden = false;
  el("password").focus();
}

function buttons() {
  const edits = Object.values(sources), servers = edits.filter(s => s.isVps());
  const install = servers.length > 0;
  const ready = edits.map(s => s.ready()).every(Boolean);
  el("editors").disabled = busy || running || toolRunning;
  el("install-info").hidden = !install;
  el("confirm").disabled = !servers.every(s => s.checked());
  el("confirm-label").querySelector("span").textContent = servers.length === 1
    ? "Я сверил отпечаток ключа SSH и разрешаю установить Xray на этот VPS."
    : "Я сверил оба отпечатка SSH и разрешаю установить Xray на оба VPS.";
  el("apply").textContent = install ? "Установить и подключить" : "Применить";
  el("apply").disabled = busy || running || toolRunning || !ready ||
    (install ? !el("confirm").checked : !edits.some(s => s.link.value.trim()));
  tuningButtons();
}

function display(data) {
  token = data.csrf;
  el("dashboard").hidden = el("logout").hidden = false;
  el("login").hidden = true;
  const current = data.running && {vlmain:"main", vlbackup:"backup"}[data.active];
  const setup = !data.main.host || !data.backup.host;
  el("channels").hidden = setup;
  showTuning(data);
  el("form-title").textContent = setup ? "Подключить серверы" : "Изменить серверы";
  el("hint").textContent = setup
    ? "Вставьте ссылки или настройте VPS по SSH. Для основного и резервного каналов нужны разные IPv4."
    : "Если меняете один сервер, оставьте поле ссылки второго сервера пустым.";
  el("active").textContent = setup ? "Нужна настройка" : current ? names[current] : (data.running ? "Нет канала" : "Служба остановлена");
  el("active").dataset.ok = setup ? "" : Boolean(current);
  el("rail").textContent = data.rail || "—";
  el("wan").textContent = data.wan || "—";
  el("recover").textContent = data.recover == null ? "—" : data.recover === 0 ? "Сразу" : "Через " + data.recover + " с";
  for (const [key, card] of Object.entries(channels)) {
    const item = data[key];
    sources[key].link.required = !item.host;
    const ok = data.running ? item.ok : null;
    card.classList.toggle("active", current === key);
    const state = card.querySelector(".state");
    state.dataset.ok = ok;
    state.textContent = ok == null ? "Нет данных" : ok ? "Доступен" : "Недоступен";
    card.querySelector(".address").textContent = item.host ? item.host + ":" + item.port : "Не настроен";
    card.querySelector(".transport").textContent = [item.type, item.security].filter(Boolean).join(" · ").toUpperCase();
    card.querySelector(".ms").textContent = ok && item.ms != null ? item.ms + " мс" : "—";
    const mtu = card.querySelector(".mtu-details");
    mtu.textContent = "MTU: " + (item.mtu ?? "—") + " · интерфейс: " + (item.mtu_actual ?? "—");
    mtu.dataset.ok = item.mtu_actual == null ? "" : item.mtu_actual === item.mtu;
  }
  el("timestamp").textContent = "Обновлено " + new Date().toLocaleTimeString("ru-RU");
}

function displayJob(job) {
  const started = job.running && !running;
  const finished = running && !job.running;
  const changed = !previousJob || previousJob.ok !== job.ok || previousJob.message !== job.message;
  previousJob = job;
  running = job.running;
  if (started) clearSecrets();
  if (finished && job.ok) resetEditors();
  if (running) result(job.message || "Устанавливаем Xray…", null, true);
  else if (finished || (changed && job.ok != null)) {
    result(job.message || (job.ok ? "Настройки сохранены." : "Проверьте состояние серверов."), job.ok);
  }
}

async function refresh() {
  clearTimeout(timer);
  const n = ++sequence;
  try {
    const state = await api("status");
    if (n !== sequence || !state) return;
    const job = await api("vps/job");
    if (n !== sequence || !job) return;
    const tool = await api("tools/job");
    if (n !== sequence || !tool) return;
    message("");
    display(state);
    displayJob(job);
    showTool(tool);
    buttons();
  } catch (_) {
    if (n !== sequence) return;
    message("Нет связи с панелью. Данные могут быть устаревшими.");
  }
  if (n === sequence) timer = setTimeout(refresh, (running || toolRunning) ? 2000 : 5000);
}

el("login").onsubmit = async event => {
  event.preventDefault();
  const submit = el("login").querySelector("button");
  submit.disabled = true;
  try {
    await api("login", {user:el("user").value, password:el("password").value});
    await refresh();
  } catch (e) {
    message(e.message);
  } finally {
    el("password").value = "";
    submit.disabled = false;
  }
};

el("logout").onclick = async () => {
  sequence++;
  clearTimeout(timer);
  clearSecrets();
  buttons();
  try {
    await api("logout", {});
    message("");
    signedOut();
  } catch (_) {
    message("Не удалось завершить сеанс. Повторите попытку.");
    if (token) timer = setTimeout(refresh, 5000);
  }
};

el("config").oninput = event => {
  if (event.target !== el("confirm")) el("confirm").checked = false;
  result("");
  buttons();
};
el("config").onsubmit = async event => {
  event.preventDefault();
  buttons();
  if (el("apply").disabled) return;
  const install = Object.values(sources).some(s => s.isVps());
  const request = {main:sources.main.payload(), backup:sources.backup.payload()};
  sequence++;
  clearTimeout(timer);
  clearSecrets();
  busy = el("logout").disabled = true;
  buttons();
  result(install ? "Запускаем установку…" : "Применяем настройки…", null, true);
  try {
    const data = await api(install ? "vps/setup" : "configure", request);
    if (!data) return;
    if (install) {
      running = true;
      result("Устанавливаем Xray…", null, true);
    } else {
      resetEditors();
      result("Настройки сохранены. Проверьте доступность каналов.", true);
    }
  } catch (e) {
    result(e.message, false);
  } finally {
    busy = el("logout").disabled = false;
    buttons();
    if (token) refresh();
  }
};
el("tuning").oninput = event => {
  const key = Object.keys(tuningIds).find(k => tuningIds[k] === event.target.id);
  if (!key || !tuningSaved) return;
  if (event.target.valueAsNumber === tuningSaved[key]) tuningDirty.delete(key);
  else tuningDirty.add(key);
  tuningResult("");
  tuningButtons();
};
el("tuning").onsubmit = event => {
  event.preventDefault();
  tuningButtons();
  if (el("tuning-apply").disabled) return;
  const request = Object.fromEntries([...tuningDirty]
    .filter(key => el(tuningIds[key]).valueAsNumber !== tuningSaved[key])
    .map(key => [key, el(tuningIds[key]).valueAsNumber]));
  startTool("tuning", request, "tuning");
};
function launchTest(tool) {
  tuningButtons();
  if (el("tool-bench").disabled) return;
  startTool("tools/run", {tool, role:el("tool-role").value, streams:Number(el("tool-streams").value),
    mib:Number(el("tool-mib").value)}, tool);
}
el("tool-bench").onclick = () => launchTest("bench");
el("tool-diagnostics").onclick = () => launchTest("diagnostics");
refresh();
