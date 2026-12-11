"use strict";
const el = id => document.getElementById(id);
const names = { main: "Основной", backup: "Резервный" };
const channels = {};
let token = "", timer, busy = false, sequence = 0;

for (const [key, name] of Object.entries(names)) {
  const card = el("channel").content.firstElementChild.cloneNode(true);
  card.querySelector("h2").textContent = name;
  channels[key] = card;
  el("channels").append(card);
}

function message(text) {
  el("notice").textContent = text;
  el("notice").hidden = !text;
}

function signedOut() {
  token = "";
  sequence++;
  clearTimeout(timer);
  el("config").reset();
  el("result").textContent = "";
  el("dashboard").hidden = el("logout").hidden = true;
  el("login").hidden = false;
  el("password").focus();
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

function display(data) {
  token = data.csrf;
  el("dashboard").hidden = el("logout").hidden = false;
  el("login").hidden = true;
  const current = data.running && {vlmain:"main", vlbackup:"backup"}[data.active];
  const setup = !data.main.host || !data.backup.host;
  el("channels").hidden = setup;
  el("form-title").textContent = setup ? "Подключить серверы" : "Изменить серверы";
  el("hint").textContent = setup
    ? "Вставьте две ссылки vless:// на серверы с разными IP-адресами. Резервный канал включится при сбое основного."
    : "Чтобы заменить один сервер, вставьте его новую ссылку. Второе поле оставьте пустым.";
  el("active").textContent = setup ? "Нужна настройка" : current ? names[current] : (data.running ? "Нет канала" : "Служба остановлена");
  el("active").dataset.ok = setup ? "" : Boolean(current);
  el("rail").textContent = data.rail || "—";
  el("wan").textContent = data.wan || "—";
  el("recover").textContent = data.recover == null ? "—" : data.recover === 0 ? "Сразу" : "Через " + data.recover + " с";
  for (const [key, card] of Object.entries(channels)) {
    const item = data[key];
    el(key).required = !item.host;
    const ok = data.running ? item.ok : null;
    card.classList.toggle("active", current === key);
    const state = card.querySelector(".state");
    state.dataset.ok = ok;
    state.textContent = ok == null ? "Нет данных" : ok ? "Доступен" : "Недоступен";
    card.querySelector(".address").textContent = item.host ? item.host + ":" + item.port : "Не настроен";
    card.querySelector(".transport").textContent = [item.type, item.security].filter(Boolean).join(" · ").toUpperCase();
    card.querySelector(".ms").textContent = ok && item.ms != null ? item.ms + " мс" : "—";
  }
  el("timestamp").textContent = "Обновлено " + new Date().toLocaleTimeString("ru-RU");
  canSubmit();
}

async function refresh() {
  clearTimeout(timer);
  const n = ++sequence;
  try {
    const state = await api("status");
    if (n !== sequence || !state) return;
    message("");
    display(state);
  } catch (_) {
    if (n !== sequence) return;
    message("Нет связи с панелью. Данные могут быть устаревшими.");
  }
  if (n === sequence) timer = setTimeout(refresh, 5000);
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
  try {
    await api("logout", {});
    message("");
    signedOut();
  } catch (_) {
    message("Не удалось завершить сеанс. Повторите попытку.");
  }
};

function canSubmit() {
  const inputs = [el("main"), el("backup")];
  el("config").querySelector("button").disabled = busy || !inputs.some(x => x.value.trim())
    || inputs.some(x => x.required && !x.value.trim());
}
el("config").oninput = () => {
  el("result").textContent = "";
  canSubmit();
};
el("config").onsubmit = async event => {
  event.preventDefault();
  if (busy) return;
  const result = el("result");
  const request = {main:el("main").value.trim(), backup:el("backup").value.trim()};
  if (!request.main && !request.backup) return;
  sequence++;
  clearTimeout(timer);
  busy = el("logout").disabled = el("main").disabled = el("backup").disabled = true;
  canSubmit();
  result.textContent = "Применяем настройки…";
  delete result.dataset.ok;
  try {
    if (!await api("configure", request)) return;
    el("config").reset();
    result.dataset.ok = true;
    result.textContent = "Настройки сохранены. Проверьте доступность каналов.";
  } catch (e) {
    result.dataset.ok = false;
    result.textContent = e.message;
  } finally {
    busy = el("logout").disabled = el("main").disabled = el("backup").disabled = false;
    canSubmit();
    if (token) refresh();
  }
};
refresh();
