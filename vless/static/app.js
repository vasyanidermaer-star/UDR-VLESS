"use strict";
const language = document.documentElement.lang === "en" ? "en" : "ru";
const locale = language === "en" ? "en-GB" : "ru-RU";
const el = id => document.getElementById(id);
const extraRoles = Array.from({length:6}, (_, i) => "extra" + (i + 1));
const names = {main:"Основной", backup:"Резервный",
  ...Object.fromEntries(extraRoles.map((role, i) => [role, "Доп. резерв " + (i + 1)]))};
const devices = {main:"vlmain", backup:"vlbackup",
  ...Object.fromEntries(extraRoles.map((role, i) => [role, "vlex" + (i + 1)]))};
const deviceFor = (role, data = latest) => data?.tun_devices?.[role] || devices[role];
const roleByDevice = (dev, data = latest) => primaryRoles(data).find(key => deviceFor(key,data) === dev);
const primaryRoles = data => data?.single ? ["main"] : ["main", "backup", ...extraRoles.filter(key => data?.[key])];
const primaryChoices = data => primaryRoles(data).filter(key => !data?.route_only?.includes(key));
// A VLESS record reports its Xray network. Other clients report a protocol
// name. Use only these public fields, never links, host names or credentials.
function tunnelType(item) {
  const type = item?.type;
  if (["tcp","ws","grpc","xhttp","httpupgrade","VLESS"].includes(type)) return "VLESS";
  if (isNexusChannel(item)) return "Nexus · QUIC / HTTP/3";
  return ["Hysteria 2","WireGuard","AmneziaWG","SOCKS5","HTTP CONNECT","HTTPS CONNECT"].includes(type) ? type : "";
}
function routeType(slot, role, data = latest) {
  if (!role) return "";
  const primary = slot === "primary";
  if (primary && data?.connection_group) return "Выход группы";
  const node = data?.channel_catalog?.[slot]?.channels?.[role];
  return tunnelType(primary ? data?.[role] : node) || "Туннель";
}
function interfaceLabel(dev, data = latest) {
  const role = dev && roleByDevice(dev, data);
  return role ? routeType("primary",role,data) : "Туннель";
}
function routingLive(data) {
  const paused = data.traffic_mode?.phase;
  const active = data.running && roleByDevice(data.active,data);
  const output = el("rt-active"), other = el("rt-other");
  const group = Boolean(data.connection_group);
  const wan = paused === "direct" || data.emergency_wan;
  const transition = ["pausing","resuming","expired"].includes(paused);
  const role = !wan && !transition && !group && active;
  const text = wan ? (data.emergency_wan ? "Аварийный WAN" : "Напрямую через WAN") :
    transition ? "Переключение…" : !data.running ? "Нет данных" :
    !active ? (data.kill_switch === true ? "Нет канала · блокировка" : "Нет канала") :
    group ? "Выход группы" : routeType("primary",role,data) + " · " + names[role];
  if (output.textContent !== text) output.textContent = text;
  output.dataset.ok = !data.running || transition || wan || group ? "" :
    !role || data[role]?.ok === false || data.kill_switch === false ? "false" :
    data[role]?.ok && data.kill_switch === true ? "true" : "";
  const otherRole = role === "main" ? "backup" : "main";
  el("rt-other-wrap").hidden = !role || data.single || !data[otherRole]?.host;
  const standby = el("rt-other-wrap").hidden ? "" : routeType("primary",otherRole,data)
    + (data[otherRole].ok === false ? " · " + "Недоступен" : "");
  const caption = standby ? names[otherRole] : "";
  if (other.textContent !== standby) other.textContent = standby;
  if (el("rt-other-role").textContent !== caption) el("rt-other-role").textContent = caption;
}
let profileNames = {};
function readableProfile(slot, base) {
  const row=profileNames[slot];
  return [base || (slot==="primary" ? "Основной" : "Профиль " + slot), row?.label, row?.alias].filter(Boolean).join(" · ");
}
function channelName(slot, role) {
  const custom=profileNames[slot]?.channels?.[role];
  return custom && names[role] ? names[role]+" · "+custom : names[role];
}
function channelOptions(select, roles, operator = false, slot = "primary") {
  const values = operator ? [...roles, "auto"] : roles;
  const signature=JSON.stringify([values,profileNames[slot]?.channels]);
  if (select.dataset.optionsKey===signature && Array.from(select.options, o => o.value).join(",") === values.join(",")) return;
  select.dataset.optionsKey=signature;
  const old = select.value;
  select.replaceChildren(...values.map(key => new Option(key === "auto" ? "Отменить приоритет" :
    key === "wan" ? "WAN" : key === "all" ? "Все туннели" : channelName(slot,key), key)));
  if (values.includes(old)) select.value = old;
}
function syncStandbys(data) {
  for (const key of extraRoles) {
    const device = devices[key];
    if (!data?.[key]) {
      channels[key]?.remove(); delete channels[key];
      el(device + "-rates")?.closest(".metric")?.remove();
    } else if (!channels[key]) {
      const card = el("channel").content.firstElementChild.cloneNode(true);
      card.querySelector("h2").textContent = names[key];
      channels[key] = card;
      el("channels").append(card);
      const sample = el("vlbackup-rates").closest(".metric"), graph = sample.cloneNode(true);
      for (const element of graph.querySelectorAll("[id]")) element.id = element.id.replace("vlbackup", device);
      graph.querySelector("h3").textContent = names[key] + " · " + device;
      graph.querySelector("svg").setAttribute("aria-label", names[key] + " · скорость");
      sample.parentElement.append(graph);
    }
  }
}
const channels = {}, sources = {};
let token = "", timer, busy = false, running = false, sequence = 0;
let previousJob = null;
let toolRunning = false, previousTool = "", tuningSaved = null, latest = null;
let profileView = null, profileLoading = false;
const checkIds = {min_dwell:"min-dwell", check_rx_min:"check-rx", check_max_age:"check-age"};
const checkDefaults = {recover:60, min_dwell:0, check_rx_min:0, check_max_age:60};
const seriesFields = {
  network_interval:["Период серии, с",0,600,0,30],
  network_samples:["Соединений в серии",3,10,5,3],
  network_bad:["Плохих серий подряд",1,10,3,3],
  network_loss:["Неудачные соединения TLS, %",0,100,40,40],
  network_ms:["Медиана задержки TLS, мс",0,2000,0,0],
  retry_after:["Первая ступень после, с",0,3600,0,120],
  retry_every:["Первая ступень, интервал в с",5,300,30,30],
  retry_late_after:["Вторая ступень после, с",60,86400,600,600],
  retry_late_every:["Вторая ступень, интервал в с",5,600,60,60],
  doh_check:["Проверять DoH раз в минуту",0,1,0,1,["Выключено","Включено"]],
  check_target:["Цели проверки HTTPS",0,5,0,4,["1.1.1.1 → 8.8.8.8","8.8.8.8 → 1.1.1.1","1.1.1.1","8.8.8.8","1.1.1.1 → 8.8.8.8 → 9.9.9.9","9.9.9.9"]]
};
const compatibleChecks = {recover:600, min_dwell:120, check_rx_min:65536, check_max_age:60};
const checkNumber = field => field.tagName === "SELECT" ? Number(field.value) : field.valueAsNumber;
for (const [k,[title,min,max,normal,compat,values]] of Object.entries(seriesFields)) {
  checkDefaults[k] = normal;
  compatibleChecks[k] = compat;
  checkIds[k] = k.replaceAll("_","-");
  for (const prefix of ["","profile-"]) {
    const item = document.createElement("label"), field = document.createElement(values ? "select" : "input");
    field.id = prefix + checkIds[k];
    if (values) values.forEach((value,i) => field.add(new Option(value,String(i))));
    else Object.assign(field, {type:"number",min,max,step:1,required:true});
    field.value = normal;
    item.append(title,field);
    el(prefix + "network-fields").append(item);
  }
}
const extraChecks = {...checkIds, recover:"recover"};
function targetGroup(prefix, data) {
  const count = data?.custom_target_count;
  el(prefix + "check-target").options[4].text = count ? "Адреса из CLI" + " · " + count : seriesFields.check_target[5][4];
}
function validateSeries(prefix) {
  const interval = el(prefix + "network-interval");
  interval.setCustomValidity(interval.valueAsNumber > 0 && interval.valueAsNumber < 15 ?
    "Укажите 0 или период серии от 15 секунд." : "");
  const first = el(prefix + "retry-after"), late = el(prefix + "retry-late-after");
  late.setCustomValidity(first.valueAsNumber >= late.valueAsNumber ? "Второй порог ожидания должен быть больше первого." : "");
}
for (const prefix of ["","profile-"]) for (const [mode,settings] of [["compat",compatibleChecks],["classic",checkDefaults]]) {
  el(prefix + "checks-" + mode).onclick = () => {
    const ids = prefix ? {...extraChecks, latency_limit_ms:"latency", loss_limit_pct:"loss"} : tuningIds;
    for (const [key,value] of Object.entries({...settings,latency_limit_ms:0,loss_limit_pct:0})) {
      const field = el(prefix + ids[key]);
      if (field.disabled) continue;
      field.value = value;
      field.dispatchEvent(new Event("input",{bubbles:true}));
    }
  };
}
function checkThreshold(id) {
  const field = el(id);
  field.setCustomValidity(field.valueAsNumber > 0 && field.valueAsNumber < 16384 ?
    "Укажите 0 или не менее 16384 байт." : "");
}
const tuningIds = {...checkIds, mtu_main:"mtu_main", mtu_backup:"mtu_backup", recover:"recover-input",
  preferred:"preferred-input", latency_limit_ms:"latency-limit", loss_limit_pct:"loss-limit"};
const tuningDirty = new Set();
let trafficRequest = null, directPlan = null;
const occupied = () => busy || running || toolRunning || Boolean(trafficRequest);
const dnsBools = ["intercept","router","block_dot","cloud","mac_exempt","doh_backoff"];
const dnsStrings = ["mode","intercept_target","primary","primary_host","secondary","secondary_host","clients",
  "encrypted_ips","cloud_domains","cloud_ip","cloud_host"];
let dnsSaved = null, dnsDirty = false, dnsTag = null;
const cnKeys = ["geoip_cn","geourl_cn"];
const rtKeys = ["mode","router_pbr","native_scope","list_path","list_urls","direct_domains","tunnel_domains",
  "direct_subnets","tunnel_subnets","tunnel_clients","devices","extra_subnets","extra_mode"];
const rtCodes = "ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws xk ye yt za zm zw".split(" ");
const countryNames = typeof Intl.DisplayNames === "function" ? new Intl.DisplayNames([language], {type:"region"}) : null;
const alternateNames = countryNames && new Intl.DisplayNames([language === "en" ? "ru" : "en"], {type:"region"});
const countryName = code => countryNames ? countryNames.of(code.toUpperCase()) : code.toUpperCase();
let rtSaved = null, rtDirty = false, rtBusy = false, rtTag = null;
const countryInputs = new Map();
for (const code of rtCodes.sort((a,b)=>countryName(a).localeCompare(countryName(b),language))) {
  const label=document.createElement("label"), input=document.createElement("input"), span=document.createElement("span");
  input.type="checkbox"; input.value=code;
  span.textContent=countryName(code)+" ("+code.toUpperCase()+")";
  label.dataset.search = [code, countryName(code), alternateNames?.of(code.toUpperCase())].join(" ").toLowerCase();
  label.append(input,span); el("rt-countries").append(label); countryInputs.set(code,input);
}
function filterCountries() {
  const query = el("rt-country-search").value.toLowerCase().trim();
  for (const input of countryInputs.values()) {
    const label = input.parentElement;
    label.hidden = !label.dataset.search.includes(query);
  }
}
el("rt-country-search").oninput = filterCountries;

// The interface is an input selector. Only the server can resolve an exit
// to an actual TUN or a mark, after validating current routes and health.
const vpnTypes = {wireguard:"WireGuard Server", teleport:"Teleport", ipsec:"IPsec",
  site:"Site-to-Site", openvpn:"OpenVPN", tunnel:"VPN"};
function vpnSource(text, selected = "") {
  const match = /^((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:\/([1-9][0-9]?))?(?:@([a-z][a-z0-9]{1,14}))?$/.exec(text);
  if (!match) throw Error();
  const bytes = match[1].split("."), bits = Number(match[2] || 32), dev = match[3] || selected;
  if (bits > 32 || bytes.some(o=>Number(o)>255 || String(Number(o))!==o) ||
      (selected && dev!==selected) || (dev && !/^(?:wgsrv|wgserver|tlprt|wgsts|wgs2s|wgsite|wgsm|wgmesh|s2s|vti|ipsec|xfrm|vtun|ovpnsrv|ovpns|ovpns2s|openvpn|wg|tun|ppp|tailscale)[0-9]+$/.test(dev)))
    throw Error();
  const network = bytes.map((o,i) => Number(o) & (255 << Math.min(8,Math.max(0,8*(i+1)-bits)))).join(".");
  return network + "/" + bits + (dev ? "@" + dev : "");
}

// Exit choices are draft routing settings, edited and saved with the
// same ETag as the rest of the form. Never use a role name as a server ID.
const exitEditor = (() => {
  const box = el("exit-editor"), input = el("exit-values"), target = el("exit-target");
  const list = el("exit-items"), search = el("exit-search"), routes = el("exit-routes");
  const chosen = new Set(), labels = new Map(), added = {domain:new Set(),list:new Set(),vpn:new Set()};
  let rows = [], kind = "domain", itemsKey = "", routesKey = "", optionsKey = "";
  const split = text => text.trim().split(/[\s,]+/).filter(Boolean);
  const domain = text => text.toLowerCase().replace(/^\.+|\.+$/g,"");
  const domainSet = mode => split(el("rt-"+mode+"_domains").value).map(domain);
  const ingress = el("exit-ingress"), scanStatus = el("exit-scan-status");
  const observed = new Map(), subnetOrder = new Intl.Collator("en", {numeric:true});
  let scanning = false, scanned = false, manual = false;
  function vpnFields() {
    if (kind !== "vpn") return;
    const count = [...observed.keys()].filter(value=>!ingress.value || value.endsWith("@"+ingress.value)).length;
    el("exit-add").hidden = !manual && count > 0 && !input.value.trim();
    el("exit-manual").hidden = !el("exit-add").hidden;
    input.placeholder = (ingress.value ? "10.42.0.0/24" : "10.42.0.0/24@vti64") + "\n10.10.5.7";
    if (scanned && !scanning && scanStatus.dataset.ok !== "false") {
      scanStatus.textContent = count ? "Найдено подсетей" + " · " + count :
        "Подходящих маршрутов пока нет. Можно ввести сеть вручную, например 10.42.0.0/24@vti64.";
    }
  }
  function foundVpn(subnets) {
    const devices = new Map(), selected = ingress.value;
    observed.clear();
    for (const {cidr,interface:dev,kind:type} of subnets) {
      const title = (vpnTypes[type] || "VPN") + " · " + dev;
      observed.set(cidr + "@" + dev,title);
      devices.set(dev,title);
    }
    ingress.replaceChildren(new Option("Все туннели",""));
    for (const [dev,title] of devices) ingress.add(new Option(title,dev));
    if (selected) {
      if (!devices.has(selected)) ingress.add(new Option(selected + " · " + "Нет маршрута", selected));
      ingress.value = selected;
    }
    scanned = true;
    scanStatus.dataset.ok = "";
    vpnFields();
    itemsKey = routesKey = "";
    if (kind === "vpn") { items(); showRows(); }
  }
  async function scanVpn() {
    if (scanning || !token) return;
    const session = token;
    scanning = el("exit-scan").disabled = true;
    scanStatus.textContent = "Ищу VPN-подсети…";
    scanStatus.dataset.ok = "";
    try {
      const data = await api("routing/vpn-subnets");
      if (data && token === session) foundVpn(data.subnets);
    } catch (error) {
      if (token === session) {
        scanStatus.textContent = error.message;
        scanStatus.dataset.ok = "false";
      }
    } finally {
      if (token === session) {
        scanning = el("exit-scan").disabled = false;
        vpnFields();
      }
    }
  }
  function vpnList() {
    // Keep a single checkbox per prefix. Rescanning must not silently
    // replace an unbound draft with a newly discovered interface pin.
    const entries = new Map();
    function include(value) {
      if (!ingress.value || value.endsWith("@"+ingress.value)) entries.set(value.split("@")[0],value);
    }
    for (const value of added.vpn) include(value);
    for (const value of observed.keys()) include(value);
    for (const text of split(el("rt-extra_subnets").value)) {
      try {
        const value = vpnSource(text);
        if (!entries.has(value.split("@")[0])) include(value);
      } catch { /* the general form may still be incomplete */ }
    }
    for (const row of rows) if (row.kind==="vpn") include(row.value);
    for (const value of chosen) include(value);
    // Host exceptions must not jump above their parent networks when a
    // manual address is added or the incoming interface list is refreshed.
    return [...entries.values()].sort(subnetOrder.compare);
  }
  const itemName = (type, value) => {
    if (type === "vpn") {
      const [net, dev] = value.split("@");
      return net + " · " + (observed.get(value) || (dev ? "VPN · " + dev : "VPN · авто"));
    }
    if (type === "country") return countryName(value) + " (" + value.toUpperCase() + ")";
    if (type !== "list") return value;
    try {
      const url = new URL(value);
      const n = split(el("rt-list_urls").value).indexOf(value);
      return (n >= 0 ? "№ " + (n + 1) + " · " : "") + url.hostname + url.pathname + (url.search ? " · …" : "");
    } catch { return value; }
  };
  const lookup = (type,value) => rows.find(r => r.kind === type && r.value === value);
  const label = id => labels.get(id) || "Выход недоступен" + " · " + id.split(":").slice(1,3).join(" · ");
  function note(text, ok = "") {
    el("exit-result").textContent = text;
    el("exit-result").dataset.ok = ok;
  }
  function choices(data) {
    const key = JSON.stringify([data.channel_catalog,profileNames,data.connection_group,
      primaryRoles(data).map(role=>data[role]?.type)]);
    if (key === optionsKey) return;
    optionsKey = key;
    const previous = target.value;
    labels.clear();
    const auto = document.createElement("optgroup"), pinned = document.createElement("optgroup");
    const byRole = document.createElement("optgroup");
    auto.label = "Каналы · автовыбор";
    byRole.label = "Каналы · по роли";
    pinned.label = "Конкретный туннель";
    const option = (parent,name,value) => {
      parent.append(new Option(name,value));
      labels.set(value,name);
    };
    const catalog = data.channel_catalog || {};
    for (const id of ["primary", ...Object.keys(catalog).filter(k=>k!=="primary")]) {
      const profile = catalog[id];
      if (!profile) continue;
      const path = id + ":" + profile.rail;
      option(auto, readableProfile(id) + " · " + profile.rail, "channel:" + path);
      if (profile.shared) continue;
      for (const [role,node] of Object.entries(profile.channels)) {
        if (node.reserved) continue;
        const protocol = routeType(id,role,data);
        option(byRole,names[role] + " · " + protocol + " · " + profile.rail, "role:" + path + ":" + role);
        const name = protocol + " · " + node.host + ":" + node.port + " · " + channelName(id,role) + " · " + profile.rail;
        option(pinned,name,"vless:" + path + ":" + node.id);
      }
    }
    target.replaceChildren(auto,byRole,pinned);
    option(target,"Без профиля · WAN","wan");
    if (previous && !labels.has(previous)) target.prepend(new Option(label(previous),previous));
    if (previous) target.value = previous;
    else if (!auto.childElementCount) target.value = "wan";
    auto.hidden = !auto.childElementCount;
    byRole.hidden = !byRole.childElementCount;
    pinned.hidden = !pinned.childElementCount;
  }
  function contents() {
    if (kind === "country") return [...countryInputs.keys()];
    if (kind === "vpn") return vpnList();
    const values = kind === "domain" ? [...domainSet("direct"),...domainSet("tunnel")] :
      split(el("rt-list_urls").value);
    return [...new Set([...added[kind], ...values, ...rows.filter(r=>r.kind===kind).map(r=>r.value)])].filter(Boolean);
  }
  function buttons() {
    const typed = kind !== "country" && Boolean(input.value.trim());
    const count = chosen.size;
    const visible = [...list.children].filter(row=>!row.hidden);
    el("exit-count").textContent = "Выбрано" + " · " + count;
    el("exit-assign").textContent = target.value === "wan" ? "Назначить WAN" :
      target.value.startsWith("vless:") ? "Назначить туннель" : "Назначить профиль";
    el("exit-hint").textContent = !labels.has(target.value) ? "Обновите выбор выхода." :
      target.value === "wan" ? "Напрямую через провайдера, без туннеля." :
      target.value.startsWith("role:") ? "При смене ролей трафик перейдёт к новому серверу в этой роли. При отказе выход блокируется." :
      target.value.startsWith("vless:") ? "Сервер сохранится при смене ролей. При его отказе трафик блокируется." :
      "Трафик идёт через активный туннель профиля. При отказе основного включается доступный резерв.";
    el("exit-select").disabled = !visible.length || visible.every(row=>row.firstElementChild.checked);
    el("exit-clear").disabled = !count && !typed;
    el("exit-add-button").disabled = !typed;
    el("exit-wan").hidden = target.value === "wan" && kind !== "domain";
    el("exit-wan").disabled = !count && !typed;
    el("exit-assign").disabled = (!count && !typed) || !labels.has(target.value);
    el("exit-unset").disabled = ![...chosen].some(value=>lookup(kind,value));
    el("rt-country-exit").hidden = !rtCountries();
    el("rt-list-exit").hidden = !split(el("rt-list_urls").value).length;
    el("exit-import-country").hidden = kind !== "country" || el("rt-country-exit").hidden;
    for (const k of ["direct","tunnel"]) {
      el("rt-"+k+"-exit").hidden = !domainSet(k).length;
      el("exit-import-"+k).hidden = kind !== "domain" || el("rt-"+k+"-exit").hidden;
    }
    const pending = typed || count > 0;
    const hint = el("exit-draft");
    const action = kind === "domain" ?
      "Для исключения нажмите «Исключить из туннеля · WAN». Сайт увидит адрес провайдера. Для другого пути выберите выход и назначьте его." :
      "Выберите выход и назначьте его. Затем сохраните маршрутизацию.";
    hint.hidden = !pending;
    if (hint.textContent !== action) hint.textContent = action;
    const changed = JSON.stringify(rtSaved?.assignments || []) !== JSON.stringify(rows);
    el("exit-save-row").hidden = !changed && !pending;
    el("exit-vpn-warning").hidden = !rows.some(row=>row.kind==="vpn" &&
      !(rtSaved?.assignments || []).some(old=>old.kind==="vpn" && old.value===row.value));
    el("exit-save").disabled = el("rt-apply").disabled;
    const next = pending ? (rtDirty ? "Введённые и выбранные элементы без назначения не войдут в сохранение." :
      "Сначала назначьте выход для выбранных элементов.") :
      "Изменения вступят в силу после сохранения маршрутизации.";
    el("exit-save-hint").textContent = saveBlock() || next;
    routingHints(pending, rows, kind);
  }
  function filter() {
    const text = search.value.toLowerCase().trim();
    for (const row of list.children) {
      row.hidden = !row.dataset.search.includes(text);
      row.firstElementChild.checked = chosen.has(row.firstElementChild.value);
    }
    buttons();
  }
  function items() {
    const values = contents();
    const key = JSON.stringify([kind, values, rows, optionsKey]);
    if (key === itemsKey) return;
    itemsKey = key;
    for (const value of chosen) if (!values.includes(value)) chosen.delete(value);
    const fragment = document.createDocumentFragment();
    for (const value of values) {
      const line = document.createElement("label"), pick = document.createElement("input");
      const title = document.createElement("span"), route = lookup(kind,value);
      pick.type = "checkbox"; pick.value = value;
      pick.onchange = () => {
        if (pick.checked) chosen.add(value); else chosen.delete(value);
        buttons();
      };
      title.textContent = itemName(kind,value);
      if (route) {
        const detail = document.createElement("small");
        detail.textContent = label(route.target);
        title.append(detail);
      }
      line.dataset.search = (title.textContent + " " + (kind === "country" ?
        countryInputs.get(value).parentElement.dataset.search : "")).toLowerCase();
      line.append(pick,title);
      fragment.append(line);
    }
    list.replaceChildren(fragment);
    list.hidden = !values.length;
    search.hidden = !values.length || (kind === "vpn" && values.length <= 6 && !search.value);
    el("exit-select").hidden = !values.length;
    filter();
  }
  function select(type, values = []) {
    const changed = kind !== type;
    kind = type;
    chosen.clear();
    for (const value of values) chosen.add(value);
    if (changed) {
      input.value = drafts[type] || "";
    }
    search.value = "";
    for (const tab of box.querySelectorAll("[data-kind]")) tab.setAttribute("aria-pressed",tab.dataset.kind === kind);
    el("exit-add").hidden = kind === "country";
    el("exit-vpn").hidden = kind !== "vpn";
    el("exit-intro").hidden = kind === "vpn";
    const bypass = el("exit-wan");
    bypass.textContent = kind === "domain" ? "Исключить из туннеля · WAN" : "Без профиля · WAN";
    (kind === "domain" ? el("exit-add-button") : el("exit-unset")).before(bypass);
    if (kind === "vpn") {
      if (values.length) ingress.value = "";
      if (!scanned) scanVpn();
    }
    el("exit-add-label").textContent = kind === "vpn" ? "IPv4 или подсеть вручную" : kind === "list" ? "Добавить HTTPS-списки IPv4 / CIDR" : "Добавить домены";
    input.placeholder = kind === "vpn" ? "10.42.0.0/24@vti64\n10.10.5.7" : kind === "list" ? "https://example.org/networks.txt" : "example.org\nexample.net";
    search.placeholder = kind === "vpn" ? "Поиск сети или интерфейса" : kind === "country" ? "Поиск страны" : "Поиск назначения";
    vpnFields(); items(); showRows(); filter(); note("");
  }
  function showRows() {
    const status = latest?.routing_status?.exits;
    const key = JSON.stringify([rows, rtSaved?.assignments, status, optionsKey, kind==="vpn"]);
    if (key === routesKey) return;
    routesKey = key;
    const visible = rows.filter(row=>(row.kind === "vpn") === (kind === "vpn"));
    el("exit-vpn-rules").hidden = kind !== "vpn" || !visible.length;
    routes.replaceChildren(...visible.map(row=>{
      const line = document.createElement("div"), pick = document.createElement("button");
      const out = document.createElement("span"), state = document.createElement("small");
      const clear = document.createElement("button");
      line.className = "exit-row";
      pick.type = clear.type = "button";
      pick.className = "quiet exit-pick";
      clear.className = "quiet";
      pick.textContent = itemName(row.kind,row.value);
      pick.title = "Изменить назначение";
      pick.onclick = () => {
        select(row.kind,[row.value]);
        if (labels.has(row.target)) target.value = row.target;
        buttons(); target.focus();
      };
      clear.textContent = "Снять";
      clear.setAttribute("aria-label",clear.textContent + " · " + pick.textContent);
      clear.onclick = () => { select(row.kind,[row.value]); apply(null); };
      out.textContent = label(row.target);
      const at = (latest?.routing?.assignments || []).findIndex(old=>old.kind === row.kind &&
        old.value === row.value && old.target === row.target);
      const active = at < 0 ? null : status?.rows?.[at];
      state.textContent = at < 0 ? "Не сохранено" : !active ? "Ожидает применения" :
        active.state === "missing" ? "Нет маршрута от VPN-подсети" :
        active.state === "blocked" ? "Трафик заблокирован" : active.state === "pending" ? "Ожидается список" :
        active.state === "dns" ? "Включите DNS роутера или DNS-прокси" :
        (active.ingress ? active.ingress + " → " : "") + (active.device || "Прямой выход");
      if (status?.errors?.[active?.set]) state.textContent += " · " + status.errors[active.set].error;
      if (active && (active.state !== "ready" || status?.errors?.[active.set])) state.dataset.ok = "false";
      out.append(state);
      line.append(pick,out,clear);
      return line;
    }));
  }
  const drafts = {};
  function manualSource(text) {
    const value = vpnSource(text, ingress.value);
    if (value.includes("@")) return value;
    // Keep a single-client exception on the same incoming VPN as its
    // parent network, including when entered from the "all tunnels" view.
    const [addr, bits] = value.split("/");
    for (const raw of [...rows.filter(r=>r.kind==="vpn").map(r=>r.value), ...split(el("rt-extra_subnets").value)]) {
      if (!raw.includes("@")) continue;
      const [net, dev] = vpnSource(raw).split("@"), prefix = Number(net.split("/")[1]);
      if (prefix <= Number(bits) && vpnSource(addr+"/"+prefix) === net) return value+"@"+dev;
    }
    return value;
  }
  function add() {
    if (kind === "country" || !input.value.trim()) return true;
    const values = split(input.value);
    try {
      const valid = values.map(text=>{
        if (kind === "vpn") return manualSource(text);
        if (kind === "list") {
          const url = new URL(text);
          if (!/^https:\/\//i.test(text) || text.length>1024 || /[^\x21-\x7e]|\\/.test(text) ||
              url.username || url.password || url.hash || url.port) throw Error();
          return text;
        }
        const value = domain(text);
        if (!value || /[\/@:#?\\%]/.test(value)) throw Error();
        const host = new URL("https://" + value).hostname;
        if (host.length > 253 || !host.includes(".") || /^[0-9.]+$/.test(host) ||
            !host.split(".").every(part=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) throw Error();
        return host;
      });
      if (kind === "vpn") {
        const selection = new Set([...chosen,...valid]);
        if (new Set([...selection].map(v=>v.split("@")[0])).size !== selection.size) {
          note("Для каждой VPN-подсети укажите только один интерфейс.",false);
          return false;
        }
      }
      for (const value of valid) { added[kind].add(value); chosen.add(value); }
      drafts[kind] = input.value = search.value = "";
      items(); filter(); note("");
      return true;
    } catch {
      note(kind === "vpn" ? "Проверьте IPv4/CIDR и выбранный VPN-интерфейс." :
        kind === "list" ? "Проверьте HTTPS-адреса списков." : "Введите домены без протокола и пути.", false);
      return false;
    }
  }
  function apply(dest) {
    if (dest !== null && (!labels.has(dest) || !add())) return;
    if (!chosen.size) return;
    // A changed ingress is a replacement, not a second exit for the same CIDR.
    const networks = new Set([...chosen].map(value=>value.split("@")[0]));
    const next = rows.filter(row=>row.kind !== kind || (kind === "vpn" ?
      !networks.has(row.value.split("@")[0]) : !chosen.has(row.value)));
    if (dest) for (const value of chosen) next.push({kind,value,target:dest});
    if (kind === "vpn" && next.filter(row=>row.kind==="vpn").length > 32)
      return note("Можно добавить до 32 подсетей.",false);
    if (kind !== "vpn" && next.filter(row=>row.kind===kind).length > {domain:256, country:64, list:8}[kind])
      return note("Доступно до 256 доменов, 64 стран и 8 списков.",false);
    if (next.reduce((sum,row)=>sum+row.value.length,0)>32768)
      return note("Сократите список назначений.",false);
    rows = next;
    const count = chosen.size;
    chosen.clear();
    editRouting();
    showRows(); items(); filter();
    const title = dest === "wan" ? "Напрямую через WAN" : dest ? "Выход назначен" : "Назначение снято";
    note(title + " · " + count + " · " + (rtDirty ? "Не сохранено" : "Уже сохранено"));
  }
  function reset() {
    rows = [];
    optionsKey = itemsKey = routesKey = "";
    kind = "domain";
    for (const type of ["domain","list","vpn"]) {added[type].clear(); drafts[type]="";}
    observed.clear(); scanned = scanning = manual = false;
    el("exit-vpn-help").open = false;
    ingress.replaceChildren(new Option("Все туннели",""));
    scanStatus.textContent = "";
    el("exit-scan").disabled = false;
    labels.clear(); chosen.clear();
    input.value = search.value = "";
    target.replaceChildren(); list.replaceChildren(); routes.replaceChildren();
    note("");
  }
  function shortcut(type, values) {
    select(type, values);
    target.focus({preventScroll:true});
    box.scrollIntoView({block:"start"});
  }
  ingress.onchange = () => { chosen.clear(); search.value = ""; vpnFields(); items(); filter(); note(""); };
  el("exit-scan").onclick = scanVpn;
  el("exit-manual").onclick = () => { manual = true; vpnFields(); input.focus(); };
  function openVpn() {
    if (kind !== "vpn") { ingress.value = ""; select("vpn"); }
    box.scrollIntoView({block:"start"}); ingress.focus({preventScroll:true});
  }
  el("open-vpn-exits").onclick = el("rt-vpn-exit").onclick = openVpn;
  el("rt-country-exit").onclick = () => shortcut("country",split(rtCountries()));
  el("rt-list-exit").onclick = () => shortcut("list",split(el("rt-list_urls").value));
  for (const mode of ["direct","tunnel"])
    el("rt-"+mode+"-exit").onclick = () => shortcut("domain",domainSet(mode));
  for (const tab of box.querySelectorAll("[data-kind]")) tab.onclick = () => {
    if (tab.dataset.kind !== kind) select(tab.dataset.kind);
  };
  input.oninput = () => { drafts[kind] = input.value; buttons(); };
  search.oninput = filter;
  search.onkeydown = event => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    const visible = [...list.children].filter(row=>!row.hidden);
    if (visible.length === 1) visible[0].firstElementChild.click();
  };
  target.onchange = buttons;
  el("exit-select").onclick = () => {
    for (const row of list.children) if (!row.hidden) chosen.add(row.firstElementChild.value);
    filter();
  };
  el("exit-clear").onclick = () => { drafts[kind]=input.value=""; select(kind); };
  el("exit-import-country").onclick = () => select("country",split(rtCountries()));
  for (const k of ["direct","tunnel"])
    el("exit-import-"+k).onclick = () => select("domain",domainSet(k));
  el("exit-add-button").onclick = add;
  el("exit-assign").onclick = () => apply(target.value);
  el("exit-wan").onclick = () => apply("wan");
  el("exit-unset").onclick = () => apply(null);
  el("rt-domain-save").onclick = el("exit-save").onclick = () => el("routing-config").requestSubmit();
  return {
    reset, buttons, items, note, foundVpn, openVpn,
    value: () => rows,
    show(data) {
      const initial = !optionsKey;
      if (!rtDirty) rows = [...(data.routing.assignments || [])];
      choices(data);
      if (initial) select(kind);
      items(); showRows(); buttons();
    }
  };
})();

// DNS and routing share an ETag. While the form is dirty a new ETag is
// safe only if this entire section is unchanged from the draft's base.
function sameSection(saved, current) {
  return saved && Object.keys(saved).length === Object.keys(current).length &&
    Object.keys(saved).every(key => JSON.stringify(saved[key]) === JSON.stringify(current[key]));
}
function rtCountries() {
  return [...countryInputs].filter(([,v])=>v.checked).map(([k])=>k).sort().join(" ");
}
function rtValue() {
  const values = {countries:rtCountries()};
  if (exitEditor.value().length) values.assignments = exitEditor.value();
  for(const k of cnKeys) values[k]=el("rt-"+k).checked;
  for (const k of rtKeys) values[k]=el("rt-"+k).value.trim();
  return values;
}
function rtResult(message, ok=null) {
  el("rt-result").textContent=message; el("rt-result").dataset.ok=ok;
  exitEditor.note(message, ok ?? "");
  const hint = el("rt-domain-hint");
  hint.textContent=message;
  hint.dataset.ok=ok ?? "";
}
function saveBlock() {
  if (!rtSaved) return "Ожидается загрузка настроек.";
  if (occupied() || rtBusy) return "Дождитесь завершения операции.";
  const mode = el("rt-mode").value;
  if (mode === "geoip" || mode === "only_countries") {
    if (!rtCountries()) return "Выберите хотя бы одну страну или смените режим.";
    if (countryInputs.get("cn").checked && !cnKeys.some(k=>el("rt-"+k).checked))
      return "Выберите хотя бы одну базу или снимите выбор Китая.";
  }
  return "";
}
function routingHints(pending, rows, kind) {
  const domainEdits = rtDirty && ["direct_domains","tunnel_domains","direct_subnets","tunnel_subnets"]
    .some(k=>el("rt-"+k).value.trim() !== rtSaved?.[k]);
  const block = saveBlock(), hint = el("rt-domain-hint");
  const result = el("rt-result");
  el("rt-domain-actions").hidden = !domainEdits;
  el("rt-domain-save").disabled = el("rt-apply").disabled;
  if (domainEdits && !result.textContent) {
    hint.textContent = block || "Изменения не сохранены. Кнопка сохранит все настройки маршрутизации.";
    hint.dataset.ok = "";
  }
  const message = block || (pending && !rtDirty ? "Назначьте выход для выбранных элементов." :
    !rtDirty && !result.textContent ? "Нет изменений для сохранения." : "");
  const save = el("rt-save-hint");
  if (save.textContent !== message) save.textContent = message;
  const dns = latest?.dns;
  const domains = rows.some(r=>r.kind==="domain") || ["direct","tunnel"].some(k=>el("rt-"+k+"_domains").value.trim());
  const warn = dns && !dns.router && !(dns.intercept && dns.intercept_target === "proxy");
  el("rt-dns-warn").hidden = !(warn && domains);
  el("exit-dns-warn").hidden = !(warn && kind === "domain" && (pending || rows.some(r=>r.kind==="domain")));
}
function rtButtons() {
  const mode=el("rt-mode").value, geo=mode==="geoip"||mode==="only_countries";
  el("rt-countries-wrap").hidden=!geo; el("rt-urls-wrap").hidden=mode!=="blocked";
  el("rt-country-summary").textContent=rtCountries().split(" ").filter(Boolean).map(countryName).join(", ")||"Страны не выбраны";
  const disabled=occupied()||rtBusy||!rtSaved;
  el("routing-fields").disabled=disabled;
  const cn=geo&&countryInputs.get("cn").checked;
  el("cn-bases").hidden=!cn;
  const empty=cn&&!cnKeys.some(k=>el("rt-"+k).checked);
  if(cn&&rtSaved){
    for (const [key,id] of [["geoip_cn","cn-ip-info"],["geourl_cn","cn-url-info"]]){
      const info=el(id);
      if(!el("rt-"+key).checked)info.textContent="Отключено";
      else if(!rtSaved[key]||!rtSaved.countries.split(" ").includes("cn"))info.textContent="Загрузится после сохранения";
      else info.textContent=info.dataset.saved||"Ожидает применения";
    }
  }
  el("cn-help").textContent=empty?"Выберите хотя бы одну базу или снимите выбор Китая.":
    !el("rt-geourl_cn").checked?"Для Китая используются только IPv4-сети.":
    mode==="geoip"?"Домены базы, .cn и белого списка используют AliDNS через WAN. Остальные запросы идут через туннель.":
    "Домены базы используют туннель и его DNS.";
  el("rt-apply").disabled=!rtDirty||Boolean(saveBlock());
  el("rt-reload").disabled=disabled;
  el("rt-reload").hidden=!rtDirty;
  const sources = rtSaved?.assignments?.some(r=>r.kind === "list" || r.kind === "country");
  el("rt-refresh").disabled=disabled||rtDirty||(rtSaved?.mode==="all"&&!sources)||
    Boolean(latest?.routing_status?.lists?.downloading||latest?.routing_status?.geourl?.downloading||latest?.routing_status?.exits?.downloading);
  exitEditor.buttons();
  el("rt-check").disabled=disabled;
  el("rt-compare").disabled=disabled || !latest?.active || latest?.kill_switch!==true;
  el("rt-find-vpn").disabled=disabled;
  el("rt-add-vpn").disabled=disabled||!el("rt-vpn-subnet").value;
}
const assignedTunnels = data => data?.tunnels_configured ?? Boolean(data?.main?.host && (data.single || data.backup?.host));
function showRouting(data) {
  const d=data.routing, s=data.routing_status, l=s?.lists;
  const admin=data.role==="admin", paused=trafficPaused();
  const canRead=Boolean(admin && data.rail && d);
  const configured=canRead && assignedTunnels(data) && !paused;
  el("routing-wait").hidden=!admin || configured;
  el("routing-choose").hidden=paused || !data.rail || assignedTunnels(data);
  el("routing-wait-title").textContent=paused ? "Управление маршрутами приостановлено" :
    !data.rail ? "Нужен профиль UniFi" : !assignedTunnels(data) ? "Выберите основной туннель" : "Ожидание данных";
  el("routing-wait-note").textContent=paused ? "Для изменения правил включите VPN. Сохранённые правила останутся на месте." :
    !data.rail ? "Завершите настройку маршрутизации UniFi в мастере установки." :
    !assignedTunnels(data) ? "Сохранённые туннели не включаются автоматически. Назначьте основной туннель или пару и подтвердите выбор." :
    "Проверьте состояние контроллера и обновите страницу.";
  el("route-board").hidden=!canRead;
  el("route-board").toggleAttribute("data-readonly",!configured);
  el("rd-default").hidden=!configured;
  el("rd-rules").hidden=!configured && !d;
  el("vpn-jump").hidden=el("routing-config").hidden=!configured;
  el("route-options").hidden=el("domain-policy").hidden=!configured;
  if (!configured) {
    if (!canRead) return routeBoard.clear();
    routeBoard.close();
    return routeBoard.render(data);
  }
  routingLive(data);
  if (!rtDirty || sameSection(rtSaved, d)) rtTag=data.etag;
  if (!rtDirty) {
    rtSaved=d;
    for(const k of rtKeys) el("rt-"+k).value=d[k]??(k==="router_pbr"?"off":"");
    for(const k of cnKeys) el("rt-"+k).checked=Boolean(d[k]);
    const selected=new Set((d.countries||"").split(" "));
    for(const [code,input] of countryInputs) input.checked=selected.has(code);
  }
  exitEditor.show(data);
  routeBoard.render(data);
  function describe(enabled,db,unit) {
    if(!enabled)return "Отключено";
    if(!db)return "Ожидает применения";
    const count=db.updated?db.count.toLocaleString(locale)+" "+unit+" · "+new Date(db.updated*1000).toLocaleString(locale):"Нет кэша";
    return count+(db.downloading?" · загрузка…":"")+(db.error?" · "+db.error:"");
  }
  el("cn-ip-info").dataset.saved=describe(d.geoip_cn,l,d.countries==="cn"?"сетей":"сетей всех стран");
  el("cn-url-info").dataset.saved=describe(d.geourl_cn,s?.geourl,"доменов");
  const stat=el("rt-status");
  const modeName = value => Array.from(el("rt-mode").options).find(o=>o.value===value)?.text || "—";
  stat.dataset.ok=s?.error?"false":"";
  stat.textContent=!data.running||!s?"Ожидается применение…":
    "Настроено: "+modeName(d.mode)+" · активный режим: "+modeName(s.effective_mode||"all")+" · сетей: "+(l?.count||0)+
    (s.geourl?" · доменов CN: "+s.geourl.count:"")+
    (l?.downloading?" · загрузка…":l?.updated?" · обновлено "+new Date(l.updated*1000).toLocaleString(locale):"")+
    (s.error?" · ошибка: "+s.error:"")+(s.warning?" · "+s.warning:"")+(l?.error?" · список: "+l.error:"")+
    (s.native_reason&&!s.warning?" · "+s.native_reason:"")+
    (s.lan_default ? " · " + "Правила действуют и для дополнительных сетей LAN с автоматическим выходом через WAN." : "")+
    (s.router_pbr?.error?" · PBR роутера · "+s.router_pbr.error:s.router_pbr?.mode?
      " · Назначений самого роутера "+s.router_pbr.destinations:"");
}
function editRouting() {
  if(!rtSaved)return;
  const v=rtValue();
  rtDirty=!sameSection(v,rtSaved);
  rtResult(""); exitEditor.items(); rtButtons();
}

// The guided editor and the bulk form share the same server revision.
// One wizard action commits exactly one reviewed change to the saved policy.
async function saveRouteRule(policy, expected) {
  if (!token || latest?.role !== "admin" || occupied() || rtBusy || rtDirty ||
      !rtSaved || !sameSection(expected,rtSaved) || !rtTag) return false;
  const session=token;
  sequence++; clearTimeout(timer);
  busy=el("logout").disabled=true;
  buttons();
  try {
    const saved=await api("routing",policy,rtTag);
    if (!saved || session!==token) return false;
    rtTag=null;
    rtResult("");
    return true;
  } finally {
    if (session===token) {
      busy=el("logout").disabled=false;
      buttons();
      await refresh();
    }
  }
}
const routeBoard = window.UDRRoutes({
  el, api, save:saveRouteRule, language, routeType, channelName, readableProfile, countryName,
  alternateNames, countries:rtCodes, vpnSource, sameSection,
  dirty:()=>rtDirty, available:()=>Boolean(token && latest?.role==="admin" && rtTag && !el("routing-config").hidden && !occupied() && !rtBusy && !trafficPaused())
});

function dnsValue() {
  const values = {};
  for (const k of dnsBools) values[k] = el("dns-"+k).checked;
  for (const k of dnsStrings) values[k] = el("dns-"+k).value.trim();
  return values;
}
function dnsButtons() {
  const unavailable = !token || latest?.role !== "admin" || !latest.running || trafficPaused() || occupied() || rtBusy;
  el("rd-flush").disabled = el("dns-flush").disabled = unavailable;
  const box = el("doh-test");
  el("doh-run").disabled = occupied() || dnsDirty || box.hidden || !box.dataset.binding;
  el("doh-channel").disabled = occupied() || dnsDirty || box.hidden || el("doh-channel").length < 2;
  el("dns-fields").disabled = occupied() || !dnsSaved;
  el("dns-reload").disabled = el("dns-fields").disabled;
  if (!dnsDirty) el("dns-reload").hidden = true;
  el("dns-apply").disabled = el("dns-fields").disabled || !dnsDirty || !el("dns-config").checkValidity();
}
function dnsResult(value, ok=null) {
  el("dns-result").textContent=value; el("dns-result").dataset.ok=ok;
}
function flushResult(value, ok=null) {
  for (const id of ["rd-flush-result","dns-flush-result"]) {
    const node=el(id);
    node.textContent=value;
    node.dataset.ok=ok;
  }
}
function showDNS(data) {
  const d = data.dns, state = data.dns_status;
  const configured = Boolean(data.rail && data.main?.host && (data.single || data.backup?.host) && d);
  el("dns-config").hidden = !configured;
  showDoHTest(data);
  if (!configured) return;
  if (!dnsDirty || sameSection(dnsSaved, d)) dnsTag = data.etag;
  if (!dnsDirty) {
    dnsSaved = d;
    for (const k of dnsBools) el("dns-"+k).checked=Boolean(d[k]);
    for (const k of dnsStrings) el("dns-"+k).value=d[k] ?? "";
  }
  const enabled = d.intercept || d.router || d.cloud || d.block_dot;
  const status = el("dns-status");
  const dohActive = d.mode === "doh" && (d.router || d.intercept && d.intercept_target === "proxy");
  status.dataset.ok = state?.error ? "false" : "";
  status.textContent = state?.error ? state.error :
    !enabled ? "Управление DNS отключено." :
    !data.running || !state ? "Ожидается применение настроек…" :
    "DNS: " + (state.active || "нет активного канала") +
    " · интерфейсы: " + (state.listeners?.join(", ") || "—") +
    " · запросов: " + (state.requests ?? 0) + " · ошибок: " + (state.failed ?? 0);
  if (!state?.error && data.running && enabled && state?.failures) {
    const causes = state.failures;
    const counters = [["обновлено записей UDP/53", state.udp_refreshed],
      ["объединено запросов", state.coalesced], ["ответил запасной DNS", state.recovered],
      ["ожидали готовности канала", state.waited], ["получили ответ после ожидания", state.resumed],
      ["ответов DoH через новый канал", dohActive ? state.doh_handoffs : null],
      ["временных переходов на резервный DoH", dohActive ? state.doh_pauses : null],
      ["источников на резервном DoH сейчас", dohActive && d.doh_backoff ? state.doh_paused : null],
      ["ответов без ожидания основного DoH", dohActive ? state.doh_backup_answers : null],
      ["ответов по HTTP/2", dohActive ? state.doh_http2 : null],
      ["повторно по HTTP/2", dohActive ? state.doh_http2_reused : null],
      ["ответов DoH через новое соединение", dohActive ? state.doh_new : null],
      ["из них при параллельных запросах", dohActive ? state.doh_parallel_new : null],
      ["максимум одновременных запросов к одному DoH", dohActive ? state.doh_peak_in_flight : null],
      ["до готовности DNS при запуске, мс", state.startup_ms], ["максимальное ожидание, мс", state.wait_max_ms],
      ["не дождались канала", causes.activation],
      ["без канала", causes.inactive], ["смена маршрута", causes.changed], ["истекло время", causes.timeout],
      ["TLS", causes.tls], ["сбой сети", causes.network], ["ошибка ответа DNS", causes.response],
      ["SERVFAIL", causes.servfail], ["REFUSED", causes.refused], ["неполный ответ DNS", causes.truncated],
      ["HTTP 429", causes.doh_limited], ["другие ошибки HTTP", causes.doh_http], ["нет поддержки HTTP/2", causes.doh_unsupported],
      ["ошибка правил", causes.routing]];
    for (const [label, value] of counters) {
      if (Number.isInteger(value) && value > 0) status.textContent += " · " + label + " " + value;
    }
  }
  if (!state?.error && data.running && state?.udp_refresh_incomplete) {
    status.dataset.ok = "false";
    status.textContent += " · " + "Не все прежние пути DNS удалось обновить. Если запрос завис, повторите его через новое соединение.";
  }
  if (!state?.error && data.running && dohActive && Number.isInteger(state?.doh_parallel_reused)) {
    status.textContent += " · DoH · запросов по готовому TLS " + state.doh_reused +
      " · из них параллельно " + state.doh_parallel_reused + " · свободных соединений " + state.doh_idle;
  }
}
function tuningValue(key) { const field = el(tuningIds[key]); return key === "preferred" ? field.value : checkNumber(field); }
function tuningResult(text, ok = null) { el("tuning-result").textContent = text; el("tuning-result").dataset.ok = ok; }
function tuningButtons() {
  checkThreshold("check-rx");
  validateSeries("");
  const disabled = occupied() || !tuningSaved;
  const edited = [...tuningDirty].some(k => tuningValue(k) !== tuningSaved?.[k]);
  el("tuning-fields").disabled = disabled;
  el("mtu_main").disabled = isNexusChannel(latest?.main);
  el("mtu_backup").disabled = Boolean(latest?.single) || isNexusChannel(latest?.backup);
  const reservedBackup = Boolean(latest?.route_only?.includes("backup"));
  el("preferred-input").querySelector('option[value="backup"]').disabled = Boolean(latest?.single || reservedBackup);
  el("tuning-apply").disabled = disabled || !edited ||
    Object.values(tuningIds).some(id => !el(id).disabled && !el(id).validity.valid);
  el("tuning-swap").disabled = disabled || edited || reservedBackup || !latest?.main?.host || !latest?.backup?.host;
  priorityButtons("primary", disabled || !latest?.running || edited, latest?.temporary_priority);
}
// Hashes identify pages only. Keep drafts in their original forms, never
// in the URL or in browser storage. The server independently checks roles.
const pageLinks = [...el("page-links").querySelectorAll("[data-page]")];
const languagePath = el("language").getAttribute("href");
let currentPage = "", firstPage = "", pageSignature = "";

function resetPages() {
  window.UDRConnections?.close();
  window.UDRTunnels?.close();
  currentPage = firstPage = pageSignature = "";
  el("page-select").replaceChildren();
  el("other-routes").replaceChildren();
  el("other-profiles").hidden = true;
  el("switch-panel").open = el("domain-policy").open = el("client-policy").open = false;
  delete el("other-routes").dataset.key;
  el("language").setAttribute("href", languagePath);
  for (const link of pageLinks) {
    link.removeAttribute("aria-current");
    el("page-" + link.dataset.page).hidden = true;
  }
}
function selectPage(requested, {push=false, focus=false} = {}) {
  if (!token || !firstPage || el("dashboard").hidden) return;
  const vpnJump = requested === "routing/vpn";
  if (vpnJump) requested = "routing";
  const link = pageLinks.find(a => a.dataset.page === requested && !a.hidden) ||
    pageLinks.find(a => a.dataset.page === firstPage);
  const page = link.dataset.page;
  const hash = "#/" + page;
  if (push && location.hash !== hash) {
    history.pushState(null, "", hash);
  } else if (location.hash && location.hash !== hash) {
    history.replaceState(null, "", hash);
  }
  el("language").setAttribute("href", languagePath + (page === firstPage ? "" : hash));
  el("page-select").value = page;
  if (page === currentPage && !focus && !vpnJump) return;
  if (currentPage === "connections" && page !== currentPage) window.UDRConnections?.close();
  if (currentPage === "routing" && page !== currentPage) routeBoard.close();
  if (page !== currentPage && el("link-dialog").open) linkEditor.close();
  if (currentPage === "router" && page !== "router") { resetServices(); resetSecurity(); }
  if (currentPage === "tunnels" && page !== "tunnels") {
    window.UDRTunnels?.close();
    if (el("fleet-panel").open) resetFleet();
    el("subscriptions-panel").open = false;
    el("sub-password").value = el("sub-url").value = "";
    clearComparison();
  }
  if (currentPage === "tools" && page !== "tools") {
    el("switch-password").value = "";
    el("switch-apply").disabled = true;
  }
  if (currentPage === "settings" && page !== "settings") el("access-panel").open = false;
  if (currentPage === "logs" && page !== "logs") el("events-panel").open = false;
  if (currentPage === "clients" && page !== "clients") el("active-clients-panel").open = false;
  if (currentPage === "tools" && page !== "tools") el("support-panel").open = false;
  for (const item of pageLinks) {
    const active = item === link;
    if (active) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
    el("page-" + item.dataset.page).hidden = !active;
  }
  currentPage = page;
  if (page === "connections") window.UDRConnections?.open(el("page-connections"), api, language);
  if (page === "tunnels") window.UDRTunnels?.open(el("tunnel-library"), api, language, (choices, trial) => {
    for (const source of Object.values(sources)) source.updateSaved(choices);
    el("config").toggleAttribute("data-trial", trial);
    buttons();
  }, () => {
    clearSecrets();
    resetEditors();
    if (token) refresh();
  });
  const title = el("page-heading");
  title.textContent = link.textContent.trim();
  if (page === "settings" && (el("dashboard").hasAttribute("data-limited") || trafficPaused())) el("access-panel").open = true;
  if (page === "logs") el("events-panel").open = true;
  if (page === "overview" && !el("quality-panel").hidden) loadQuality();
  if (page === "router") el("report-panel").open = true;
  if (page === "clients") el("active-clients-panel").open = el("traffic-panel").open = true;
  if (vpnJump && page === "routing" && !el("routing-config").hidden) {
    el("route-options").open = true;
    exitEditor.openVpn();
  } else if (focus) {
    title.focus({preventScroll:true});
    window.scrollTo(0, 0);
  }
}
function pageMenu(limited, setup) {
  const available = {
    overview:limited || !setup, tunnels:!limited, connections:!limited, clients:!limited && !setup,
    routing:!limited, dns:!limited && !el("dns-config").hidden,
    tools:!limited && !setup, router:!limited && !setup, logs:!limited && !setup, settings:true
  };
  if (trafficPaused()) {
    for (const key of Object.keys(available)) available[key] = key === "overview" || key === "settings" ||
      (["routing","logs"].includes(key) && !limited);
  }
  if (limited && latest?.role !== "operator") {
    el("other-profiles").hidden = true;
    el("other-routes").replaceChildren();
  }
  firstPage = available.overview ? "overview" : "tunnels";
  el("domain-jump").hidden = el("client-routes").parentElement.hidden = el("routing-config").hidden;
  const signature = JSON.stringify(available);
  if (pageSignature !== signature) {
    pageSignature = signature;
    const options = [];
    for (const link of pageLinks) {
      const key = link.dataset.page;
      link.hidden = !available[key];
      if (!link.hidden) options.push(new Option(link.textContent.trim(), key));
    }
    el("page-select").replaceChildren(...options);
  }
  selectPage(location.hash.startsWith("#/") ? location.hash.slice(2) : "");
}
function navigate(page) {
  selectPage(page, {push:true, focus:true});
}
for (const link of pageLinks) link.addEventListener("click", event => {
  if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) return;
  event.preventDefault();
  navigate(link.dataset.page);
});
el("page-select").onchange = event => navigate(event.target.value);
el("routing-quick").onclick = () => navigate("routing");
el("router-traffic-jump").onclick = () => {
  if (!token || latest?.role !== "admin" || el("routing-config").hidden) return;
  el("route-options").open = true;
  el("rt-router_pbr").focus({preventScroll:true});
  el("rt-router_pbr").scrollIntoView({block:"center"});
};
window.addEventListener("hashchange", () => selectPage(location.hash.slice(2), {focus:true}));
function openPolicy(id) {
  if (el("routing-config").hidden) return;
  navigate("routing");
  if (currentPage !== "routing") return;
  if (id!=="domain-policy") el("route-options").open = true;
  const section = el(id);
  section.open = true;
  section.querySelector("summary").focus({preventScroll:true});
  section.scrollIntoView({block:"start"});
}
el("client-routes").onclick = () => openPolicy("client-policy");
el("domain-routes").onclick = () => openPolicy("domain-policy");

function openChannelTest(id, role) {
  if (occupied() || el("dashboard").hasAttribute("data-limited") ||
      (id !== "primary" && !toolTargets[id]?.enabled)) return;
  navigate("tools");
  if (currentPage !== "tools") return;
  el("tool-profile").value = id;
  el("tool-kind").value = "diagnose";
  toolButtons();
  el("tool-role").value = role;
  toolButtons();
  el("tool-kind").focus();
}

const nativeFamily = {ipv4:"IPv4",ipv6:"IPv6",both:"IPv4 + IPv6"};
function protectionText(profile) {
  if (profile.emergency_wan) return "Kill Switch · аварийный WAN";
  if (nativeFamily[profile.native_mode]) return "Исключение UniFi" + " · " + nativeFamily[profile.native_mode];
  if (profile.kill_switch === true) return "Kill Switch · проверен";
  if (profile.kill_switch === false) return "Kill Switch · сбой";
  return "Kill Switch · нет данных";
}

function showProtection(node, profile) {
  node.textContent = profile.rail ? protectionText(profile) : "";
  node.dataset.ok = profile.emergency_wan ? "false" : String(profile.kill_switch ?? "");
}

function clearPath() {
  el("path-card").hidden = el("path-test").hidden = true;
  el("path-profile").replaceChildren();
  for (const id of ["rail","channel","mode","latency","state"]) el("path-" + id).textContent = "";
  el("path-flow").removeAttribute("data-status");
  el("path-test").onclick = null;
}

function trafficPath() {
  if (!latest || el("channels").hidden || !latest.rail) return clearPath();
  if (trafficPaused() && latest.traffic_mode.phase !== "direct") return clearPath();
  const select = el("path-profile"), old = select.value;
  const admin = latest.role === "admin";
  const active = latest.running && roleByDevice(latest.active);
  const routes = {...(admin ? toolTargets : operatorEntries), primary:{
    enabled:true, rail:latest.rail, kill_switch:latest.kill_switch, emergency_wan:latest.emergency_wan, native_mode:latest.native_mode,
    active, active_ok:latest.running && latest[active]?.ok, latency_ms:{[active]:latest[active]?.ms}
  }};
  const slots = ["primary", ...Object.keys(routes).filter(id => id !== "primary" && routes[id].enabled)];
  if (Array.from(select.options, o => o.value).join(",") !== slots.join(",")) {
    select.replaceChildren(...slots.map(id => new Option(id === "primary" ? "Основной профиль" : "Профиль " + id, id)));
    if (slots.includes(old)) select.value = old;
  }
  select.disabled = slots.length === 1;
  const slot = select.value, row = routes[slot], role = row.active;
  if (latest.traffic_mode?.phase === "direct") {
    el("path-flow").dataset.status = "direct";
    el("path-rail").textContent = row.rail;
    el("path-channel").textContent = "WAN";
    el("path-mode").textContent = "Без туннеля";
    el("path-latency").textContent = "Напрямую";
    el("path-state").textContent = "Прямой выход включён администратором. Kill Switch приостановлен.";
    el("path-state").dataset.ok = "";
    el("path-test").hidden = true;
    el("path-test").onclick = null;
    el("path-card").hidden = false;
    return;
  }
  const ms = row.latency_ms?.[role];
  const status = row.emergency_wan ? "emergency" : row.kill_switch === false ? "unsafe" :
    row.kill_switch !== true ? "unknown" : !role ? "blocked" : row.active_ok ? "vless" : "down";
  el("path-flow").dataset.status = status;
  el("path-rail").textContent = row.rail;
  el("path-channel").textContent = row.emergency_wan ? "WAN" : names[role] ||
    (status === "blocked" ? "Блокировка" : "Нет канала");
  el("path-mode").textContent = row.emergency_wan ? "Без туннеля" : role ? routeType(slot,role) : "—";
  el("path-latency").textContent = row.emergency_wan ? "Напрямую" : status === "blocked" ? "Нет выхода" :
    role && Number.isFinite(ms) ? "HTTPS · " + ms + " мс" : "Нет данных";
  const notes = {
    vless:"Маршрут через туннель и Kill Switch подтверждены.",
    emergency:"Аварийный WAN. Трафик выходит напрямую до истечения разрешения.",
    blocked:"Нет доступного канала. Kill Switch блокирует выход.",
    unsafe:"Нарушена защита маршрута. Проверьте правила Kill Switch.",
    unknown:"Нет подтверждения защиты. Проверьте службу и правила PBR.",
    down:"Защита включена, проверка активного канала не прошла."
  };
  el("path-state").textContent = nativeFamily[row.native_mode] ?
    protectionText(row) + ". " + "Возможен прямой выход через WAN." : notes[status];
  el("path-state").dataset.ok = status === "vless" ? "true" : status === "unknown" ? "" : "false";
  el("path-test").hidden = !admin || !role || Boolean(row.emergency_wan);
  el("path-test").disabled = occupied();
  el("path-test").onclick = () => openChannelTest(slot, role);
  el("path-card").hidden = false;
}
el("path-profile").onchange = trafficPath;

// A manual hold changes the live priority, never the saved channel order.
// Only the worker snapshot can confirm a switch. A successful POST just queues it.
let overviewSeen = 0;
function quickButtons() {
  const block = occupied() || !overviewSeen || Date.now() - overviewSeen > 25000;
  for (const button of document.querySelectorAll(".activate,.auto-choice,.assign-role,.exchange-pair"))
    button.disabled = block || button.dataset.ready !== "true";
}
async function quickChoice(button, id, rail, role, feedback) {
  if (occupied() || button.disabled || !token || !["admin","operator"].includes(latest?.role)) return;
  if (!overviewSeen || Date.now() - overviewSeen > 25000) return refresh();
  busy = true;
  feedback.textContent = "Применяем…";
  feedback.dataset.ok = "";
  buttons();
  const session = token;
  try {
    if (!await api("profiles/priority", {id, rail, ...priorityChoice(role, "hold")})) return;
    feedback.textContent = "";
    delete feedback.dataset.until;
    if (role === "auto") delete feedback.dataset.request;
    else feedback.dataset.request = role;
    await refresh();
  } catch (error) {
    if (session === token) {
      feedback.textContent = error.message;
      feedback.dataset.ok = "false";
      feedback.dataset.until = Date.now() + 20000;
    }
  } finally {
    busy = false;
    buttons();
  }
}
const roleDraftHint = "Роли изменились. Черновик остался в форме. Проверьте канал перед сохранением.";
// Overview always acts on the last saved revision. Draft values, especially
// password-manager fills, must never be sent as part of this action.
const reviewAfterSwap = new Set();
function checkDraftTarget(form) {
  return !reviewAfterSwap.has(form) || confirm("Роли изменились. Применить правки к каналам в новом порядке?");
}
async function assignedEditors(slot, session, role, target) {
  if (slot === "primary") {
    const moved = [role,target].filter(key => sources[key]);
    if (moved.some(key => sources[key].dirty())) {
      reviewAfterSwap.add("config");
      el("confirm").checked = false;
      result(roleDraftHint);
    }
    if (moved.some(key => tuningDirty.has("mtu_" + key)) || tuningDirty.has("preferred")) {
      reviewAfterSwap.add("tuning");
      tuningResult(roleDraftHint);
    }
  }
  const previous = profileView, old = previous?.profiles[slot];
  const [data] = await Promise.all([
    old ? api("profiles").catch(() => null) : null,
    refreshAssignedChain(slot, session)
  ]);
  if (!old || token !== session || previous !== profileView) return;
  const row = data?.profiles?.[slot];
  if (!row || row.rail !== old?.rail) return;
  previous.profiles[slot] = row;
  if (el("profile-id").value !== slot) return;
  // Refresh only the saved status. Rebuilding the form would erase its
  // replacement links, quality limits and a pending shared-channel order.
  const edited = old.shared && old.shared.join(",") !== sharedOrder.join(",");
  if (row.shared && !edited) {
    sharedOrder = [...row.shared];
    renderShared();
  }
  showProfileState(row);
  if (edited || ["main","backup"].some(key => el("profile-" + key).value.trim()))
    profileResult(roleDraftHint);
}

async function assignRole(button, slot, row, role, target, result, current) {
  if (occupied() || trafficPaused() || button.disabled || !token || latest?.role !== "admin") return;
  if (!overviewSeen || Date.now() - overviewSeen > 25000) return refresh();
  const entry = latest.channel_catalog?.[slot];
  if (!button.isConnected || !entry || entry.current !== current || entry.rail !== row.rail ||
      !entry.channels[role] || !entry.channels[target] || entry.channels[role].reserved ||
      entry.channels[target].reserved || role === target) return refresh();
  const session = token;
  const report = (label, ok) => {
    result.textContent = label;
    result.dataset.ok = ok;
    result.dataset.until = Date.now() + 20000;
    delete result.dataset.request;
  };
  sequence++;
  clearTimeout(timer);
  busy = el("logout").disabled = true;
  buttons();
  report("Меняю роли и проверяю маршрут…", "");
  let editors;
  try {
    const saved = await api("profiles/assign", {id:slot, rail:row.rail, current:entry.current, role, target});
    if (saved && token === session) {
      report("Роли поменялись. Маршрут и Kill Switch проверены.", true);
      editors = assignedEditors(slot, session, role, target);
    }
  } catch (error) {
    if (token === session) report(error.message, false);
  } finally {
    // Start the live status refresh immediately, in parallel with any open
    // editors. A second click must wait for the new saved revision.
    try {
      if (token === session) {
        overviewSeen = 0;
        await Promise.all([refresh(), editors]);
      }
    } finally {
      busy = el("logout").disabled = false;
      buttons();
    }
  }
}
function roleButtons(button, slot, row, safe, result) {
  const role = button.dataset.activate, entry = latest.channel_catalog?.[slot];
  let actions = button.parentElement;
  if (!actions.classList.contains("channel-actions")) {
    actions = document.createElement("div");
    actions.className = "channel-actions";
    button.replaceWith(actions);
    actions.append(button);
  }
  for (const target of ["main","backup"]) {
    let assign = actions.querySelector('[data-assign="' + target + '"]');
    const visible = latest.role === "admin" && !button.hidden && role !== target &&
      row.roles.includes(target) && entry?.rail === row.rail && entry?.channels?.[role] &&
      entry.channels[target] && !entry.channels[role].reserved && !entry.channels[target].reserved &&
      !(entry.same_ip && extraRoles.includes(role));
    if (!visible) { assign?.remove(); continue; }
    if (!assign) {
      assign = document.createElement("button");
      assign.type = "button";
      assign.className = "assign-role quiet";
      assign.dataset.assign = target;
      assign.textContent = target === "main" ? "Назначить основным" : "Назначить резервным";
      actions.append(assign);
    }
    const server = key => entry.channels[key].host + ":" + entry.channels[key].port;
    const required = role === "main" ? "backup" : role;
    assign.dataset.ready = Boolean(safe && Number.isFinite(row.latency_ms?.[required]) && !trafficPaused());
    assign.title = assign.dataset.ready === "true" ?
      "Поменять местами" + " · " + server(role) + " ↔ " + server(target) :
      "Дождитесь проверки канала и Kill Switch.";
    assign.setAttribute("aria-label", assign.textContent + " · " + server(role) + " · " + row.rail);
    assign.onclick = () => assignRole(assign, slot, row, role, target, result, entry.current);
  }
}
function pairChooser(slot, row, bar, safe, result) {
  const entry = latest.channel_catalog?.[slot];
  const choices = row.roles.filter(k => entry?.channels?.[k] && !entry.channels[k].reserved);
  const compatible = (a,b) => a !== b && (!entry.same_ip || extraRoles.includes(a) === extraRoles.includes(b));
  const options = choices.filter(a => choices.some(b => compatible(a,b)));
  let pair = bar.querySelector(".role-pair");
  if (latest.role !== "admin" || entry?.rail !== row.rail || row.roles.length < 3 || options.length < 2) {
    pair?.remove();
    return;
  }
  const key = JSON.stringify([entry.current, options, profileNames[slot]?.channels]);
  // Never apply a selection made before a background change to two new servers.
  if (pair && pair.dataset.key !== key) {
    if (pair.open && !busy) {
      result.textContent = "Список изменился. Выберите каналы заново.";
      result.dataset.ok = "false";
      result.dataset.until = Date.now() + 20000;
    }
    pair.remove();
    pair = null;
  }
  const option = role => {
    const node = entry.channels[role];
    return new Option(channelName(slot, role) + " · " + node.host + ":" + node.port, role);
  };
  if (!pair) {
    pair = document.createElement("details");
    pair.className = "role-pair";
    pair.dataset.key = key;
    const summary = document.createElement("summary"), grid = document.createElement("div");
    summary.textContent = "Поменять два канала";
    summary.setAttribute("aria-label", summary.textContent + " · " + row.rail);
    for (const label of ["Первый канал", "Второй канал"]) {
      const field = document.createElement("label"), select = document.createElement("select");
      field.append(label, select);
      grid.append(field);
    }
    const first = grid.querySelector("select");
    first.replaceChildren(...options.map(option));
    first.value = options.find(a => a !== "main" && options.some(b => b !== "main" && compatible(a,b))) || options[0];
    const apply = document.createElement("button");
    apply.type = "button";
    apply.className = "exchange-pair";
    apply.textContent = "Поменять местами";
    grid.append(apply);
    pair.append(summary, grid, document.createElement("p"));
    bar.append(pair);
  }
  const [first, second] = pair.querySelectorAll("select");
  const apply = pair.querySelector("button"), note = pair.querySelector("p");
  function sync() {
    const a = first.value, previous = second.value;
    if (second.dataset.for !== a) {
      const rest = options.filter(b => compatible(a,b));
      second.replaceChildren(...rest.map(option));
      second.value = rest.includes(previous) ? previous : rest.find(b => b !== "main") || rest[0];
      second.dataset.for = a;
    }
    const b = second.value, main = a === "main" || b === "main";
    const required = row.roles.indexOf(a) > row.roles.indexOf(b) ? a : b;
    const ready = safe && !trafficPaused() && Number.isFinite(row.latency_ms?.[required]) &&
      (main || Number.isFinite(row.latency_ms?.[row.active]));
    apply.dataset.ready = Boolean(ready);
    note.textContent = !ready ? "Дождитесь проверки канала и Kill Switch." : main ?
      "Изменится основной сервер. Открытые соединения могут прерваться." :
      "Порядок резервов сохранится. Активный сервер останется прежним.";
    apply.onclick = () => assignRole(apply, slot, row, a, b, result, entry.current);
    quickButtons();
  }
  first.onchange = second.onchange = sync;
  sync();
}
function showChoice(slot, cards, bar, row) {
  const allowed = ["admin","operator"].includes(latest?.role) && row.enabled && row.rail && row.roles.length > 1;
  bar.hidden = !allowed;
  for (const button of cards.querySelectorAll(".activate")) {
    button.hidden = !allowed || !row.roles.includes(button.dataset.activate);
    button.dataset.ready = "false";
  }
  if (!allowed) {
    for (const button of cards.querySelectorAll(".assign-role")) button.remove();
    bar.replaceChildren();
    return;
  }
  if (!bar.childElementCount || bar.dataset.rail !== row.rail) {
    bar.dataset.rail = row.rail;
    const hint = document.createElement("span"), result = document.createElement("span");
    hint.setAttribute("role", "status");
    result.setAttribute("role", "alert");
    const auto = document.createElement("button");
    auto.type = "button";
    auto.className = "auto-choice quiet";
    auto.textContent = "Автовыбор канала";
    auto.setAttribute("aria-label", auto.textContent + " · " + row.rail);
    bar.replaceChildren(hint, result, auto);
  }
  const [hint, result, auto] = bar.children;
  const manual = row.temporary_priority;
  const safe = row.kill_switch === true && !row.emergency_wan && row.active;
  if (result.dataset.until && !busy && (Date.now() >= Number(result.dataset.until) ||
      (manual && result.dataset.ok !== "false"))) {
    result.textContent = "";
    delete result.dataset.until;
  }
  if (result.dataset.request && !busy && !manual && row.kill_switch != null) {
    result.textContent = "Ручной выбор снят. Работает автовыбор.";
    result.dataset.ok = "";
    result.dataset.until = Date.now() + 15000;
    delete result.dataset.request;
  }
  if (manual && result.dataset.request !== manual.role) delete result.dataset.request;
  const pending = manual?.until_failure && manual.role !== row.active;
  auto.hidden = !manual;
  auto.dataset.ready = Boolean(manual);
  auto.onclick = () => quickChoice(auto, slot, row.rail, "auto", result);
  const label = pending ? "Ожидаем переключения" + " · " + channelName(slot,manual.role) :
    manual?.until_failure ? channelName(slot,manual.role) + " до отказа или отмены" :
    manual ? channelName(slot,manual.role) + " до " + new Date(Date.now() + manual.remaining_seconds * 1000).toLocaleTimeString(locale) :
    "Ручной выбор действует до отказа или отмены.";
  hint.hidden = Boolean(result.textContent && !manual);
  if (hint.textContent !== label) hint.textContent = label;
  for (const button of cards.querySelectorAll(".activate")) {
    const role = button.dataset.activate, active = role === row.active && row.active_ok && !row.emergency_wan;
    button.dataset.active = active;
    button.dataset.ready = Boolean(!button.hidden && safe && !active && !pending && Number.isFinite(row.latency_ms?.[role]));
    button.textContent = active ? "Активен" : pending && manual.role === role ? "Ожидаем переключения" : "Активировать";
    button.setAttribute("aria-label", button.textContent + " · " + row.rail + " · " + channelName(slot,role));
    button.onclick = () => quickChoice(button, slot, row.rail, role, result);
    roleButtons(button, slot, row, safe && !pending, result);
  }
  pairChooser(slot, row, bar, safe && !pending, result);
  quickButtons();
}

function showOtherProfiles(targets) {
  const panel = el("other-profiles"), content = el("other-routes");
  const rows = Object.entries(targets).filter(([, row]) => row.enabled);
  const limited = latest?.role !== "admin";
  panel.hidden = !rows.length || (limited && latest?.role !== "operator");
  if (panel.hidden) {
    content.replaceChildren();
    return;
  }
  // Update text in place so the current keyboard focus survives a poll.
  const key = JSON.stringify([limited, rows.map(([id, row]) => [id, row.rail, row.roles, readableProfile(id)])]);
  if (content.dataset.key !== key || !content.childElementCount) {
    content.dataset.key = key;
    content.replaceChildren(...rows.map(([id, row]) => {
      const section = document.createElement("section");
      const heading = document.createElement("h3");
      heading.textContent = readableProfile(id) + " · " + row.rail;
      const active = document.createElement("span");
      active.className = "state";
      const guard = document.createElement("small");
      guard.className = "guard";
      const links = document.createElement("div");
      links.className = "route-latency";
      for (const role of row.roles || ["main", "backup"]) {
        const button = document.createElement("button");
        button.className = "quiet";
        button.type = "button";
        button.onclick = () => openChannelTest(id, role);
        button.dataset.role = role;
        button.title = limited ? "" : "Открыть диагностику канала";
        const box = document.createElement("div"), activate = document.createElement("button");
        activate.type = "button";
        activate.className = "activate";
        activate.disabled = activate.hidden = true;
        activate.dataset.activate = role;
        box.append(button, activate);
        links.append(box);
      }
      const bar = document.createElement("div");
      bar.className = "channel-choice";
      section.append(heading, active, guard, links, bar);
      return section;
    }));
  }
  rows.forEach(([slot, row], i) => {
    const section = content.children[i];
    const state = section.querySelector(".state");
    showProtection(section.querySelector(".guard"), row);
    state.dataset.ok = Boolean(row.active_ok && !row.emergency_wan);
    state.textContent = row.emergency_wan ? "WAN без туннеля" : !row.active ? "Нет канала" :
      (row.active_ok ? channelName(slot,row.active) : "Требуется проверка");
    for (const button of section.querySelectorAll("button[data-role]")) {
      const role = button.dataset.role, ms = row.latency_ms?.[role];
      const up = qualityView?.profiles?.[slot]?.channels?.[role]?.total.up_pct;
      const endpoint = !limited && latest.channel_catalog?.[slot]?.channels?.[role];
      button.textContent = channelName(slot,role) + (endpoint ? " · " + endpoint.host + ":" + endpoint.port : "") +
        " · " + (Number.isFinite(ms) ? ms + " мс" : startupLabel(row.quality?.[role]) || "—") +
        (up == null ? "" : " · " + percentDay(up) + " · " + qualityPeriod());
      button.classList.toggle("selected", role === row.active && row.active_ok);
      button.disabled = limited || occupied();
    }
    showChoice(slot, section, section.querySelector(".channel-choice"), {roles:["main","backup"], ...row});
  });
}

function showTuning(data, setup) {
  el("tuning").hidden = !data.rail || setup;
  targetGroup("",data);
  tuningSaved = el("tuning").hidden ? null : {mtu_main:data.main.mtu, mtu_backup:data.backup.mtu, recover:data.recover,
    ...Object.fromEntries(Object.keys(checkIds).map(k => [k, data[k] ?? checkDefaults[k]])),
    preferred:data.preferred || "auto", latency_limit_ms:data.latency_limit_ms ?? 0, loss_limit_pct:data.loss_limit_pct ?? 0};
  if (tuningSaved) for (const [k,id] of Object.entries(tuningIds)) if (!tuningDirty.has(k)) el(id).value = tuningSaved[k];
}
const mbps = v => typeof v === "number" ? (v/1e6).toFixed(2) + " Мбит/с" : "—";
const mibText = v => typeof v === "number" ? (v/1048576).toFixed(1) + " МиБ" : "—";
function showMetrics(data) {
  const t = data.telemetry;
  el("vlbackup-rates").closest(".metric").hidden = Boolean(data.single);
  el("metrics").hidden = !data.rail;
  const stats = [];
  if (t?.disk?.total) stats.push("Диск /data · свободно " + mibText(t.disk.free) + " из " + mibText(t.disk.total));
  if (t?.temperature_c != null) stats.push(t.temperature_c + " °C");
  if (t?.uptime_seconds != null) stats.push("В работе " + Math.floor(t.uptime_seconds / 86400) + " д " +
    Math.floor(t.uptime_seconds / 3600 % 24) + " ч " + Math.floor(t.uptime_seconds / 60 % 60) + " мин");
  el("storage-summary").textContent = stats.join(" · ");
  el("resource-summary").textContent = t ? "CPU UDR: " + (t.cpu ?? "—") + "% · RAM: " + mibText(t.memory?.used) + " / " + mibText(t.memory?.total) : "Нет свежих данных.";
  for (const role of primaryRoles(data)) {
    const name = deviceFor(role, data), graph = devices[role];
    const row = t?.channels?.[name] || {}, points = t?.series || [];
    el(graph+"-rates").textContent = "RX " + mbps(row.rx_bps) + " · TX " + mbps(row.tx_bps) +
      "\nXray CPU " + (row.cpu ?? "—") + "% · RAM " + mibText(row.rss) +
      (row.memory_limit_bytes ? "\ncgroup · " + mibText(row.memory_current_bytes) + " / " +
        mibText(row.memory_limit_bytes) + (row.oom_kills ? " · OOM × " + row.oom_kills : "") : "");
    const values = points.flatMap(p => ["rx_bps","tx_bps"].map(k => p.channels?.[name]?.[k])).filter(Number.isFinite);
    const maximum = Math.max(1000000, ...values);
    for (const [key,suffix] of [["rx_bps","rx"],["tx_bps","tx"]]) {
      let pen = false, path = "";
      points.forEach((point,i) => {
        const v = point.channels?.[name]?.[key];
        if (!Number.isFinite(v)) { pen = false; return; }
        const x = (320 * i / Math.max(119, points.length-1)).toFixed(1), y = (95 - 94 * v / maximum).toFixed(1);
        path += (pen ? "L" : "M") + x + " " + y + " "; pen = true;
      });
      el(graph+"-"+suffix).setAttribute("d",path);
    }
    el(graph+"-scale").textContent = "Шкала 0–" + mbps(maximum) + " · до 120 отсчётов";
  }
  el("switch-history").textContent = switchText(data.history);
}

function switchText(history) {
  const reason = {emergency:"аварийный WAN без туннеля", loss:"ошибки HTTPS", network:"серии TLS", quality:"задержка", unavailable:"отказ канала", available:"канал доступен",
    temporary:"временный приоритет", manual:"ручной выбор", restart:"перезапуск канала", test:"проверка переключения",
    preferred:"возврат на приоритетный", routing:"восстановление маршрута или сбой PBR"};
  const end = (device, role, fallback) => device && names[role] ? names[role] + " (" + device + ")" : device || fallback;
  return (history || []).slice(-50).reverse().map(e => {
    const header = new Date(e.time * 1000).toLocaleString(locale) + "  " + end(e.from, e.from_role, "нет") +
      " → " + end(e.to, e.to_role, "блок") + " · " + (reason[e.reason] || e.preferred || "—");
    if (e.reason !== "unavailable" || !e.outage) return header;
    const stages = probeStages(e.outage.stages);
    return header + "\n  " + "Неудачных проверок подряд" + " " + e.outage.checks +
      " · " + "длительность серии" + " " + e.outage.span_ms + " мс" +
      (stages.length ? " · " + stages.join(", ") : "");
  }).join("\n") || "Нет событий.";
}
let toolTargets = {}, switchPreview = null;
const localChecks = ["quick","audit","guard-check","self-check","subnets-check"];
function setToolTargets(targets) {
  toolTargets = targets;
  const select = el("tool-profile"), selected = select.value;
  const entries = Object.entries(targets).filter(([, row]) => row.enabled);
  const marker = JSON.stringify([profileNames,entries.map(([id, row]) => [id, row.rail])]);
  if (select.dataset.options !== marker) {
    select.dataset.options = marker;
    select.replaceChildren(new Option(readableProfile("primary","Основной профиль"), "primary"),
      ...entries.map(([id, row]) => new Option(readableProfile(id) + " · " + row.rail, id)));
    if (entries.some(([id]) => id === selected)) select.value = selected;
  }
  toolButtons();
}
function toolButtons() {
  const kind = el("tool-kind").value, slot = el("tool-profile").value;
  const secondary = slot === "primary" ? null : toolTargets[slot];
  const path = kind.startsWith("path-"), multi = ["path-ip","path-speed"].includes(kind);
  const choices = secondary ? secondary.roles || ["main","backup"] : primaryRoles(latest);
  channelOptions(el("tool-role"), [...choices, ...(multi ? ["all"] : []), ...(path ? ["wan"] : [])], false, slot);
  const role = el("tool-role").value;
  const compare = kind === "translate-compare", other = el("tool-other");
  el("tool-other-row").hidden = other.disabled = !compare;
  if (compare) channelOptions(other, choices.filter(key => key !== role), false, slot);
  const missingPair = compare && (!other.value || other.value === role || !choices.includes(other.value));
  for (const [field, visible] of Object.entries({target:path && !multi, method:kind==="path-ping",
      tries:kind==="path-ping",hops:kind==="path-trace",wan:multi && role==="all"})) {
    const node=el("tool-"+field);
    el("tool-"+field+"-row").hidden=node.disabled=!visible;
    node.required=visible && field!=="wan";
    if (!visible && field==="wan") node.checked=false;
  }
  const method=el("tool-method");
  method.querySelector('[value="icmp"]').disabled=role!=="wan";
  if (role!=="wan" && method.value==="icmp") method.value="auto";
  for (const option of el("tool-mib").options)
    option.disabled=kind==="path-speed" && role==="all" && Number(option.value)>16;
  if (el("tool-mib").selectedOptions[0]?.disabled) el("tool-mib").value="16";
  const checkSwitch = kind === "switch-check", allProfiles = ["bulk", "selftest", ...localChecks].includes(kind);
  el("tool-role-label").hidden = allProfiles || checkSwitch;
  const ready = checkSwitch && switchPreview?.profile === slot && !el("tools").hidden && !toolRunning;
  el("switch-preview").hidden = !ready;
  if (!ready) el("switch-password").value = "";
  el("switch-apply").disabled = !ready || occupied() || !el("switch-password").value;
  el("tool-start").textContent = checkSwitch ? "Проверить готовность" : "Запустить";
  el("tool-profile-label").hidden = allProfiles;
  document.querySelectorAll(".speed-field").forEach(field => {
    field.hidden = kind !== "speed" && (kind !== "path-speed" || Boolean(field.querySelector("#tool-mode")));
  });
  el("tools-fields").disabled = occupied();
  const active = secondary ? secondary.active : roleByDevice(latest?.active);
  const activeOK = secondary ? secondary.active_ok : latest?.[active]?.ok;
  const channelReady = secondary ? secondary.enabled : latest?.[path && ["all","wan"].includes(role)?"main":role]?.host;
  const sharedOnly = secondary?.shared && (kind === "mtu" || checkSwitch);
  if (!secondary && isNexusChannel(latest?.[role]) && ["mtu","trace"].includes(kind)) {
    el("tool-start").disabled = true;
    el("tool-hint").textContent = kind === "mtu" ?
      "Для Nexus CONNECT-IP используется фиксированный MTU 1280." :
      "Для Nexus используйте проверку HTTP/3 в разделе «Туннели».";
    return;
  }
  el("tool-start").disabled = occupied() || (!latest?.running && kind !== "selftest" && !localChecks.includes(kind)) || (!allProfiles && !checkSwitch && !channelReady) ||
    missingPair || Boolean(sharedOnly) || (kind === "mtu" && (!active || active === role || !activeOK));
  if (sharedOnly) {
    el("switch-preview").hidden = el("switch-apply").disabled = true;
    el("switch-password").value = "";
    el("tool-hint").textContent = "Для этой операции нужен профиль с собственными каналами. В общем профиле можно проверить связь и скорость.";
    return;
  }
  el("tool-hint").textContent = kind === "path-ping" ?
    (role==="wan" ? "WAN напрямую. В режиме авто при отсутствии ответа ICMP проверяется TCP 443." :
    "Для туннеля измеряется TCP с проверкой сертификата TLS. Укажите узел с HTTPS. DNS-запрос пойдёт через выбранный канал.") :
    kind === "path-trace" ? (role==="wan" ? "TCP 443 через WAN. Адреса переходов скрыты." :
    "Показан путь до интерфейса TUN. Доступность удалённого узла проверяется отдельно по TLS.") :
    kind === "path-ip" ? "Проверка через HTTPS на 1.1.1.1. Вторая половина внешнего IPv4 скрыта." :
    kind === "path-speed" ? "На каждый выход две загрузки и до 16 МиБ отдачи. Сравнение идёт последовательно, при выборе всех каналов доступно до 16 МиБ на загрузку." :
    localChecks.includes(kind) ? "Локальная проверка без новых сетевых запросов и изменения настроек." :
    kind === "selftest" ?
    "Проверка служб, PBR, Kill Switch, DNS, MTU и связи по всем каналам. Может занять несколько минут. Настройки не изменятся." :
    checkSwitch ?
    "Сначала проверим приоритетный канал, резерв и защиту маршрута. Трафик продолжит идти как обычно." :
    kind === "mtu" ?
    "Только неактивный туннель. До 48 МиБ загрузки, временные перезапуски. При отказе другого канала тест прервётся. Результат — рекомендация, не автоматическая запись." :
    kind === "speed" ? "2 × объём download + до 16 МиБ upload. Для BBR/Cubic сначала самостоятельно смените и проверьте алгоритм на том же VPS, затем повторите замер с соответствующей меткой." :
    kind === "bulk" ? "По одному запросу на 3 МиБ с таймаутом 12 с через каждый канал." :
    missingPair ? "Для сравнения добавьте в профиль второй туннель." :
    compare ? "Четыре пары загрузок HTML translate.google.com на одном IPv4. Каналы проверяются по очереди, порядок меняется. Маршрут устройств сохранится. До 16 МиБ." :
    kind === "translate" ? "Три загрузки HTML translate.google.com на одном IPv4 через выбранный канал. Без cookies, перенаправлений и выполнения JavaScript. До 6 МиБ." :
    kind === "ping" ? "Три независимых запроса HTTPS через туннель. Время включает TCP, TLS и ответ сервера." :
    kind === "trace" ? "Путь по WAN до сохранённого IPv4 выбранного VPS. До 24 переходов, адреса скрыты." :
    "Два DNS-запроса к 1.1.1.1 через выбранный канал. Отдельно проверяются UDP, DNS-over-HTTPS, внешний IPv4 и соответствие MTU настройке.";
  if (!allProfiles && secondary?.shared && role !== "wan") {
    const mapping = secondary.shared.map((owner, i) => [choices[i], owner])
      .filter(([local]) => role === "all" || local === role || (compare && local === other.value))
      .map(([local, owner]) => channelName(slot, local) + " → " + channelName("primary", owner));
    el("tool-hint").textContent += " " + "Общие каналы" + " · " + mapping.join(", ");
  }
}
const stageNames = {tls_handshake:"TLS", tls_certificate:"сертификат TLS", tcp_connect:"TCP",
  http_exchange:"ответ HTTP", http_status:"статус HTTP", tunnel_setup:"запуск TUN",
  tun_socket:"сокет TUN", probe_unknown:"прочее"};
function timingDetail(probe) {
  const stages = probe.failed_stages;
  if (!stages?.length) return "";
  const parts = stages.map((stage, i) => "цель " + (i + 1) + " · " + (stageNames[stage] || "прочее"));
  if (probe.https_ms != null) parts.push(stages.length === 1 ? "ответила вторая цель" : "ответила третья цель");
  if (probe.https_total_ms != null) parts.push("всего " + probe.https_total_ms + " мс");
  return " · сбой · " + parts.join(" · ");
}
function showTool(job) {
  toolRunning = Boolean(job.running);
  if (switchPreview?.confirmation !== job.confirmation) el("switch-password").value = "";
  switchPreview = job.ok && job.kind === "switch-check" && job.confirmation ? job : null;
  if (job.targets && latest?.role === "admin") {
    setToolTargets(job.targets);
    showOtherProfiles(job.targets);
  }
  const marker = JSON.stringify(job);
  if (marker === previousTool) return;
  previousTool = marker;
  const r = job.result;
  let lines = [job.message || ""];
  if (job.profile && names[job.role] && !(r && job.kind === "trace")) lines.push((job.profile === "primary" ? "Основной профиль" :
    "Профиль " + job.profile) + " · " + names[job.role]);
  if (r && localChecks.includes(job.kind) && job.kind!=="quick") {
    const titles = {...auditTitles, binding:"PBR", guard_ipv4:"Kill Switch IPv4", guard_ipv6:"Kill Switch IPv6",
      blackhole:"Blackhole", router_rules:"Правила роутера", router_paths:"Активные маршруты",
      vpn_subnets:"Выбранные VPN-подсети", connected:"Интерфейсы подсетей", return_routes:"Обратные маршруты"};
    const format = checks => Object.entries(checks).map(([k,v]) =>
      (v===true?"✓ ":v===false?"× ":"? ") + (titles[k] || k)).join(" · ");
    lines.push(r.disabled ? "Правила не включены." : format(r.checks));
    for (const [slot,row] of Object.entries(r.profiles)) {
      lines.push("", readableProfile(slot), format(row.checks));
      if (row.native_mode) lines.push(protectionText(row));
      for (const [role,checks] of Object.entries(row.channels)) lines.push(names[role] + " · " + format(checks));
    }
  }
  if (r && ["selftest","quick"].includes(job.kind)) {
    const verdict = value => value ? "OK" : "×";
    const title = id => id === "primary" ? "Основной профиль" : "Профиль " + id;
    lines.push("Системные проверки пройдены · " + r.passed + " · нет данных · " + r.unknown);
    if (r.count) lines.push("Замечаний · " + r.count);
    for (const [i, row] of r.findings.entries()) {
      const place = [row.profile && title(row.profile), names[row.role]].filter(Boolean).join(" · ");
      lines.push("", [i ? "#" + (i + 1) : "Первая проблема", place, row.reason].filter(Boolean).join(" · "),
        "Следующий шаг по SSH · " + row.command);
    }
    if (r.count > r.findings.length) lines.push("Полный список по SSH · udr-vless diagnose --full");
    if (r.findings.some(row=>row.code==="duplicates"))
      lines.push("Для исправления откройте «Роутер», выполните сверку и выберите очистку повторов.");
    for (const [slot, row] of Object.entries(r.profiles)) {
      lines.push("", title(slot) + (row.emergency ? " · " + "WAN без туннеля" : ""),
        "PBR " + verdict(row.binding && row.route) + " · Blackhole " + verdict(row.blackhole) +
        " · Kill Switch IPv4 " + verdict(!row.emergency && row.guard_ipv4) + " · IPv6 " + verdict(row.guard_ipv6));
      if (row.native_mode) lines.push(protectionText(row));
      for (const [role, probe] of Object.entries(row.channels)) {
        lines.push(names[role] + " · HTTPS " + (probe.https_ms == null ? "×" : probe.https_ms + " мс") + timingDetail(probe) +
          " · UDP DNS " + verdict(probe.udp_dns) + " · DoH " + verdict(probe.doh) +
          " · IPv4 " + verdict(probe.external_ip) + " · MTU " + verdict(probe.mtu_ok));
        for (const line of resolverLines(probe.resolvers)) lines.push("  " + line);
      }
    }
  }
  if (r && ["switch-check", "switch-test"].includes(job.kind)) {
    const route = (job.profile === "primary" ? "Основной профиль" : "Профиль " + job.profile) +
      " · " + names[r.source] + " → " + names[r.target];
    lines.push(route, r.mode === "switched" ? "Маршрут через резерв и защита PBR подтверждены." :
      "Резерв готов. Рабочий маршрут не изменялся.",
      "Проверок до перехода · " + r.cycles,
      "Восстановление · " + r.recover + " с · минимальный интервал · " + r.min_dwell + " с");
    el("switch-route").textContent = route;
  }
  if (r && job.kind === "diagnose") lines.push("HTTPS: " + (r.https_ms == null ? "ошибка" : r.https_ms + " мс") + timingDetail(r),
    "UDP DNS: " + (r.udp_dns ? "OK" : "нет подтверждения"), "DoH · " + (r.doh ? "OK" : "нет подтверждения"),
    ...resolverLines(r.resolvers),
    "Внешний IPv4: " + (r.external_ip || "не получен"), "MTU · " + (r.mtu ?? "—") + (r.mtu_ok ? " · OK" : " · проверьте настройку"));
  if (r && job.kind === "ping") {
    lines.push("HTTPS · " + r.received + " из " + r.samples_ms.length,
      r.samples_ms.map(ms => ms == null ? "сбой" : ms + " мс").join(" · "));
    if (r.median_ms != null) lines.push("Медиана " + r.median_ms + " мс");
    if (r.failed_stages?.some(stages => stages.length)) {
      r.samples_ms.forEach((value,i) => {
        const text = timingDetail({https_ms:value, failed_stages:r.failed_stages[i],
          https_total_ms:r.samples_total_ms?.[i]});
        if (text) lines.push("Проба " + (i + 1) + text);
      });
      if (r.median_total_ms != null) lines.push("Медиана с учётом всех попыток · " + r.median_total_ms + " мс");
    }
  }
  if (r && job.kind === "translate-compare") {
    lines.push(r.target + " · DNS на UDR " + r.dns_ms + " мс",
      "Успешных пар " + r.pairs + " из " + r.rounds);
    for (const key of [r.role, r.other]) {
      const row = r.results[key], m = row.median;
      lines.push(channelName(r.profile, key) + " · " + row.received + " из " + r.rounds,
        row.samples.map(s => s.ok ? s.total_ms + " мс" : s.error === "timeout" ? "таймаут" :
          s.http && s.http !== 200 ? "HTTP " + s.http : "сбой").join(" · "));
      if (row.received) lines.push("Первый байт " + m.first_byte_ms + " · весь HTML " + m.total_ms + " мс");
    }
    const delta = r.first_minus_second.total_ms;
    if (delta != null) {
      lines.push("Медиана разницы за весь HTML, мс" + " · " + channelName(r.profile, r.role) +
        " − " + channelName(r.profile, r.other) + " = " + delta);
    }
    if (!r.ok) lines.push("Часть пар неполная. Повторите сравнение.");
    else if (delta === 0) lines.push("В этой серии разница между каналами равна нулю.");
    else if (Number.isFinite(delta)) lines.push("В этой серии быстрее" + " · " +
      channelName(r.profile, delta > 0 ? r.other : r.role) + " · " + Math.abs(delta) + " мс");
  }
  if (r && job.kind === "translate") {
    lines.push(r.target + " · DNS на UDR " + r.dns_ms + " мс");
    for (const [i, sample] of r.samples.entries()) {
      const http = sample.http ? "HTTP " + sample.http : "нет ответа";
      lines.push((i + 1) + ". " + http + (sample.ok ? " · " + sample.bytes + " Б · " + sample.total_ms + " мс" :
        sample.error === "timeout" ? " · таймаут" : " · сбой"));
    }
    const m = r.median;
    if (r.received) lines.push("Медианы от начала запроса, мс", "TCP " + m.connect_ms + " · TLS " + m.tls_ms,
      "Первый байт " + m.first_byte_ms + " · весь HTML " + m.total_ms);
  }
  if (r && job.kind === "speed") {
    lines.push("MTU " + r.mtu + " · " + r.target + " · " + r.mib + " МиБ");
    r.samples.forEach(s => lines.push(s.streams + " соедин. · " + s.mbps + " Мбит/с · " + s.seconds + " с · CPU " + s.cpu + "%"));
    lines.push("Отдача (1 соединение): " + (r.upload_mbps == null ? "нет подтверждения" : r.upload_mbps + " Мбит/с"), "Ускорение: " + r.ratio + "×");
    if (r.comparison) for (const [mode,row] of Object.entries(r.comparison)) lines.push(mode.toUpperCase()+" (метка оператора): "+row.download_mbps+" / "+(row.upload_mbps ?? "—")+" Мбит/с");
  }
  if (r && job.kind === "bulk") {
    const errors = {timeout:"таймаут", incomplete:"неполная загрузка", no_fresh_state:"нет свежих данных",
      tunnel_changed:"туннель изменился", curl_unavailable:"curl недоступен",
      curl_failed:"ошибка запроса", invalid_result:"нет результата"};
    for (const [id, channels] of Object.entries(r.profiles)) {
      lines.push("", id === "primary" ? "Основной профиль" : "Профиль " + id);
      for (const [role, samples] of Object.entries(channels)) {
        for (const sample of samples) {
          const parts = [names[role], mibText(sample.received) + " из " + mibText(r.bytes)];
          if (sample.seconds != null) parts.push(sample.seconds + " с");
          if (sample.first_byte_seconds != null) parts.push("первый байт " + sample.first_byte_seconds + " с");
          if (sample.http) parts.push("HTTP " + sample.http);
          if (!sample.ok) parts.push(errors[sample.error] || "сбой");
          lines.push(parts.join(" · "));
        }
      }
    }
  }
  if (r && job.kind?.startsWith("path-")) {
    for (const [role,row] of Object.entries(r.results)) {
      lines.push("", (role==="wan" ? "WAN" : names[role]) + " · " + (row.ok ? "OK" : "×"));
      if (row.error==="unavailable") { lines.push("Нет результата. Проверьте маршрут и DNS."); continue; }
      if (job.kind==="path-ip") lines.push(row.external_ip || "—");
      if (job.kind==="path-speed") {
        for (const sample of row.samples) lines.push(sample.streams + " × ↓ " + (sample.mbps ?? "—") + " Мбит/с");
        lines.push("↑ " + (row.upload_mbps ?? "—") + " Мбит/с");
      }
      if (job.kind==="path-ping") {
        lines.push((row.method==="tcp_tls" ? "TCP + TLS" : row.method.toUpperCase()) + " · " +
          row.samples_ms.map(latencyDay).join(" / "), "Медиана" + " · " + latencyDay(row.median_ms) +
          " · " + "Неудачные пробы" + " " + percentDay(row.failed_pct));
      }
      if (job.kind==="path-trace") {
        if (row.proxy) lines.push("Видны только переходы до прокси.", "TLS · " + latencyDay(row.tls_ms));
        if (row.error) lines.push("Ошибка трассировки." + " " + row.error);
        for (const hop of row.hops) lines.push(hop.hop + " · " + latencyDay(hop.rtt_ms) + " " + (hop.annotation || ""));
      }
    }
  }
  if (r && job.kind === "trace") {
    const errors = {
      wan_route_unavailable: "Не найден маршрут через WAN профиля.",
      traceroute_missing: "На UDR отсутствует traceroute с поддержкой TCP.",
      traceroute_timeout: "Истекло время трассировки.",
      traceroute_failed: "Не удалось выполнить TCP-трассировку.",
      invalid_result: "Получен неполный вывод traceroute.",
    };
    const profile = r.profile === "primary" ? "Основной профиль" : "Профиль " + r.profile;
    lines.push(profile + " · " + names[r.role]);
    if (r.error) lines.push(errors[r.error] || "Ошибка трассировки.");
    else if (r.reached) lines.push("Адрес назначения ответил.");
    for (const hop of r.hops) {
      lines.push(hop.hop + " · " + (hop.rtt_ms == null ? "нет ответа" : hop.rtt_ms + " мс")
        + (hop.annotation ? " · " + hop.annotation : ""));
    }
  }
  if (r && job.kind === "mtu") {
    r.samples.forEach(s => lines.push("MTU " + s.mtu + ": " + (s.mbps == null ? "нет результата" : s.mbps + " Мбит/с · HTTPS " + s.https_ms + " мс · DNS " + s.udp_dns_ok + "/3")));
    lines.push("Исходный MTU: " + r.original, "Рекомендуемый: " + r.recommended, r.note);
  }
  el("tool-result").textContent = lines.join("\n");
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

async function api(path, body, etag) {
  const session = token;
  const signal = new AbortController();
  const timeout = setTimeout(() => signal.abort(), path === "subscriptions/pair" ? 180000 :
    path === "security/policy" && body?.action === "preview" ? 1515000 :
    path === "vps/manage" && body?.operation === "versions" ? 540000 :
    path === "backup" && body?.action?.startsWith("sftp-") ? 375000 :
    body ? 90000 : ["support","system","traffic-mode"].includes(path) ? 35000 : 12000);
  try {
    const options = {cache:"no-store", mode:"same-origin", signal:signal.signal};
    if (body) Object.assign(options, {method:"POST", body:JSON.stringify(body),
      headers:{"Content-Type":"application/json", "X-CSRF":token}});
    if (path === "dns" || path === "routing") {
      if (!etag) throw Object.assign(new Error("Не получена версия настроек."), {status:428});
      options.headers["If-Match"] = etag;
    }
    if (language === "en") options.headers = {...options.headers, "X-UDR-Language":"en"};
    const res = await fetch("/api/" + path, options);
    const data = res.ok && (path.endsWith(".csv") || path==="update/log" || (path==="backup" && body?.action==="download")) ?
      await res.arrayBuffer() : await res.json();
    if (session !== token) return null;
    if (res.status === 401 && path !== "login") {
      const expired = Boolean(token);
      signedOut();
      message(expired ? "Сеанс истёк. Войдите заново." : "");
      return null;
    }
    if (!res.ok) throw Object.assign(new Error(data.error || "Ошибка запроса."), {status:res.status});
    if (path === "status") data.etag = res.headers.get("ETag");
    return data;
  } finally {
    clearTimeout(timeout);
  }
}

// Drafts are local until an explicit, read-only comparison. Never prefill from
// saved credentials. Invalidate pending file reads and replies on every edit.
const linkEditor = (() => {
  const dialog = el("link-dialog"), form = el("link-form"), raw = el("draft-raw");
  const use = el("link-use"), check = el("link-check"), status = el("link-status");
  const file = el("link-file"), review = el("link-review"), options = el("link-options");
  const keys = Object.keys(VlessDraft.parse("").values);
  const field = key => el("draft-" + key);
  const invalid = "Нужна одна ссылка vless:// до 8192 символов или текстовый файл UTF-8 до 32 КиБ.";
  let target = null, base = null, approved = "", revision = 0;

  function reset(note = "") {
    ++revision;
    approved = "";
    use.disabled = true;
    check.disabled = false;
    status.textContent = note;
    status.dataset.ok = "false";
    review.replaceChildren();
  }
  function close() {
    reset();
    target = base = null;
    form.reset();
    raw.type = "password";
    el("link-target").textContent = "";
    options.open = el("link-more").open = false;
    if (dialog.open) dialog.close();
  }
  function active() {
    if (!target || !dialog.open) return false;
    const {input, where, source, session, snapshot} = target;
    const now = where();
    return token === session && latest?.role === "admin" && !input.matches(":disabled") &&
      !input.closest("[hidden]") && !occupied() && input.value === snapshot &&
      now.profile === source.profile && now.role === source.role && now.current === source.current;
  }
  function unchanged(id) {
    if (id !== revision) return false;
    if (active()) return true;
    close();
    return false;
  }
  function reality() {
    el("draft-reality").hidden = field("security").value !== "reality" &&
      !field("pbk").value && !field("sid").value;
  }
  function fill(parsed) {
    base = parsed;
    const values = (base || VlessDraft.parse("")).values;
    for (const key of keys) field(key).value = values[key];
    reality();
    check.disabled = !base || !base.link;
  }
  function fromText() {
    reset();
    try { fill(VlessDraft.parse(raw.value)); }
    catch {
      fill(null);
      status.textContent = invalid;
    }
  }
  function build() {
    if (!base) throw new Error("VLESS");
    const values = Object.fromEntries(keys.map(key => [key,field(key).value]));
    // Unknown select values must not silently fall back to another protocol.
    if ([...options.querySelectorAll("select")].some(s => s.selectedIndex < 0)) throw new Error("VLESS");
    return VlessDraft.build(base, values);
  }
  function fromFields() {
    reset();
    reality();
    try {
      raw.value = build();
    } catch {
      check.disabled = true;
      raw.value = "";
      status.textContent = base ? "Проверьте сервер, порт, UUID и выбранные параметры." : invalid;
    }
  }
  async function importFile(files) {
    if (!active()) return;
    reset();
    check.disabled = true;
    const id = revision;
    raw.type = "password";
    el("link-show").checked = false;
    try {
      const parsed = await VlessDraft.fromFiles(files);
      if (!unchanged(id)) return;
      raw.value = parsed.link;
      fill(parsed);
    } catch {
      if (!unchanged(id)) return;
      status.textContent = invalid;
    }
  }
  function show(view) {
    const {current, draft, changed, unreadable, duplicate} = view;
    const table = document.createElement("table");
    function row(values, heading = false, change = false) {
      const tr = table.insertRow();
      if (change) tr.className = "changed";
      values.forEach((v, i) => {
        const cell = document.createElement(heading || !i ? "th" : "td");
        if (heading || !i) cell.scope = heading ? "col" : "row";
        cell.textContent = v || "—";
        tr.append(cell);
      });
    }
    function display(server, key) {
      if (!server) return "";
      if (key === "encrypted") return server.encrypted ? "Да" : "Нет";
      if (key === "type" || key === "security" || key === "flow") {
        return [...field(key).options].find(o => o.value === server[key])?.textContent || server[key];
      }
      return server[key];
    }
    row(["Параметр", "Сейчас", "Черновик"], true);
    for (const [key,label] of Object.entries({host:"Сервер",port:"Порт", type:"Транспорт",
           security:"Защита",flow:"Flow",encrypted:"VLESS Encryption"})) {
      row([label, display(current,key), display(draft,key)], false, current && current[key] !== draft[key]);
    }
    review.append(table);
    const note = (text, warn=false) => {
      const p = document.createElement("p");
      p.textContent = text;
      if (warn) p.dataset.ok = "false";
      review.append(p);
    };
    if (current) {
      const groups = {credentials:"UUID и ключи", handshake:"параметры TLS и REALITY", transport:"параметры транспорта"};
      note(changed.length ? "Изменены скрытые параметры — " + changed.map(key => groups[key]).join(", ") :
        "Скрытые параметры совпадают.");
    }
    if (unreadable) note("Часть сохранённых ссылок не удалось сравнить.", true);
    if (duplicate) note("Такой адрес уже есть в профиле. Для двух портов одного IPv4 нужно отдельное подтверждение.", true);
    if (!draft.encrypted && draft.security === "none") note("Нет TLS, REALITY или VLESS Encryption. Туннель не шифрует трафик.", true);
  }
  form.onsubmit = async event => {
    event.preventDefault();
    if (!active() || check.disabled) return;
    reset();
    let link;
    try {
      link = build();
      if (!link || link !== raw.value.trim()) throw new Error("VLESS");
    } catch {
      status.textContent = invalid;
      return;
    }
    const {profile,role} = target.source, id = revision;
    check.disabled = true;
    status.textContent = "Проверка…";
    status.removeAttribute("data-ok");
    try {
      const view = await api("links/preview", {profile,role,link});
      if (!view || !unchanged(id)) return;
      show(view);
      approved = link;
      use.disabled = false;
      status.textContent = "Ссылка проверена. Настройки на UDR не изменены.";
      status.dataset.ok = "true";
      review.scrollIntoView({block:"nearest"});
    } catch (error) {
      if (!unchanged(id)) return;
      reset(error.status ? error.message : "Ошибка запроса.");
    } finally {
      if (id === revision) check.disabled = false;
    }
  };
  use.onclick = () => {
    if (!approved || !active()) return close();
    try {
      if (approved !== raw.value.trim() || approved !== build()) return reset(invalid);
    } catch { return reset(invalid); }
    const input = target.input;
    input.value = approved;
    close();
    input.dispatchEvent(new Event("input", {bubbles:true}));
    input.focus();
  };
  el("link-cancel").onclick = close;
  dialog.oncancel = event => { event.preventDefault(); close(); };
  window.addEventListener("pagehide", close);
  dialog.onclose = () => { if (!dialog.open && target) close(); };
  raw.oninput = fromText;
  el("link-show").onchange = () => {
    raw.type = active() && el("link-show").checked ? "text" : "password";
  };
  raw.onpaste = event => {
    const text = event.clipboardData?.getData("text/plain");
    if (text && /[\r\n]/.test(text)) {
      event.preventDefault();
      raw.value = text.trim();
      if (/[\r\n]/.test(text.trim())) {
        raw.value = "";
        reset(invalid);
        fill(null);
      } else fromText();
    }
  };
  options.oninput = fromFields;
  el("link-browse").onclick = () => file.click();
  file.onchange = () => {
    const files = Array.from(file.files);
    file.value = "";
    if (files.length) importFile(files);
  };
  function dropZone(element, open) {
    element.ondragover = event => {
      if (event.dataTransfer.types.includes("Files")) event.preventDefault();
    };
    element.ondrop = event => {
      event.preventDefault();
      if (event.dataTransfer.files.length && open()) importFile(Array.from(event.dataTransfer.files));
    };
  }
  dropZone(dialog, active);
  function bind(input, where) {
    const button = document.createElement("button"), box = document.createElement("div");
    button.type = "button";
    button.className = "quiet";
    button.id = input.id + "-draft";
    button.setAttribute("aria-haspopup", "dialog");
    button.textContent = "Файл и редактор";
    const label = input.parentElement;
    button.setAttribute("aria-label", button.textContent + " · " + label.textContent.trim());
    box.className = "link-tools";
    if (label.classList.contains("link-block")) {
      label.classList.remove("link-block");
      box.classList.add("link-block");
    }
    label.replaceWith(box);
    box.append(label,button);
    const open = () => {
      if (dialog.open || !token || latest?.role !== "admin" || occupied() ||
          input.matches(":disabled") || input.closest("[hidden]")) return false;
      const source = where();
      if (!source.profile || !source.role) return false;
      target = {input, where, source, snapshot:input.value, session:token};
      const profile = source.profile === "primary" ? "Основной профиль" : readableProfile(source.profile);
      const channel = {main:"Основной канал", backup:"Резервный канал"}[source.role] || names[source.role];
      el("link-target").textContent = profile + " · " + (channel || "Новый резерв");
      raw.value = input.value;
      fromText();
      dialog.showModal();
      dialog.scrollTop = 0;
      return true;
    };
    button.onclick = open;
    dropZone(box, open);
  }
  return {bind, close};
})();

function isNexusChannel(item) {
  return item?.type === "nexus · QUIC / HTTP/3";
}

function nexusEditor(key, block) {
  const box = block.querySelector(".nexus"), fields = {};
  for (const input of box.querySelectorAll("[data-nexus]")) {
    fields[input.dataset.nexus] = input;
    input.id = key + "-nexus-" + input.dataset.nexus;
  }
  const pick = box.querySelector(".nexus-import"), check = box.querySelector(".nexus-probe");
  const message = box.querySelector(".nexus-result");
  const [serverHint, caHint] = box.querySelectorAll(".log-hint");
  serverHint.id = key + "-nexus-server-hint";
  caHint.id = key + "-nexus-ca-hint";
  fields.host.setAttribute("aria-describedby", serverHint.id);
  fields.ca.setAttribute("aria-describedby", caHint.id);
  let generation = 0, pending = false, pin = "";
  function note(text, ok = null) {
    message.textContent = text;
    message.dataset.ok = ok === null ? "" : String(ok);
    message.hidden = !text;
  }
  function invalidate() {
    generation++;
    pending = false;
    note("");
  }
  function clear() {
    invalidate();
    pin = "";
    for (const input of Object.values(fields)) input.value = input.defaultValue;
  }
  function ready() {
    const valid = fields.host.value.trim() && fields.host.validity.valid &&
      fields.port.validity.valid && /^[a-zA-Z0-9_-]{43}$/.test(fields.token.value) &&
      fields.sni.validity.valid && fields.ca.validity.valid;
    check.disabled = !valid || pending || occupied();
    check.textContent = pending ? "Проверка…" : "Проверить HTTP/3";
    return Boolean(valid && !pending);
  }
  function payload() {
    return {protocol:"nexus", host:fields.host.value.trim(), port:fields.port.valueAsNumber,
      sni:fields.sni.value.trim(), token:fields.token.value, ca:fields.ca.value.trim(), pin};
  }
  box.addEventListener("input", event => {
    if (event.target === fields.ca) pin = "";
    if (event.target !== fields.file) invalidate();
  });
  pick.onclick = () => fields.file.click();
  fields.file.onchange = async () => {
    const file = fields.file.files[0];
    if (!file || box.hidden || occupied()) return;
    clear();
    const request = generation, session = token;
    pending = true;
    buttons();
    try {
      if (!file.size || file.size > 16384) throw new Error();
      const bundle = JSON.parse(await file.text());
      if (request !== generation || session !== token || box.hidden) return;
      const p = bundle.profile;
      const secret = atob(bundle.secret), ca = atob(bundle.ca || "");
      if (!p || typeof p.Host !== "string" || !p.Host || p.Host.length > 253 ||
          !Number.isInteger(p.Port) || p.Port < 1 || p.Port > 65535 ||
          typeof (p.TLSName ?? "") !== "string" || (p.TLSName || "").length > 253 ||
          !["","h3","auto"].includes(p.Transport ?? "") || !["","token"].includes(p.Auth ?? "") ||
          p.Cert || bundle.certificate || (p.CA && !ca) || ca.length > 4096 ||
          (p.Pin && (!ca || !/^[a-fA-F0-9]{64}$/.test(p.Pin))) || !/^[a-zA-Z0-9_-]{43}$/.test(secret)) throw new Error();
      fields.host.value = p.Host;
      fields.port.value = p.Port;
      fields.sni.value = p.TLSName || "";
      fields.token.value = secret;
      fields.ca.value = ca;
      pin = p.Pin || "";
      note("Профиль загружен. Сверьте адрес и проверьте соединение.");
    } catch {
      if (request === generation) note("Нужен профиль Nexus в формате JSON с токеном и поддержкой HTTP/3.", false);
    } finally {
      if (request === generation) { pending = false; buttons(); }
    }
  };
  check.onclick = async () => {
    if (box.hidden || occupied() || !ready()) return;
    invalidate();
    const request = generation;
    pending = true;
    note("Проверяем TLS, HTTP/3 и CONNECT-IP…");
    buttons();
    try {
      const data = await api("nexus/probe", payload());
      if (!data || request !== generation || box.hidden) return;
      if (data.transport !== "h3" || data.protocol !== "connect-ip" || data.mtu !== 1280) {
        throw new Error("Сервер не подтвердил HTTP/3 и CONNECT-IP.");
      }
      note("HTTP/3 · CONNECT-IP · MTU 1280 · " + data.rtt_ms + " мс" + (data.ipv6 ? " · IPv6" : ""), true);
    } catch (e) {
      if (request === generation) note(e.message, false);
    } finally {
      if (request === generation) { pending = false; buttons(); }
    }
  };
  return {box, clear, ready, payload};
}

function editor(key, name) {
  const block = el("source").content.firstElementChild.cloneNode(true);
  const get = css => block.querySelector(css);
  const link = get(".link-block input"), ssh = get(".ssh");
  const saved = get(".saved-tunnel"), savedList = get(".saved-list");
  const h3 = nexusEditor(key, block);
  link.id = key;
  linkEditor.bind(link, () => ({profile:"primary",role:key}));
  block.id = key + "-editor";
  get("legend").textContent = name;
  get(".switch").setAttribute("aria-label", "Способ подключения · " + name);
  const fields = {};
  for (const input of block.querySelectorAll("[data-name]")) {
    fields[input.dataset.name] = input;
    input.id = key + "-" + input.dataset.name;
  }
  const logHint = get(".ssh .log-hint");
  logHint.id = key + "-logs-hint";
  fields.logs.setAttribute("aria-describedby", logHint.id);
  function resetOptions() {
    fields.logs.checked = false;
    fields.bbr.value = "system";
  }
  const scan = get(".ssh .scan"), info = get(".ssh .scan-result"), connection = get(".connection");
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
  function select(mode) {
    invalidate();
    resetOptions();
    h3.clear();
    link.value = "";
    ssh.disabled = ssh.hidden = mode !== "vps";
    h3.box.disabled = h3.box.hidden = mode !== "nexus";
    saved.disabled = saved.hidden = mode !== "saved";
    savedList.value = "";
    link.disabled = get(".link-block").hidden = mode !== "link";
    for (const option of ["link","vps","nexus","saved"]) get("." + option + "-mode").setAttribute("aria-pressed", option === mode);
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
  get(".link-mode").onclick = () => {if (link.disabled) select("link");};
  get(".vps-mode").onclick = () => {if (ssh.hidden) select("vps");};
  get(".nexus-mode").onclick = () => {if (h3.box.hidden) select("nexus");};
  get(".saved-mode").onclick = () => {if (saved.hidden) select("saved");};
  get(".saved-add").onclick = () => window.UDRTunnels?.add(key);
  savedList.onchange = () => { result(""); buttons(); };
  scan.onclick = async () => {
    if (busy || running || !canScan()) return;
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
    reset:() => select("link"),
    clearNexus:h3.clear,
    dirty:() => Boolean(link.value.trim() || !ssh.hidden || !h3.box.hidden || !saved.hidden),
    isSaved:() => !saved.hidden,
    updateSaved(choices) {
      const current = savedList.value;
      savedList.replaceChildren(new Option("Выберите туннель", ""));
      for (const entry of choices) {
        const option = new Option(entry.label, entry.id);
        option.disabled = !entry.available;
        savedList.add(option);
      }
      if (current && choices.some(c => c.id === current && c.available)) savedList.value = current;
    },
    isVps:() => !ssh.hidden,
    checked:() => Boolean(matches(verified)),
    ready() {
      scan.textContent = scanning ? "Проверяем SSH…" : verified ? "Проверить SSH ещё раз" : "Проверить SSH";
      scan.disabled = !canScan();
      if (!saved.hidden) return Boolean(savedList.value);
      if (!h3.box.hidden) return h3.ready();
      if (ssh.hidden) return !link.required || valid(link);
      return this.checked() && valid(fields.user) && valid(fields.port) && valid(fields.sni);
    },
    payload() {
      if (!saved.hidden) return {protocol:"saved", id:savedList.value};
      if (!h3.box.hidden) return h3.payload();
      if (ssh.hidden) return link.value.trim();
      return {...verified, user:fields.user.value.trim(), password:fields.password.value,
              port:fields.port.valueAsNumber, sni:fields.sni.value.trim(),
              logs:fields.logs.checked, bbr:fields.bbr.value === "bbr"};
    }
  };
}

for (const key of ["main","backup"]) {
  const name = names[key];
  const card = el("channel").content.firstElementChild.cloneNode(true);
  card.querySelector("h2").textContent = name;
  channels[key] = card;
  el("channels").append(card);
  sources[key] = editor(key, name);
}

for (const role of ["main","backup"]) {
  linkEditor.bind(el("profile-" + role), () => ({profile:el("profile-id").value, role}));
}
linkEditor.bind(el("chain-link"), () => {
  const profile = el("chain-profile").value;
  return {profile, role:el("chain-role").value, current:chainView?.profiles[profile]?.current};
});

function clearSecrets() {
  linkEditor.close();
  el("install-password").value = "";
  clearFleetSecrets(); clearChainSecrets();
  for (const source of Object.values(sources)) {
    source.clearNexus();
    source.fields.password.value = source.link.value = "";
  }
  el("confirm").checked = false;
  el("same-ip").checked = el("profile-same-ip").checked = false;
  el("profile-main").value = el("profile-backup").value = "";
}

function resetEditors() {
  reviewAfterSwap.delete("config");
  el("profile-single").checked = el("sub-single").checked = el("single-mode").checked = false;
  el("config").reset();
  for (const source of Object.values(sources)) source.reset();
}

function signedOut() {
  token = "";
  routeBoard.clear();
  el("route-options").open=false;
  trafficRequest = null;
  closeDirect();
  trafficError("");
  el("dashboard").removeAttribute("data-paused");
  el("traffic-banner").hidden = el("direct-open").hidden = el("vpn-resume").hidden = true;
  el("router-actions").hidden = true;
  resetDisplay();
  paintNames({});
  touchTime = 0;
  el("reboot-dialog").close();
  el("reboot-password").value = "";
  closeRestart();
  el("operator-seconds").value = el("primary-priority-seconds").value = el("profile-priority-seconds").value = "300";
  el("reboot-overview").hidden = el("reboot-report").hidden = true;
  sequence++;
  clearTimeout(timer);
  running = false;
  resetPages();
  previousJob = null;
  clearPath();
  overviewSeen = 0;
  el("primary-choice").replaceChildren();
  toolTargets = {};
  toolRunning = false; previousTool = ""; latest = tuningSaved = null; tuningDirty.clear();
  reviewAfterSwap.clear();
  revisions = []; revisionCatalog = null;
  el("history-scope").replaceChildren(new Option("Весь профиль",""));
  el("history-list").replaceChildren(); el("history-form").reset();
  el("traffic-panel").open = el("active-clients-panel").open = false;
  clearActiveClients(); el("traffic-rows").replaceChildren();
  el("traffic-status").textContent = ""; counting = null;
  clearDiagnostics(); clearQuality();
  resetReport();
  resetSecurity();
  el("history-result").textContent = ""; el("history-panel").open = false;
  el("copies-panel").open = false; resetCopies();
  el("transfer-panel").open = false; el("transfer-form").reset();
  el("transfer-target").options.length = 3; resetTransfer();
  switchPreview = null; el("switch-password").value = ""; el("switch-preview").hidden = true; el("switch-route").textContent = "";
  el("tuning").reset(); el("tools").reset(); tuningResult(""); el("tool-result").textContent = "";
  clearDoHTest(); el("doh-test").dataset.binding = ""; el("doh-test").hidden = true;
  el("doh-channel").replaceChildren(); delete el("doh-channel").dataset.optionsKey;
  dnsSaved = null; dnsDirty = false; el("dns-config").reset(); dnsResult(""); flushResult(""); el("dns-status").textContent="";
  rtSaved=null;rtDirty=false;rtBusy=false;el("routing-config").reset();rtResult("");el("rt-status").textContent="";el("rt-check-result").textContent="";showDevices([]);
  el("controller-panel").open=false; el("controller-status").textContent=el("label-result").textContent="";
  el("controller-refresh").disabled=el("controller-off").disabled=true;
  el("rt-router-report").textContent="";
  el("rt-vpn-subnet").replaceChildren(new Option("Выберите подсеть",""));
  el("sub-create").reset(); el("sub-add").open = false; el("sub-follow").checked = false;
  clearComparison(); subTargets = {}; subOptions();
  el("sub-profile").replaceChildren(new Option("Основной профиль","primary"));
  el("subscriptions-panel").open = false;
  nodeChecks.clear();
  showSubscriptions({});
  el("sub-result").textContent="";
  profileView = null;
  setToolTargets({});
  el("profiles-form").reset();
  el("profiles-panel").open = false;
  el("profile-id").replaceChildren();
  el("profile-rail").replaceChildren();
  profileResult("");
  rtTag = dnsTag = null;
  exitEditor.reset();
  filterCountries();
  resetEditors();
  clearSecrets();
  result("");
  el("dashboard").hidden = el("logout").hidden = true;
  el("brand-version").hidden = true;
  el("brand-version").textContent = "";
  resetAccess();
  resetExporter(); resetMqtt(); resetNotifications(); resetCore(); resetUpdate(); resetWan(); resetIPv6(); resetChain(); resetFleet(); syncStandbys(null);
  el("login").hidden = false;
  el("password").focus();
}

function buttons() {
  const blocked = occupied() || el("dashboard").hasAttribute("data-limited");
  quickButtons();
  trafficButtons();
  for (const button of document.querySelectorAll("#channels .ms,#other-routes [data-role]")) button.disabled = blocked;
  const single = el("single-mode").checked;
  const edits = single ? [sources.main] : Object.values(sources), servers = edits.filter(s => s.isVps());
  el("backup-editor").disabled = el("backup-editor").hidden = single;
  const install = servers.length > 0;
  const saved = edits.some(s => s.isSaved());
  el("same-ip-label").hidden = single || install || saved;
  if (single || install || saved) el("same-ip").checked = false;
  const ready = edits.map(s => s.ready()).every(Boolean);
  el("editors").disabled = occupied() || el("config").hasAttribute("data-trial");
  el("install-info").hidden = !install;
  if (!install) el("install-password").value = "";
  el("confirm").disabled = !servers.every(s => s.checked());
  el("confirm-label").querySelector("span").textContent = servers.length === 1
    ? "Я сверил отпечаток ключа SSH и разрешаю установить Xray на этот VPS."
    : "Я сверил оба отпечатка SSH и разрешаю установить Xray на оба VPS.";
  el("apply").textContent = install ? "Установить и подключить" : saved ? "Проверить назначения" : "Применить";
  el("apply").disabled = el("editors").disabled || !ready ||
    (install ? !el("confirm").checked || !el("install-password").value : !edits.some(s => s.dirty()));
  tuningButtons(); toolButtons(); dnsButtons(); rtButtons(); subscriptionButtons(); profileButtons(); chainButtons(); historyButtons(); transferControls(); copiesButtons();
  exporterButtons();
}

const selectedProfile = () => profileView?.profiles[el("profile-id").value];
let sharedOrder = [];

function renderShared() {
  const allowed = primaryRoles(latest);
  const available = allowed.filter(role => !sharedOrder.includes(role));
  el("profile-shared-add").disabled = !available.length;
  el("profile-shared-order").replaceChildren(...sharedOrder.map((role, i) => {
    const row = document.createElement("div"), pick = document.createElement("select");
    const label = Object.keys(names)[i];
    pick.setAttribute("aria-label", names[label]);
    pick.append(...allowed.map(key => new Option(names[key] + " · " + deviceFor(key), key)));
    if (!allowed.includes(role)) pick.add(new Option(names[role] + " · " + "Недоступен", role));
    pick.value = role;
    pick.onchange = () => {
      const previous = sharedOrder.indexOf(pick.value);
      if (previous !== -1) sharedOrder[previous] = role;
      sharedOrder[i] = pick.value;
      renderShared();
      profileButtons();
    };
    const number = document.createElement("strong");
    number.textContent = String(i + 1);
    row.append(number, pick);
    for (const [label, delta, title] of [["↑",-1,"Поднять"],["↓",1,"Опустить"],["×",0,"Убрать"]]) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "quiet";
      button.textContent = label;
      button.title = title;
      button.setAttribute("aria-label", title + " · " + names[role]);
      button.disabled = delta ? i + delta < 0 || i + delta >= sharedOrder.length : sharedOrder.length <= 1;
      button.onclick = () => {
        if (delta) [sharedOrder[i], sharedOrder[i + delta]] = [sharedOrder[i + delta], sharedOrder[i]];
        else sharedOrder.splice(i, 1);
        renderShared();
        profileButtons();
      };
      row.append(button);
    }
    return row;
  }));
}

function profileResult(text, ok = null) {
  const result = el("profile-result");
  result.textContent = text;
  result.dataset.ok = ok;
}

function profileButtons() {
  const row = selectedProfile(), locked = occupied() || profileLoading;
  const disabled = locked || !profileView;
  const fields = el("profile-fields");
  fields.disabled = disabled;
  el("profile-refresh").disabled = locked;
  el("profile-rail").disabled = Boolean(row);
  el("profile-loss").disabled = el("profile-latency").disabled = !row;
  const checks = Object.entries(extraChecks);
  for (const [,id] of checks) el("profile-" + id).disabled = !row;
  for (const mode of ["classic","compat"]) el("profile-checks-" + mode).disabled = !row;
  validateSeries("profile-");
  checkThreshold("profile-check-rx");
  const sharing = el("profile-share").checked;
  el("profile-share-label").hidden = Boolean(row && !row.shared);
  el("profile-share").disabled = Boolean(row);
  el("profile-shared").hidden = !sharing;
  el("profile-single-label").hidden = sharing || Boolean(row && row.roles?.length !== 1);
  for (const key of ["main","backup"]) el("profile-" + key).closest(".link-tools").hidden = sharing;
  const single = el("profile-single").checked;
  el("profile-same-ip-label").hidden = sharing || single;
  if (sharing || single) el("profile-same-ip").checked = false;
  el("profile-main").required = !row && !sharing;
  el("profile-main-draft").disabled = el("profile-main").disabled = sharing;
  el("profile-backup-draft").disabled = el("profile-backup").disabled = single || sharing;
  el("profile-backup").required = !single && !sharing && (!row || row.roles?.length === 1);
  const hasLinks = ["main", "backup"].some(role => el("profile-" + role).value.trim());
  const only = el("profile-only").checked;
  const hasReserve = sharedOrder.some(key => key !== "main");
  el("profile-only").disabled = !only && !hasReserve;
  const invalidShared = !sharedOrder.length || (only && !hasReserve) || sharedOrder.some(key => !primaryRoles(latest).includes(key));
  el("profile-save").disabled = disabled || !el("profile-rail").value || (sharing
    ? invalidShared || (row?.enabled && row.shared?.join(",") === sharedOrder.join(",") && Boolean(row.only) === only)
    : row?.enabled && !hasLinks);
  el("profile-save").textContent = row && !row.enabled ? "Включить профиль" : "Сохранить профиль";
  el("profile-quality").disabled = disabled || !row || !el("profile-latency").validity.valid ||
    !el("profile-loss").validity.valid || checks.some(([,id]) => !el("profile-" + id).validity.valid) ||
    (el("profile-latency").valueAsNumber === (row.latency_limit_ms ?? 0) &&
      el("profile-loss").valueAsNumber === (row.loss_limit_pct ?? 0) &&
      checks.every(([k,id]) => checkNumber(el("profile-" + id)) === (row[k] ?? checkDefaults[k])));
  el("profile-swap").disabled = disabled || hasLinks || !row || sharing || row.roles?.length === 1;
  el("profile-disable").disabled = disabled || !row?.enabled;
  el("profile-remove").disabled = disabled || !row || row.enabled;
  priorityButtons("profile", disabled || !row?.enabled || hasLinks, row?.temporary_priority, profileView?.observedAt);
  if (sharing) {
    el("profile-priority-restart").disabled = el("profile-priority-pause").disabled = true;
    for (const id of ["check-rx","check-age","network-samples","check-target","doh-check",
      "retry-after","retry-every","retry-late-after","retry-late-every"]) el("profile-" + id).disabled = true;
  }
}

function priorityButtons(prefix, disabled, current, observedAt = Date.now()) {
  channelOptions(el(prefix + "-priority-role"), prefix === "primary" ? primaryChoices(latest) :
    selectedProfile()?.roles || ["main","backup"], false, prefix==="primary"?"primary":el("profile-id").value);
  const until = current ? observedAt + current.remaining_seconds * 1000 : 0;
  const temporary = current?.until_failure || until > Date.now();
  for (const control of ["role", "seconds", "set", "restart"]) el(prefix + "-priority-" + control).disabled = disabled;
  el(prefix + "-priority-pause").disabled = disabled;
  if (el(prefix + "-priority-role").options.length === 1) {
    for (const control of ["role","seconds","set","restart"]) el(prefix + "-priority-" + control).disabled = true;
  }
  el(prefix + "-priority-clear").disabled = disabled || !temporary;
  el(prefix + "-priority-status").textContent = current?.until_failure ? names[current.role] + " до отказа или отмены" : temporary
    ? names[current.role] + " до " + new Date(until).toLocaleTimeString(locale)
    : "";
}

function priorityChoice(role, term) {
  if (role === "auto") return {role, seconds:0};
  return term === "hold" ? {role, seconds:0, until_failure:true} : {role, seconds:Number(term)};
}
function priorityFields(prefix, clear) {
  return priorityChoice(clear ? "auto" : el(prefix + "-priority-role").value, el(prefix + "-priority-seconds").value);
}

async function changePrimaryPriority(clear, restart = false, approval = null) {
  if (occupied() || !latest?.rail) return;
  busy = true;
  tuningResult("Применяем…");
  buttons();
  try {
    const fields = restart ? {role:el("primary-priority-role").value} : priorityFields("primary", clear);
    if (!await api(approval ? "profiles/restart-pause" : restart ? "profiles/restart" : "profiles/priority",
      {id:"primary", rail:latest.rail, ...fields, ...approval})) return;
    tuningResult(restart ? restartAccepted : clear ? "Временный приоритет отменён." : "Команда принята. Дождитесь следующей пробы.", true);
    await refresh();
  } catch (error) {
    tuningResult(error.message, false);
  } finally {
    busy = false;
    buttons();
  }
}

function probeStages(data) {
  return Object.entries(data || {}).map(([k,n]) => (stageNames[k] || "прочее") + " × " + n);
}

function startupLabel(sample) {
  return sample?.source === "queued" ? "В очереди" : sample?.source === "starting" ? "Запускается" : "";
}

function resolverLines(resolvers) {
  const lines = [];
  for (const [key,label] of [["primary","Основной DoH"],["secondary","Резервный DoH"]]) {
    const row = resolvers?.[key];
    if (!row) continue;
    const protocol = row.http2 ? "HTTP/2" : "HTTP/1.1";
    const value = row.error ? dohProblem(row.error) : protocol + " · " + row.ms + " мс";
    lines.push(label + " · " + value);
  }
  return lines;
}

function probeSummary(sample) {
  if (!sample) return "";
  const n = sample.network, d = sample.doh;
  const extras = [
    n && (n.valid ? "Серия TLS " + n.failed + "/" + n.samples + " · " + n.loss_pct + "%" +
      (n.median_ms == null ? "" : " · " + n.median_ms + " мс") : "Нет достоверной серии TLS"),
    sample.bad_series ? "Плохих серий подряд" + " " + sample.bad_series : "",
    d && ((d.resolvers ? resolverLines(d.resolvers).join(" · ") :
      "DoH " + (d.ok ? "OK" : "Ошибка") + " · " + d.ms + " мс") + " · " + d.age_seconds + " с назад")
  ].filter(Boolean);
  if (!sample.samples) return extras.join(" · ");
  const detail = probeStages(sample.stages), retries = probeStages(sample.fallback_stages);
  return "Ошибки HTTPS " + sample.failed + " из " + sample.samples + " (" + sample.loss_pct + "%)" +
    (sample.source === "rx" ? " · идёт трафик, проба " + sample.age_seconds + " с назад" : "") +
    (detail.length ? " · сбои по целям — " + detail.join(", ") : "") +
    (sample.fallbacks ? " · помогла другая цель " + sample.fallbacks : "") +
    (retries.length ? " (" + retries.join(", ") + ")" : "") +
    (sample.last_fallback && sample.last_total_ms != null ? " · последняя проба целиком " + sample.last_total_ms + " мс" : "") +
    (sample.retry_in ? " · повтор через " + sample.retry_in + " с" : "") +
    (extras.length ? " · " + extras.join(" · ") : "");
}

let displayView = null, displayGeneration = 0;
function paintNames(values) {
  const changed=JSON.stringify(values)!==JSON.stringify(profileNames);
  profileNames=values;
  for (const [role,card] of Object.entries(channels)) {
    const title=channelName("primary",role), device=deviceFor(role);
    const heading=card.querySelector("h2");
    if (heading.textContent!==title) heading.textContent=title;
    const graph=el(devices[role]+"-rates")?.closest(".metric")?.querySelector("h3");
    if (graph && graph.textContent!==title+" · "+device) graph.textContent=title+" · "+device;
  }
  if (!changed) return;
  for (const id of ["quality-profile","events-profile"]) {
    for (const option of el(id).options) if (option.value) option.textContent=readableProfile(option.value);
  }
  if (qualityView) qualityRoles(el("quality-role").value);
  for (const option of el("profile-id").options) {
    const row=profileView?.profiles?.[option.value];
    if (row) option.textContent=readableProfile(option.value,option.value)+" · "+row.rail;
  }
}
function resetDisplay() {
  displayGeneration++;
  displayView=null;
  el("display-panel").open=false;
  el("display-form").reset();
  for (const id of ["display-channels","display-slot","display-result"]) el(id).replaceChildren();
  el("display-fields").disabled=el("display-save").disabled=true;
  el("display-refresh").disabled=false;
}
function renderDisplay() {
  const slot=el("display-slot").value, record=displayView?.names[slot] || {};
  const roles=displayView?.roles[slot] || [];
  el("display-alias").value=record.alias || "";
  el("display-label").value=record.label || "";
  el("display-channels").replaceChildren(...roles.map(role=>{
    const label=document.createElement("label"), input=document.createElement("input");
    input.maxLength=40;
    input.dataset.role=role;
    input.id="display-role-"+role;
    input.value=record.channels?.[role] || "";
    input.placeholder=names[role];
    label.append(names[role],input);
    return label;
  }));
  el("display-save").disabled=el("display-fields").disabled=!roles.length;
}
async function loadDisplay(changes=null) {
  const slot=el("display-slot").value, id=++displayGeneration;
  const output=el("display-result");
  const save=Boolean(changes);
  const payload=save ? {profile:slot, changes, expected:displayView.expected} : undefined;
  el("display-save").disabled=el("display-fields").disabled=el("display-refresh").disabled=true;
  output.textContent="…";
  try {
    const data=await api("display",payload);
    if (!data || id!==displayGeneration || !el("display-panel").open) return;
    displayView=data;
    paintNames(data.names);
    const slots=["primary",..."12345678"].filter(key=>data.roles[key]);
    el("display-slot").replaceChildren(...slots.map(key=>new Option(readableProfile(key),key)));
    if (slots.includes(slot)) el("display-slot").value=slot;
    renderDisplay();
    output.textContent=save ? "Подписи сохранены." : slots.length ? "" : "Нет данных.";
    if (save && !occupied()) refresh();
  } catch (error) {
    if (id===displayGeneration) {
      output.textContent=error.message;
      el("display-fields").disabled=!displayView;
      el("display-save").disabled=!displayView || error.status===409;
    }
  } finally { if (id===displayGeneration) el("display-refresh").disabled=false; }
}
el("display-panel").ontoggle=()=>{
  if (el("display-panel").open) loadDisplay();
  else resetDisplay();
};
el("display-refresh").onclick=()=>loadDisplay();
el("display-slot").onchange=()=>{el("display-result").textContent="";renderDisplay();};
el("display-form").onsubmit=event=>{
  event.preventDefault();
  if (el("display-save").disabled || !displayView) return;
  const fields=el("display-channels").querySelectorAll("input");
  loadDisplay({alias:el("display-alias").value.trim(),label:el("display-label").value.trim(),
    channels:Object.fromEntries([...fields].map(input=>[input.dataset.role,input.value.trim()]))});
};

function showProfileSelection() {
  el("profile-switches").open = false;
  const row = selectedProfile();
  el("profile-share").checked = Boolean(row?.shared);
  el("profile-only").checked = Boolean(row?.only);
  sharedOrder = row?.shared ? [...row.shared] : primaryRoles(latest).slice(0, 2);
  renderShared();
  const rails = row ? [row.rail] : profileView.rails;
  el("profile-rail").replaceChildren(...rails.map(rail => new Option(rail, rail)));
  el("profile-single").checked = row?.roles?.length === 1;
  el("profile-same-ip").checked = false;
  el("profile-latency").value = row?.latency_limit_ms ?? 0;
  el("profile-loss").value = row?.loss_limit_pct ?? 0;
  targetGroup("profile-",row);
  for (const [k,id] of Object.entries(extraChecks)) el("profile-" + id).value = row?.[k] ?? checkDefaults[k];
  el("profile-main").value = el("profile-backup").value = "";
  showProfileState(row);
}
function showProfileState(row) {
  el("profile-switches").hidden = !row?.history?.length;
  el("profile-switch-history").textContent = row?.history?.length ? switchText(row.history) : "";
  el("profile-samples").textContent = Object.keys(names).map(role => {
    const sample = row?.quality?.[role], text = startupLabel(sample) || probeSummary(sample);
    return text ? channelName(el("profile-id").value, role) + " · " + text : "";
  }).filter(Boolean).join(" / ");
  el("profile-status").textContent = row
    ? (row.enabled ? "Включён · " + (row.emergency_wan ? "WAN без туннеля" : row.active ? "Канал: " + channelName(el("profile-id").value,row.active) : "Ожидает туннель") :
      "Отключён. Для удаления сначала снимите связанное правило PBR в UniFi.")
    : profileView.rails.length ? "Свободный ID" : "Создайте отдельное правило PBR в UniFi и обновите список.";
  if (row?.same_ip) el("profile-status").textContent += " · " + "Два порта одного IPv4";
  profileButtons();
}

async function loadProfiles() {
  const data = await api("profiles");
  if (!data) return;
  const select = el("profile-id");
  const id = select.value || Object.keys(data.profiles)[0] || "1";
  profileView = {...data, observedAt:Date.now()};
  select.replaceChildren(...Array.from({length:8}, (_, index) => {
    const number = String(index + 1), row = data.profiles[number];
    return new Option(row ? readableProfile(number,number) + " · " + row.rail : number + " · свободен", number);
  }));
  select.value = id;
  const sub = el("sub-profile"), subId = sub.value;
  sub.replaceChildren(new Option("Основной профиль", "primary"),
    ...Object.entries(data.profiles).filter(([, row]) => row.enabled && !row.shared)
      .map(([id, row]) => new Option("Профиль " + id + " · " + row.rail, id)));
  if (Array.from(sub.options).some(option => option.value === subId)) sub.value = subId;
  const destination = el("transfer-target"), current = destination.value;
  destination.options.length = 3;
  for (const [slot,row] of Object.entries(data.profiles)) {
    if (row.shared) continue;
    destination.add(new Option(readableProfile(slot) + " · " + row.rail, slot));
  }
  if ([...destination.options].some(option => option.value === current)) destination.value = current;
  else resetTransfer();
  subscriptionButtons();
  setToolTargets(data.profiles);
  showProfileSelection();
}

async function refreshProfiles() {
  if (occupied() || profileLoading) return;
  profileLoading = true;
  profileResult("");
  profileButtons();
  try { await loadProfiles(); }
  catch (error) { profileResult(error.message, false); }
  finally { profileLoading = false; profileButtons(); }
}

async function changeProfile(action, fields, success) {
  if (occupied() || profileLoading) return;
  const id = el("profile-id").value, rail = el("profile-rail").value;
  busy = true;
  profileResult("Применяем…");
  buttons();
  try {
    if (!await api("profiles/" + action, {id, rail, ...fields})) return;
    el("profile-main").value = el("profile-backup").value = "";
    profileResult(success, true);
    await loadProfiles();
  } catch (error) {
    profileResult(error.message, false);
  } finally {
    busy = false;
    buttons();
  }
}

el("profiles-panel").ontoggle = () => {
  if (el("profiles-panel").open && !profileView) refreshProfiles();
};
el("profile-refresh").onclick = refreshProfiles;
el("profile-id").onchange = showProfileSelection;
el("profile-share").onchange = () => {
  if (el("profile-share").checked) el("profile-main").value = el("profile-backup").value = "";
  renderShared();
  profileButtons();
};
el("profile-shared-add").onclick = () => {
  const next = primaryRoles(latest).find(key => !sharedOrder.includes(key));
  if (next) sharedOrder.push(next);
  renderShared();
  profileButtons();
};
el("profile-fields").oninput = profileButtons;
el("profiles-form").onsubmit = event => {
  event.preventDefault();
  const row = selectedProfile();
  if (el("profile-save").disabled || !event.target.reportValidity()) return;
  if (el("profile-share").checked) {
    const only = el("profile-only").checked;
    if (only || row?.only) {
      if (!confirm("Изменить каналы основного и дополнительного маршрутов? Выделенные резервы станут недоступны основному профилю.")) return;
    } else if (row?.enabled && !confirm("Изменить порядок общих каналов? Соединения профиля могут прерваться.")) return;
    changeProfile("share", {shared:[...sharedOrder], existing:Boolean(row), only}, "Профиль сохранён.");
    return;
  }
  const main = el("profile-main").value.trim(), backup = el("profile-backup").value.trim();
  if (row?.enabled && !confirm("Изменить серверы профиля? Соединения могут прерваться.")) return;
  const same = (main || backup) && el("profile-same-ip").checked;
  changeProfile("set", {main, backup, existing:Boolean(row), ...(el("profile-single").checked ? {single:true} : {}),
    ...(same ? {same_ip:true} : {})}, "Профиль сохранён.");
};
el("profile-quality").onclick = () => {
  const row = selectedProfile();
  if (!row || el("profile-quality").disabled) return;
  const changes = {latency_limit_ms:el("profile-latency").valueAsNumber,
    loss_limit_pct:el("profile-loss").valueAsNumber};
  for (const [k,id] of Object.entries(extraChecks)) {
    const value = checkNumber(el("profile-" + id));
    if (value !== (row[k] ?? checkDefaults[k])) changes[k] = value;
  }
  changeProfile("quality", changes, "Пороги качества сохранены.");
};
el("profile-priority-set").onclick = () => changeProfile("priority", priorityFields("profile", false),
  "Команда принята. Дождитесь следующей пробы.");
el("profile-priority-clear").onclick = () => changeProfile("priority", priorityFields("profile", true),
  "Временный приоритет отменён.");
const restartAccepted = "Запрос принят. Итог перезапуска появится в журнале.";
let restartChoice = null;
function closeRestart() {
  restartChoice = null;
  el("restart-password").value = "";
  el("restart-channel").textContent = "";
  el("restart-dialog").close();
}
function restartBinding(prefix) {
  return {prefix, id:prefix === "primary" ? "primary" : el("profile-id").value,
    rail:prefix === "primary" ? latest?.rail : el("profile-rail").value,
    role:el(prefix + "-priority-role").value};
}
for (const prefix of ["primary", "profile"]) el(prefix + "-priority-pause").onclick = () => {
  restartChoice = restartBinding(prefix);
  el("restart-password").value = "";
  el("restart-channel").textContent = restartChoice.rail + " · " + el(prefix + "-priority-role").selectedOptions[0].textContent;
  el("restart-dialog").showModal();
};
el("restart-cancel").onclick = el("restart-dialog").oncancel = closeRestart;
el("restart-form").onsubmit = event => {
  event.preventDefault();
  const choice = restartChoice, password = el("restart-password").value;
  closeRestart();
  if (!choice || !password || el(choice.prefix + "-priority-pause").disabled ||
      JSON.stringify(choice) !== JSON.stringify(restartBinding(choice.prefix))) return;
  const approval = {role:choice.role, confirm:true, password};
  if (choice.prefix==="primary") changePrimaryPriority(false, true, approval);
  else changeProfile("restart-pause", approval, restartAccepted);
};
for (const prefix of ["primary", "profile"]) el(prefix + "-priority-restart").onclick = () => {
  const role = el(prefix + "-priority-role").value;
  if (!confirm("Перезапустить канал «" + names[role] + "»? Трафик на время перейдёт на другой канал. Соединения могут прерваться.")) return;
  if (prefix === "primary") changePrimaryPriority(false, true);
  else changeProfile("restart", {role}, restartAccepted);
};
el("primary-priority-set").onclick = () => changePrimaryPriority(false);
el("primary-priority-clear").onclick = () => changePrimaryPriority(true);
async function swapChannels(slot) {
  const primary = slot === "primary", control = el(primary ? "tuning-swap" : "profile-swap");
  if (occupied() || control.disabled || !primary && profileLoading) return;
  const rail = primary ? latest.rail : selectedProfile()?.rail;
  const report = primary ? tuningResult : profileResult;
  sequence++; clearTimeout(timer);
  busy = el("logout").disabled = true;
  buttons();
  report("");
  try {
    const session = token, view = await api("chain");
    if (!view || token !== session) return;
    const entry = view.profiles[slot];
    if (!entry || entry.rail !== rail || entry.channels.length < 2) throw new Error("Обновите список каналов.");
    const [main, backup] = entry.channels;
    const describe = row => row.host + ":" + row.port;
    const hot = entry.enabled && latest.channel_catalog?.[slot];
    const notice = hot ? "UDR поменяет роли без перезапуска Xray и проверит маршрут и Kill Switch. Открытые соединения могут прерваться." :
      entry.enabled ? "Оба туннеля могут ненадолго прерваться. UDR сохранит роли после проверки HTTPS, маршрута и Kill Switch." :
      "Профиль выключен. Проверка ограничится конфигурацией Xray. Профиль останется выключенным.";
    if (!confirm(readableProfile(slot) + " · " + rail + "\n" +
        "Поменять основной и резервный серверы?" + "\n" +
        describe(main) + " ↔ " + describe(backup) + "\n" + notice)) return;
    report(entry.enabled ? "Проверяю новый порядок каналов…" : "Проверяю конфигурацию Xray…");
    const fields = {rail, current:entry.current};
    const saved = hot ? await api("profiles/assign", {id:slot, ...fields, role:"backup", target:"main"}) :
      primary ? await api("channels/swap", fields) : await api("profiles/swap", {id:slot, ...fields});
    if (saved) {
      await assignedEditors(slot, session, "backup", "main");
      report(entry.enabled ? "Роли поменялись. Маршрут и Kill Switch проверены." :
        "Роли поменялись. Профиль остался выключенным.", true);
    }
  } catch (error) { report(error.message, false); }
  finally { busy = el("logout").disabled = false; buttons(); if (token) refresh(); }
}
el("profile-swap").onclick = () => swapChannels(el("profile-id").value);
el("profile-disable").onclick = () => {
  if (confirm("Отключить профиль? Его трафик будет заблокирован, пока правило PBR действует."))
    changeProfile("disable", {}, "Профиль отключён.");
};
el("profile-remove").onclick = () => {
  if (confirm("Удалить сохранённые настройки туннелей этого профиля? Убедитесь, что правило PBR снято в UniFi."))
    changeProfile("remove", {}, "Профиль удалён.");
};

let activeSequence = 0;
function clearActiveClients() {
  activeSequence++;
  el("active-clients-status").textContent = "";
  el("active-clients-list").replaceChildren();
  el("active-clients-refresh").disabled = false;
}
function activeClient(row) {
  const item = document.createElement("article");
  const device = document.createElement("strong"), hardware = document.createElement("small");
  const route = document.createElement("span"), usage = document.createElement("span");
  device.textContent = row.name || row.mac;
  if (row.name) { hardware.textContent = row.mac; device.append(hardware); }
  route.textContent = readableProfile(row.profile) + " · " + channelName(row.profile,row.role);
  usage.textContent = "TCP " + row.tcp + " · UDP " + row.udp;
  item.append(device, route, usage);
  if (!el("routing-config").hidden) {
    const policy = document.createElement("button");
    policy.className = "quiet";
    policy.type = "button";
    policy.textContent = "Правило по MAC";
    policy.onclick = () => {
      openPolicy("client-policy");
      el("rt-device-search").value = row.mac;
      filterDevices();
      el("rt-discover").click();
    };
    item.append(policy);
  }
  return item;
}

async function showActiveClients() {
  const button = el("active-clients-refresh"), status = el("active-clients-status");
  if (button.disabled || !token || !el("active-clients-panel").open || el("dashboard").hasAttribute("data-limited")) return;
  const id = ++activeSequence;
  button.disabled = true;
  el("active-clients-list").replaceChildren();
  status.textContent = "Проверяем соединения…";
  try {
    const data = await api("clients/active");
    if (!data || id !== activeSequence || !el("active-clients-panel").open) return;
    const when = new Date(data.time*1000).toLocaleTimeString(locale);
    const counts = ["Устройств " + data.devices, "Соединений " + data.connections, when];
    status.textContent = counts.join(" · ") + (data.limited ? "\n" + "Данные неполные. Проверьте состояние профилей." : "");
    el("active-clients-list").replaceChildren(...data.clients.map(activeClient));
  } catch (error) {
    if (id === activeSequence) status.textContent = error.message;
  } finally { if (id === activeSequence) button.disabled = false; }
}
el("active-clients-panel").ontoggle = () => el("active-clients-panel").open ? showActiveClients() : clearActiveClients();
el("active-clients-refresh").onclick = showActiveClients;
el("client-activity").onclick = () => navigate("clients");

let counting = null;
async function showTraffic(toggle = false) {
  const button = el("traffic-toggle"), status = el("traffic-status"), days = el("traffic-days");
  const refresh = el("traffic-refresh");
  if (refresh.disabled || (toggle && counting === null)) return;
  if (toggle && !confirm(counting ? "Остановить сбор новых счётчиков?" :
    "Включить учёт объёмов IPv4 по MAC на этом роутере? История будет храниться до 30 дней.")) return;
  button.disabled = refresh.disabled = days.disabled = true;
  try {
    if (toggle && !await api("traffic/settings", {enabled:!counting})) return;
    const data = await api("traffic/" + days.value);
    if (!data) return;
    counting = data.enabled;
    button.textContent = counting ? "Выключить учёт" : "Включить учёт";
    const state = data.running ? "Учёт работает" : counting ? "Ожидаем счётчики" : "Учёт выключен";
    status.textContent = state + " · принято " + mibText(data.rx) + " · передано " + mibText(data.tx);
    const rows = el("traffic-rows");
    rows.replaceChildren();
    for (const row of data.clients) {
      const tr = rows.insertRow();
      for (const value of [row.name ? row.name + " · " + row.mac : row.mac, mibText(row.rx), mibText(row.tx)]) tr.insertCell().textContent = value;
    }
  } catch (error) { status.textContent = error.message; }
  finally { refresh.disabled = days.disabled = false; button.disabled = counting === null; }
}
el("traffic-panel").ontoggle = () => { if (el("traffic-panel").open) showTraffic(); };
el("traffic-days").onchange = el("traffic-refresh").onclick = () => showTraffic();
el("traffic-toggle").onclick = () => showTraffic(true);

let hourly = [];
const warningText = {
  cpu_pct:"Высокая загрузка CPU. Проверьте активные процессы и скорость туннелей.",
  memory_pct:"Мало доступной памяти. Проверьте расход памяти процессами.",
  temperature_c:"Высокая температура. Проверьте охлаждение UDR.",
  conntrack_pct:"Таблица соединений близка к заполнению. Проверьте число соединений устройств.",
  space:"На /data осталось менее 512 МиБ. Проверьте место перед обновлением.",
  forecast:"При текущей скорости записи место на /data может закончиться в течение двух недель.",
  lan_tso:"На проводном порту switch0.1 включён TSO для IPv4. Если сайты через туннель открываются медленно, сравните прямой доступ и SOCKS5.",
  workers:"Нет свежих данных по одному из включённых профилей. Проверьте раздел «Обзор» и журнал службы.",
  vpn_subnets:"Не подтверждён маршрут выбранной VPN-подсети. Проверьте интерфейсы в разделе «Маршрутизация».",
  clock:"Часы не синхронизированы. Проверьте NTP для работы TLS и TOTP.",
  "udr-vless":"Служба маршрутизации остановлена. Проверьте журнал udr-vless.",
  "udr-vless-web":"Служба панели неактивна. Проверьте журнал udr-vless-web.",
  oom:"В журнале ядра есть сообщения о нехватке памяти.",
  io:"В журнале ядра есть ошибки ввода-вывода. Проверьте диск и резервные копии.",
  stale:"Ожидаем свежую сводку. Первый отсчёт появится после запуска службы."
};
const percent = value => value == null ? "—" : value.toFixed(1) + "%";
function duration(minutes) {
  if (minutes < 60) return minutes + " мин";
  const hours = Math.floor(minutes / 60) + " ч";
  return minutes % 60 ? hours + " " + minutes % 60 + " мин" : hours;
}
let ingressGeneration = 0, ingressView = null, ingressPlan = null;
const ingressList = ["closed","ports","skip","countries","allow"];
function invalidateIngress() {
  ingressPlan = null;
  el("ingress-confirm").hidden = el("ingress-apply").disabled = true;
  el("ingress-password").value = "";
  el("ingress-result").textContent = "";
}
function clearIngress() {
  ingressGeneration++;
  ingressView = null;
  invalidateIngress();
  el("ingress-fields").disabled = true;
  el("ingress-form").reset();
  el("ingress-suggested").textContent = "";
}
function ingressFill(data) {
  invalidateIngress();
  for (const key of ingressList) el("ingress-" + key).value = data[key].join(", ");
  for (const key of ["closed_hours","rate_hours","rate"]) el("ingress-" + key).value = data[key];
  el("ingress-geo_tunnels").checked = data.geo_tunnels;
}
function ingressData() {
  const d = {geo_tunnels:el("ingress-geo_tunnels").checked};
  for (const key of ingressList) {
    const words = el("ingress-" + key).value.split(/[,\s]+/).filter(Boolean);
    if (key==="countries" || key==="allow") d[key]=words.map(s=>s.toLowerCase());
    else {
      if (!words.every(s=>/^[0-9]{1,5}$/.test(s))) throw new Error("Перечислите номера портов через запятую.");
      d[key]=words.map(Number);
    }
  }
  for (const key of ["closed_hours","rate_hours","rate"]) d[key]=el("ingress-" + key).valueAsNumber;
  return d;
}
function ingressSummary(data) {
  if (data.operation==="off") return "Отключить дополнительную защиту WAN и снять временные блокировки?" + " · " + data.wan;
  const list = values=>values.join(", ") || "—";
  const lines=[data.operation==="geo" ? "Обновление GeoIP для действующих правил" :
    data.was_enabled ? "Замена действующих правил" : "Включение защиты WAN", data.wan];
  if (data.closed.length) lines.push("Закрытые порты TCP" + " · " + list(data.closed) + " · " + data.closed_hours + " h");
  if (data.skipped.length) lines.push("Исключены из проверки закрытых портов" + " · " + list(data.skipped));
  if (data.rate) lines.push("TCP SYN / 60 s · " + data.rate + " · " + data.rate_hours + " h · " + "исключения" + " " + list(data.skip_ports));
  if (data.countries.length) lines.push("GeoIP " + list(data.countries).toUpperCase() + " · " + list(data.geo_ports) +
    " · " + "сетей" + " " + data.geo_count);
  if (data.added.length) lines.push("Дополнительные страны серверов" + " · " + list(data.added).toUpperCase());
  lines.push("Доверенные IPv4 и сети" + " · " + data.allow_count, "доверенных клиентов VPN" + " " + data.recent_peers);
  return lines.join("\n");
}
async function ingressRequest(body) {
  const generation = ++ingressGeneration, session = token, status = el("ingress-result");
  const current = () => generation===ingressGeneration && session===token && el("ingress-editor").open && el("security-panel").open;
  invalidateIngress();
  el("ingress-fields").disabled = true;
  status.textContent = body.action==="apply" ? "Применяю настройки…" : "Проверяю параметры защиты WAN…";
  try {
    const data = await api("security/policy",body);
    if (!data || !current()) return;
    if (body.action==="edit") {
      ingressView = data;
      ingressFill(data.policy);
      el("ingress-suggested").textContent = "Рекомендуемые закрытые порты" + " · " + (data.recommended.join(", ") || "—");
      el("ingress-suggest").disabled = !data.recommended.length;
      el("ingress-off").hidden = !data.enabled;
      el("ingress-geo").hidden = !data.enabled || !data.policy.countries.length;
      el("ingress-draft").hidden = !data.draft;
    } else if (body.action==="preview") {
      ingressPlan = {...body,expected:data.expected,action:"apply"};
      status.textContent = ingressSummary(data);
      el("ingress-confirm").hidden = false;
    } else {
      await showSecurity();
      if (session===token && el("security-panel").open) el("protection-result").textContent = "Настройки защиты WAN применены.";
    }
  } catch (error) {
    if (current()) status.textContent = error.message;
  } finally { if (current()) el("ingress-fields").disabled = !ingressView; }
}
el("ingress-editor").ontoggle = () => {
  clearIngress();
  if (el("ingress-editor").open && el("security-panel").open)
    ingressRequest({action:"edit",operation:"",expected:"",policy:null});
};
el("ingress-form").oninput = invalidateIngress;
el("ingress-suggest").onclick = () => {
  invalidateIngress();
  el("ingress-closed").value = ingressView.recommended.join(", ");
};
el("ingress-draft").onclick = () => ingressFill(ingressView.draft);
function previewIngress(operation) {
  if (!ingressView || el("ingress-fields").disabled) return;
  invalidateIngress();
  try {
    ingressRequest({action:"preview",operation,policy:operation==="set" ? ingressData() : null,expected:ingressView.expected});
  } catch (error) { el("ingress-result").textContent = error.message; }
}
el("ingress-form").onsubmit = event => { event.preventDefault(); previewIngress("set"); };
el("ingress-geo").onclick = () => previewIngress("geo");
el("ingress-off").onclick = () => previewIngress("off");
el("ingress-password").oninput = () => { el("ingress-apply").disabled = !ingressPlan || !el("ingress-password").value; };
el("ingress-apply").onclick = () => {
  const plan = ingressPlan, password=el("ingress-password").value;
  el("ingress-password").value = "";
  el("ingress-apply").disabled = true;
  if (!plan || !password || !confirm(el("ingress-result").textContent + "\n" + "Продолжить?")) return;
  ingressRequest({...plan, password, confirm:true});
};

function resetProtection() {
  clearIngress();
  el("ingress-editor").open = false;
  el("protection-form").hidden = true;
  el("protection-password").value = "";
  el("protection-id").replaceChildren();
  el("protection-result").textContent = "";
  el("protection-state").textContent = "";
  el("protection-submit").disabled = false;
}
function renderProtection(view) {
  resetProtection();
  const status = el("protection-state");
  if (view?.enabled === false) {
    status.textContent = "Выключена";
    return;
  }
  if (!view?.enabled) {
    status.textContent = "Нет подтверждения. Проверьте защиту WAN по SSH.";
    return;
  }
  const lines = [view.current ? "Правила проверены" : "Нет подтверждения. Проверьте защиту WAN по SSH."];
  if (view.closed.length) lines.push("Закрытые порты TCP" + " · " + view.closed.join(", "));
  if (view.skipped.length) lines.push("Исключены из проверки закрытых портов" + " · " + view.skipped.join(", "));
  if (view.countries.length) lines.push("GeoIP " + view.countries.join(", ").toUpperCase() + " · " +
    view.ports.join(", ") + " · " + "сетей" + " " + view.geo_count);
  if (view.rate) lines.push("TCP SYN / 60 s · " + view.rate + " · " + "исключения" + " " + (view.skip.join(", ") || "—"));
  if (view.closed.length) lines.push("Блокировка за закрытые порты, ч" + " · " + (view.closed_hours ?? view.hours));
  if (view.rate) lines.push("Блокировка за частоту, ч" + " · " + (view.rate_hours ?? view.hours));
  lines.push("Временных блокировок" + " · " + view.total + " · " + "доверенных клиентов VPN" + " " + view.peers);
  status.textContent = lines.join("\n");
  if (!view.bans.length) return;
  const select = el("protection-id");
  select.add(new Option("Выберите запись", ""));
  for (const row of view.bans) {
    const cause = row.kind === "closed" ? "закрытый порт" : "частота подключений";
    select.add(new Option([row.label,cause,row.seconds + " s",row.packets + " pkt"].join(" · "),row.id));
  }
  el("protection-form").hidden = false;
}
el("protection-id").onchange = () => { el("protection-password").value = ""; };
el("protection-form").onsubmit = async event => {
  event.preventDefault();
  const id = el("protection-id").value, input = el("protection-password"), session = token;
  const password = input.value, submit = el("protection-submit"), status = el("protection-result");
  input.value = "";
  if (!id || !password || !session || submit.disabled) return;
  if (!confirm("Снять выбранную временную блокировку UDR-VLESS?")) return;
  submit.disabled = true;
  try {
    const result = await api("security/unban", {id,password,confirm:true});
    if (result?.released && session === token && el("security-panel").open) {
      await showSecurity();
      if (session === token && el("security-panel").open) status.textContent = "Блокировка снята.";
    }
  } catch (error) {
    if (session === token && el("security-panel").open) status.textContent = error.message;
  } finally { if (session === token) submit.disabled = false; }
};
function resetSecurity() {
  resetProtection();
  el("security-panel").open = false;
  el("security-results").hidden = true;
  el("security-refresh").disabled = false;
  for (const id of ["status","index","findings","totals","rows","events"]) el("security-" + id).replaceChildren();
}
function renderSecurity(data) {
  renderProtection(data.protection);
  const unknown = "нет данных", show = x => x == null ? unknown : x ? "да" : "нет";
  const levels = {crit:"Важно",warn:"Внимание",ok:"Проверено",unknown:"Нет данных",info:"Справка"};
  const source = {any:"без фильтра IP",address:"адрес",range:"диапазон",set:"набор"};
  el("security-status").textContent = new Date(data.time * 1000).toLocaleString(locale) + " · " +
    "кэш до 60 секунд";
  el("security-index").textContent = "Индекс по замечаниям" + " · " +
    (data.score == null ? unknown : data.score + "/100") + " · " +
    "важных" + " " + data.counts.crit + " · " + "предупреждений" + " " + data.counts.warn;
  const findings = el("security-findings"), rows = el("security-rows"), totals = [], events = [];
  findings.replaceChildren();
  rows.replaceChildren();
  for (const item of data.findings) {
    const line = document.createElement("li"), heading = document.createElement("strong");
    line.dataset.level = item.level;
    heading.textContent = levels[item.level] + " · " + item.message;
    line.append(heading, document.createElement("br"), item.note);
    findings.append(line);
  }
  for (const [key,label] of [["dnat","DNAT"],["ipv4","WAN Local IPv4"],["ipv6","WAN Local IPv6"]]) {
    const group = data[key];
    if (!group) { totals.push(label + " · " + unknown); continue; }
    const parts = [label, "правил" + " " + group.total, "без фильтра IP" + " " + group.any_source];
    if (group.counters) parts.push("DROP/REJECT " + group.dropped, "INVALID " + group.invalid,
      "DROP/REJECT (FORWARD) " + group.forwarded_drops);
    if (group.rows.length < group.total) parts.push("показано" + " " + group.rows.length);
    totals.push(parts.join(" · "));
    for (const row of group.rows) {
      const tr = rows.insertRow();
      const dest = key === "dnat" ? (row.target || "—") + ":" + (row.local_port || "—") : "—";
      const port = row.port || (row.destination_set ? "набор" : "—");
      for (const text of [label,row.protocol,port,dest,row.service || "—",source[row.source] || "—",
                         row.source_port || "—",row.packets ?? "—"]) tr.insertCell().textContent = text;
    }
  }
  if (data.review_ports.length) totals.push("Сверить порты IPv4" + " · " + data.review_ports.join(", "));
  el("security-table").hidden = rows.rows.length === 0;
  el("security-totals").textContent = totals.join("\n");
  if (data.sshd) events.push(["SSH", "пароль" + " " + show(data.sshd.passwordauthentication),
    "ключ" + " " + show(data.sshd.pubkeyauthentication), "интерактивный вход" + " " +
    show(data.sshd.kbdinteractiveauthentication), "root " + (data.sshd.root || "—")].join(" · "));
  const detected = {ssh:"SSH",ips:"Suricata",upnp:"UPnP",honeypot:"Honeypot"};
  events.push("Обнаруженные процессы" + " · " + (Object.keys(detected).filter(k => data.processes[k])
    .map(k => detected[k]).join(", ") || "—"));
  for (const [log,title] of [[data.auth,"Ошибки SSH с публичных IP"],[data.alerts,"Оповещения Suricata"]]) {
    events.push(title + " · " + (log ? log.count : unknown) +
      (log?.truncated || log?.unreadable ? " · " + "неполная выборка" : ""));
  }
  const inbound = data.inbound;
  events.push("Conntrack " + (data.conntrack.count ?? "—") + " / " + (data.conntrack.max ?? "—") +
    " · " + "на адрес WAN" + " " + (inbound ? inbound.total + " · " + "с публичных IP" + " " + inbound.public : unknown) +
    (inbound?.truncated ? " · " + "неполная выборка" : ""));
  el("security-events").textContent = events.join("\n");
  el("security-results").hidden = false;
}
async function showSecurity() {
  const button = el("security-refresh"), status = el("security-status"), session = token;
  if (!session || button.disabled || el("dashboard").hasAttribute("data-limited")) return;
  button.disabled = true;
  el("security-results").hidden = true;
  resetProtection();
  status.textContent = "Проверяю правила WAN и журналы…";
  try {
    const data = await api("security");
    if (data && session === token && el("security-panel").open) renderSecurity(data);
  } catch (error) {
    if (session === token) status.textContent = error.message;
  } finally { if (session === token) button.disabled = false; }
}
el("security-panel").ontoggle = () => {
  if (el("security-panel").open) showSecurity();
  else resetProtection();
};
el("security-refresh").onclick = showSecurity;
let reconnectCode = "", reconnectStep = 0;
function resetReconnect() {
  reconnectStep++;
  reconnectCode = "";
  el("reconnect-form").hidden = true;
  el("reconnect-password").value = "";
  el("reconnect-result").textContent = "";
  el("reconnect-check").disabled = el("reconnect-submit").disabled = false;
}
async function reconnectView(apply = false) {
  const panel = el("reconnect-panel"), status = el("reconnect-result"), input = el("reconnect-password");
  const code = reconnectCode, session = token, password = input.value;
  input.value = "";
  if (!session || !panel.open || el("dashboard").hasAttribute("data-limited") || el("reconnect-check").disabled) return;
  if (apply && (!code || !password || !confirm("Закрыть проверенные TCP-соединения UDR и обновить маршрут для UDP?"))) return;
  resetReconnect();
  const step = reconnectStep;
  el("reconnect-check").disabled = el("reconnect-submit").disabled = true;
  status.textContent = apply ? "Освобождаю соединения…" : "Проверяю исходящие соединения…";
  try {
    const data = await api("routing/router-reconnect",apply ? {code,password,confirm:true} : undefined);
    if (!data || step !== reconnectStep || !panel.open || session !== token) return;
    if (apply) {
      status.textContent = ["Обработано" + " " + data.released, "пропущено" + " " + data.skipped,
        "ошибок" + " " + data.failed, "Повторите проверку, чтобы увидеть оставшиеся соединения."].join(" · ");
    } else if (data.mode === "off") {
      status.textContent = "Повторение явных назначений UniFi для трафика UDR выключено.";
    } else if (!data.count) {
      status.textContent = "Подходящих прямых соединений нет.";
    } else {
      const pairs = Object.entries(data.profiles).map(([id,count]) => readableProfile(id) + " " + count);
      status.textContent = ["TCP " + data.tcp, "UDP " + data.udp, ...pairs].join(" · ") +
        (data.more ? " · " + "Есть ещё соединения." : "");
      reconnectCode = data.code;
      el("reconnect-form").hidden = !reconnectCode;
    }
  } catch (error) {
    if (step === reconnectStep && session === token) status.textContent = error.message;
  } finally {
    if (step === reconnectStep && session === token) el("reconnect-check").disabled = el("reconnect-submit").disabled = false;
  }
}
el("reconnect-panel").ontoggle = () => {
  if (el("reconnect-panel").open) reconnectView();
  else resetReconnect();
};
el("reconnect-check").onclick = () => reconnectView();
el("reconnect-form").onsubmit = event => { event.preventDefault(); reconnectView(true); };
el("rt-router-connections").onclick = () => {
  navigate("router");
  if (currentPage !== "router") return;
  el("report-panel").open = true;
  if (el("reconnect-panel").open) reconnectView();
  else el("reconnect-panel").open = true;
  el("reconnect-panel").scrollIntoView({block:"start"});
};
let qualityView = null, qualityTime = -Infinity, qualitySequence = 0;
const percentDay = value => Number.isFinite(value) ? value.toLocaleString(locale) + "%" : "—";
const latencyDay = value => Number.isFinite(value) ? value.toLocaleString(locale) + " " + "мс" : "—";

function clearQuality() {
  qualitySequence++;
  qualityView = null;
  qualityTime = -Infinity;
  el("quality-panel").hidden = el("quality-content").hidden = true;
  el("quality-reload").disabled = el("quality-days").disabled = false;
  el("quality-csv").disabled = true;
  el("quality-days").value = "1";
  el("quality-hour").max = "23";
  el("quality-hour").value = "23";
  el("quality-metric").value = "ms";
  for (const id of ["profile","role","notice","stats","usage","reading","bars","axis","scale"])
    el("quality-" + id).replaceChildren();
  for (const card of Object.values(channels)) {
    const button = card.querySelector(".day-detail");
    button.hidden = true;
    button.textContent = "";
  }
}

function qualityPeriod() {
  return ({1:"за сутки",7:"7 дней",30:"30 дней"})[qualityView?.days || 1];
}

function dayButton(card, role) {
  const button = card.querySelector(".day-detail");
  const row = qualityView?.profiles?.primary?.channels?.[role]?.total;
  button.hidden = !row || el("quality-panel").hidden;
  if (button.hidden) return;
  button.textContent = "Доступность" + " · " + qualityPeriod() + " · " + percentDay(row.up_pct);
  button.onclick = () => {
    el("quality-panel").open = true;
    el("quality-profile").value = "primary";
    qualityRoles(role);
    el("quality-metric").value = "up_pct";
    drawQuality();
    el("quality-role").focus({preventScroll:true});
    el("quality-panel").scrollIntoView({block:"start"});
  };
}

function qualityRoles(preferred) {
  const slot = el("quality-profile").value;
  const roles = Object.keys(qualityView?.profiles?.[slot]?.channels || {});
  const active = slot === "primary" ? roleByDevice(latest?.active) : toolTargets[slot]?.active;
  const menu = el("quality-role");
  menu.replaceChildren(...roles.map(role => new Option(channelName(slot,role), role)));
  if (roles.includes(preferred)) menu.value = preferred;
  else if (roles.includes(active)) menu.value = active;
}

function hourLabel(i, date = false) {
  const time = new Date((qualityView.start + i * qualityView.step_seconds) * 1000);
  if (!date && qualityView.step_seconds > 3600)
    return time.toLocaleDateString(locale, {day:"2-digit", month:"2-digit"});
  return time.toLocaleString(locale, {hour:"2-digit", minute:"2-digit",
    ...(date ? {day:"numeric", month:"short", timeZoneName:"short"} : {})});
}

function readQuality() {
  const i = Number(el("quality-hour").value);
  const channel = qualityView?.profiles?.[el("quality-profile").value]?.channels?.[el("quality-role").value];
  if (!channel) return;
  const row = channel.hours[i];
  const end = Math.min(qualityView.until, qualityView.start + (i + 1) * qualityView.step_seconds);
  const when = hourLabel(i, true) + (qualityView.step_seconds > 3600 ?
    " – " + new Date(end * 1000).toLocaleString(locale, {day:"numeric", month:"short", hour:"2-digit", minute:"2-digit"}) : "");
  el("quality-hour").setAttribute("aria-valuetext", when);
  el("quality-marker").setAttribute("x", String(i * 30 + .5));
  const parts = [when];
  if (row && (row.minutes || row.traffic_minutes || row.probes)) {
    parts.push("Доступность" + " " + percentDay(row.up_pct), "HTTPS " + latencyDay(row.ms),
      "Неудачные пробы" + " " + row.failed + "/" + row.probes + " (" + percentDay(row.loss_pct) + ")",
      "RX " + mibText(row.rx), "TX " + mibText(row.tx), "Наблюдения" + " " + duration(row.minutes));
  } else parts.push("Нет замеров за этот интервал.");
  el("quality-reading").textContent = parts.join(" · ");
}

function drawQuality() {
  const selected = el("quality-metric"), metric = selected.value;
  const profile = qualityView?.profiles?.[el("quality-profile").value];
  const channel = profile?.channels?.[el("quality-role").value];
  el("quality-content").hidden = !channel;
  if (!channel) return;
  const {hours, total} = channel;
  const stats = [["Доступность", percentDay(total.up_pct)], ["Задержка HTTPS", latencyDay(total.ms)],
    ["Неудачные пробы", percentDay(total.loss_pct)]];
  el("quality-stats").replaceChildren(...stats.map(([name, value]) => {
    const group = document.createElement("div"), title = document.createElement("span");
    const result = document.createElement("strong");
    title.textContent = name;
    title.className = "small";
    result.textContent = value;
    group.append(title, result);
    return group;
  }));
  const time = ["На основном канале" + " " + percentDay(profile.main_pct) +
    (profile.route_minutes ? " (" + duration(profile.route_minutes) + ")" : ""),
    "Наблюдения" + " " + duration(total.minutes)];
  if (profile.wan_minutes) time.push("Аварийный WAN" + " " + duration(profile.wan_minutes));
  if (profile.blocked_minutes) time.push("Блокировка" + " " + duration(profile.blocked_minutes));
  const details = ["Неудачные пробы" + " " + total.failed + "/" + total.probes,
    "Отложено" + " " + total.deferred, "RX " + mibText(total.rx), "TX " + mibText(total.tx)];
  el("quality-usage").textContent = time.join(" · ") + "\n" + details.join(" · ") +
    (total.probes ? "" : "\n" + "Для расчёта задержки и потерь нужны два последовательных замера счётчиков.");
  const chart = el("quality-chart"), bars = el("quality-bars");
  chart.setAttribute("viewBox", "0 0 " + hours.length * 30 + " 148");
  const cursor = el("quality-hour");
  if (Number(cursor.max) !== hours.length - 1) cursor.value = cursor.max = String(hours.length - 1);
  const traffic = metric === "traffic";
  const values = hours.flatMap(row => traffic ? [row?.rx, row?.tx] : [row?.[metric]]).filter(Number.isFinite);
  const maximum = traffic ? Math.max(1048576, ...values) : metric === "ms" ? Math.max(1, Math.ceil(Math.max(0, ...values))) : 100;
  const scale = traffic ? mibText(maximum) + " · RX / TX" : metric === "ms" ? latencyDay(maximum) : "100%";
  const legend = selected.selectedOptions[0].textContent + " · " + (values.length ? "0–" + scale : "Нет данных.");
  chart.setAttribute("aria-label", legend);
  el("quality-scale").textContent = legend;
  bars.replaceChildren();
  function add(value, x, width, css) {
    if (!Number.isFinite(value)) return;
    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    const height = Math.max(2, 134 * value / maximum);
    for (const [k,v] of Object.entries({x, y:141-height, width, height, rx:2, class:css}))
      rect.setAttribute(k, String(v));
    bars.append(rect);
  }
  hours.forEach((row, i) => {
    if (traffic) {
      add(row?.rx, i * 30 + 4, 10, "inbound");
      add(row?.tx, i * 30 + 16, 10, "outbound");
    } else add(row?.[metric], i * 30 + 4, 22,
      metric === "up_pct" ? "healthy" : metric === "loss_pct" ? "loss" : "delay");
  });
  const ticks = Array.from({length:5}, (_,i) => Math.round(i * (hours.length - 1) / 4));
  el("quality-axis").replaceChildren(...ticks.map(i => {
    const label = document.createElement("span");
    label.textContent = hourLabel(i);
    return label;
  }));
  readQuality();
}

async function loadQuality(force = false) {
  const reload = el("quality-reload"), session = token;
  if (!session || reload.disabled || el("quality-panel").hidden || el("dashboard").hasAttribute("data-limited")) return;
  if (!force && performance.now() - qualityTime < 60000) return;
  const id = ++qualitySequence;
  qualityTime = performance.now();
  const period = el("quality-days"), days = Number(period.value);
  reload.disabled = period.disabled = el("quality-csv").disabled = true;
  const message = el("quality-notice");
  try {
    const data = await api("channels/history" + (days === 1 ? "" : "/" + days));
    if (id !== qualitySequence || !data || session !== token) return;
    qualityView = data;
    const menu = el("quality-profile"), oldSlot = menu.value, oldRole = el("quality-role").value;
    const slots = ["primary", ..."12345678"].filter(slot => data.profiles?.[slot]);
    menu.replaceChildren(...slots.map(slot => new Option(readableProfile(slot), slot)));
    if (slots.includes(oldSlot)) menu.value = oldSlot;
    qualityRoles(menu.value === oldSlot ? oldRole : null);
    message.textContent = !slots.length ? "Нет данных." : data.fresh ? "Данные обновляются раз в минуту." :
      "Последние данные устарели. История сохранена.";
    drawQuality();
    for (const [key, card] of Object.entries(channels)) dayButton(card, key);
    showOtherProfiles(toolTargets);
  } catch (error) {
    if (id === qualitySequence) {
      period.value = String(qualityView?.days || 1);
      message.textContent = "График не обновлён." + " " + error.message;
    }
  } finally {
    if (id === qualitySequence) {
      reload.disabled = period.disabled = false;
      el("quality-csv").disabled = !qualityView;
    }
  }
}
el("quality-days").onchange = () => loadQuality(true);
el("quality-csv").onclick = async () => {
  const button = el("quality-csv"), id = qualitySequence, days = qualityView?.days || 1;
  button.disabled = true;
  try {
    const data = await api("channels/history/" + days + ".csv");
    if (data && id === qualitySequence)
      saveFile("udr-vless-channels-" + days + "d.csv", new Blob([data], {type:"text/csv;charset=utf-8"}));
  } catch (error) {
    if (id === qualitySequence) el("quality-notice").textContent = error.message;
  } finally { if (id === qualitySequence) button.disabled = false; }
};
el("quality-profile").onchange = () => { qualityRoles(); drawQuality(); };
el("quality-role").onchange = el("quality-metric").onchange = drawQuality;
el("quality-hour").oninput = readQuality;
el("quality-chart").onclick = event => {
  const box = event.currentTarget.getBoundingClientRect();
  const max = Number(el("quality-hour").max);
  el("quality-hour").value = Math.max(0, Math.min(max, Math.floor((max + 1) * (event.clientX - box.left) / box.width)));
  readQuality();
};
el("quality-reload").onclick = () => loadQuality(true);

function resetReport() {
  el("reconnect-panel").open = false;
  resetReconnect();
  hourly = []; hostField = "";
  el("host-meters").replaceChildren();
  el("host-legend").replaceChildren();
  el("host-axis").replaceChildren();
  el("report-panel").open = false;
  resetServices();
  el("drift-status").textContent = "";
  for (const id of ["rows","status","warning","reading","checks","processes","speed"]) el("report-" + id).replaceChildren();
  for (const id of ["cpu","memory","marker"]) el("report-" + id).setAttribute("d","");
}
let serviceView = null, serviceRefresh = null, serviceEpoch = 0;
const serviceLabels = {"udr-vless":"Монитор и каналы", "udr-vless-web":"Панель HTTPS", repair:"Восстановить службы и автозапуск",
  baseline:"Сохранить новый эталон",dedup:"Очистить повторы правил UDR-VLESS"};
const moduleLabels = {notify:"Уведомления",bot:"Бот Telegram",mqtt:"Home Assistant · MQTT",
  reports:"Сбор статистики",accounting:"Учёт трафика",exporter:"Prometheus"};
const moduleActions = {pause:"Приостановить",resume:"Возобновить",restart:"Перезапустить"};
function moduleTitle(action) {
  const [op,name] = action.split(".");
  return moduleActions[op] + " · " + moduleLabels[name];
}
function resetServices() {
  serviceEpoch++;
  clearTimeout(serviceRefresh);
  serviceView = null;
  el("service-result").textContent = "";
  el("boot-advice").hidden = true;
  el("boot-copy-status").textContent = "";
  el("boot-note").reset();
  el("boot-note-status").textContent = "";
  el("service-list").replaceChildren();
  el("service-actions").hidden = el("services-view").hidden = true;
  el("service-password").value = "";
  el("service-action").replaceChildren();
  el("drift-check").disabled = false;
}
function serviceButtons() {
  const action = el("service-action").value;
  const available = Boolean(serviceView?.allowed?.includes(action));
  el("service-password").disabled = !available;
  el("service-apply").disabled = occupied() || !available || !el("service-password").value;
  el("service-note").textContent = !available ? "" :
    serviceView.modules?.allowed?.includes(action) ? moduleTitle(action) + ". " +
    "Настройки сохранятся. Выполняющаяся операция может завершиться. Переключение туннелей и защита маршрутов продолжат работу." :
    action==="baseline" ? "Заменит эталон сверки. Сохраняются только контрольные суммы и время. Правила и службы не изменятся." :
    action==="dedup" ? "Мониторы заново сверят свои правила. Чужие правила UniFi не меняются. Возможен краткий перерыв связи." :
    action === "repair" ?
    "Восстанавливает отсутствующие файлы служб UDR-VLESS, команду в PATH и автозапуск. Обе службы перезапустятся. Соединения могут прерваться." :
    action === "udr-vless" ? "Перезапустятся монитор и все каналы Xray. Соединения могут прерваться." :
    "Панель будет ненадолго недоступна. Каналы Xray продолжат работу.";
}
el("service-action").onchange = () => { el("service-password").value = ""; serviceButtons(); };
el("service-password").oninput = serviceButtons;
function showServices(data) {
  const labels = {active:"Работает", inactive:"Остановлена", failed:"Ошибка", missing:"Отсутствует",
    unknown:"Нет данных", match:"Файл проверен", changed:"Файл изменён", foreign:"Чужой файл"};
  const items = Object.entries(data.services || {}).filter(([name]) => Object.hasOwn(serviceLabels, name));
  const modules = Object.entries(data.modules?.items || {}).filter(([name]) => Object.hasOwn(moduleLabels,name));
  el("services-view").hidden = !items.length && !data.job && !modules.length && !data.modules?.error;
  el("service-list").replaceChildren(...items.map(([name, row]) => {
    const item = document.createElement("li"), heading = document.createElement("strong"), info = document.createElement("small");
    heading.textContent = serviceLabels[name] + " · " + name;
    info.textContent = [labels[row.state] || "Нет данных", labels[row.file] || "Нет данных",
      row.enabled === true ? "Автозапуск включён" : row.enabled === false ? "Автозапуск выключен" : "Нет данных"].join(" · ");
    item.append(heading, info);
    return item;
  }));
  const phases = {running:"Модуль запущен", paused:"На паузе", pending:"Ожидает применения", failed:"Ошибка"};
  for (const [name,row] of modules) {
    const item = document.createElement("li"), heading = document.createElement("strong"), info = document.createElement("small");
    heading.textContent = moduleLabels[name] + " · " + name;
    info.textContent = [phases[row.state] || "Нет данных", row.enabled ? "Работает по настройкам" : "Автозапуск выключен"].join(" · ");
    item.append(heading,info);
    el("service-list").append(item);
  }
  if (data.modules?.error) el("drift-status").textContent += " · " + "Проверьте настройки фоновых модулей по SSH.";
  const job = data.job;
  el("service-result").textContent = job ? [new Date(1000 * job.started).toLocaleString(locale), serviceLabels[job.action],
    job.running ? "Выполняется…" : job.ok ? (["baseline","dedup"].includes(job.action) ? "Готово." : "Службы запущены.") :
    "Проверьте журнал служб."].join(" · ") : "";
  const enabled = data.expected && data.allowed?.length && !job?.running;
  const extra = enabled && data.modules?.expected ? (data.modules.allowed || []).filter(key => {
    const [op,name,...tail] = key.split(".");
    return !tail.length && Object.hasOwn(moduleActions,op) && Object.hasOwn(moduleLabels,name);
  }) : [];
  serviceView = enabled ? {...data,allowed:[...data.allowed,...extra]} : null;
  el("service-actions").hidden = !serviceView;
  el("service-action").replaceChildren(new Option("Выберите действие", ""),
    ...(serviceView?.allowed || []).map(name => new Option(extra.includes(name) ? moduleTitle(name) : ["repair","dedup","baseline"].includes(name) ?
      serviceLabels[name] : "Перезапустить " + name, name)));
  serviceButtons();
}

function firmwareSummary(state) {
  const phase = {
    ready:"Версии UniFi подтверждены", registering:"Восстанавливаем службы",
    checking:"Ожидаем самопроверки", retry:"Восстановление не завершено",
    invalid:"Ошибка файла firmware.json"
  };
  const problem = {versions:"версия недоступна", registration:"проверьте файлы и службы",
                   selftest:"проверьте службы и маршруты"};
  const labels = [phase[state.phase] || "Версии UniFi ещё не проверены"];
  if (state.problem) labels.push(problem[state.problem]);
  for (const [key, title] of [["os","UniFi OS"], ["network","Network"]]) {
    const current = state.observed?.[key], previous = state.confirmed?.[key];
    if (previous || current) labels.push(title + " " +
      (previous && previous !== current ? previous + " → " : "") + (current || "—"));
  }
  return labels.join(" · ");
}
function bootLanAddress(value) {
  if (typeof value !== "string" || !/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(value)) return false;
  const octets = value.split(".").map(Number);
  if (octets.join(".") !== value || octets.some(n => n > 255)) return false;
  const [a,b] = octets;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}
function bootNote(host, port) {
  // The text may be pasted into a shell later. Use only a canonical private
  // IPv4 literal and decimal port. Never interpolate a URL, label or API command.
  if (!bootLanAddress(host) || typeof port !== "string" ||
      !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) return "";
  const ssh = "ssh -o StrictHostKeyChecking=yes -p " + port + " root@" + host + " /data/udr-vless/udr-vless ";
  return [
    "UDR-VLESS — восстановление после обновления UniFi", "",
    "1. До обновления сохраните отдельную резервную копию настроек. Эта памятка содержит только инструкции.",
    "С компьютера в локальной сети проверьте доступ по SSH. Сверьте ключ UDR по доверенному каналу и сохраните его в known_hosts.",
    "Выполняйте команды по одной. Если ключ неизвестен или изменился, остановитесь и проверьте его.",
    ssh + "boot status", "",
    "2. После обновления дождитесь запуска сети. Проверьте службы и маршруты.",
    ssh + "drift",
    "Если каталог /data/udr-vless утрачен, установите UDR-VLESS заново и восстановите настройки из копии.", "",
    "3. Если пропали файлы служб (services → file = missing) или ссылка на команду (boot → cli = missing), восстановите их. Запустятся только недостающие службы.",
    ssh + "boot recover", "",
    "4. Проверьте результат. При checking подождите и повторите проверку. При retry проверьте поле problem.",
    ssh + "boot status",
    "Сверьте состояние служб, маршруты и защиту профилей. Фаза ready показывает результат последней проверки прошивки.",
    ssh + "drift",
    ssh + "selftest --full --explain", ""
  ].join("\r\n");
}
el("boot-note").oninput = () => { el("boot-note-status").textContent = ""; };
el("boot-note").onsubmit = event => {
  event.preventDefault();
  if (!token || latest?.role !== "admin" || el("boot-advice").hidden) return;
  const note = bootNote(el("boot-host").value, el("boot-port").value);
  const result = el("boot-note-status");
  result.textContent = "";
  if (!note) {
    result.textContent = "Укажите частный IPv4 роутера и порт SSH от 1 до 65535.";
    el(bootLanAddress(el("boot-host").value) ? "boot-port" : "boot-host").focus();
    return;
  }
  try {
    saveFile("udr-vless-recovery.txt", new Blob([note], {type:"text/plain;charset=utf-8"}));
  } catch {
    result.textContent = "Не удалось скачать файл. Скопируйте команду выше.";
  }
};
function bootAdvice(info) {
  const hint = el("boot-readiness");
  const handler = info?.udm_boot;
  const ready = info?.hook === "enabled" && handler === "enabled";
  hint.dataset.ready = String(ready);
  hint.textContent = !info ? "Состояние служб неизвестно. Сохраните памятку и сначала проверьте UDR по SSH." : ready ?
    "Скрипт и служба udm-boot включены. Запуск скрипта зависит от прошивки." :
    "Если прошивка удалит обе службы, может потребоваться восстановление по SSH." + " " +
    (info?.hook !== "enabled" ? "Скрипт on_boot.d не подключён." :
     handler === "failed" ? "Служба udm-boot завершилась с ошибкой." :
     handler === "disabled" ? "Служба udm-boot отключена." :
     "Работа обработчика on_boot.d не подтверждена.");
  el("boot-host").value = bootLanAddress(latest?.panel_ipv4) ? latest.panel_ipv4 : "";
  el("boot-advice").hidden = false;
}
el("boot-copy").onclick = async () => {
  const command = el("boot-command"), result = el("boot-copy-status");
  try {
    await navigator.clipboard.writeText(command.textContent);
    result.textContent = "Команда скопирована.";
  } catch {
    const range = document.createRange(), selection = window.getSelection();
    command.focus();
    range.selectNodeContents(command);
    selection.removeAllRanges();
    selection.addRange(range);
    result.textContent = "Скопируйте выделенную команду.";
  }
};
async function checkDrift(retryUntil = 0) {
  resetServices();
  const button = el("drift-check"), output = el("drift-status"), session = token, epoch = serviceEpoch;
  button.disabled = true;
  output.textContent = "Проверяю службы и правила…";
  let retry = false;
  try {
    const data = await api("drift");
    if (session !== token || !data || epoch !== serviceEpoch) return;
    const differences = [];
    if (data.application.length) differences.push("UDR-VLESS · " + data.application.join(", "));
    if (data.unifi.length) differences.push("UniFi · " + data.unifi.join(", "));
    if (data.ok) differences.push("Службы, файлы и маршруты соответствуют настройкам.");
    if (data.baseline?.error) differences.push("Не удалось сверить эталон.");
    else if (data.baseline) {
      const {time,application,unifi}=data.baseline;
      differences.push("Эталон" + " " + new Date(time*1000).toLocaleString(locale));
      const labels={release:"Версия",services:"Службы",policy:"Политика",routes:"Маршруты",firewall:"Правила фильтрации",
        firmware:"Прошивка",bindings:"Привязки PBR",ip_rules:"IP rules",foreign_routes:"Маршруты",native_pbr:"PBR"};
      for (const [source,fields] of [["UDR-VLESS",application],["UniFi",unifi]])
        if (fields.length) differences.push(source+" · "+fields.map(k=>labels[k]||k).join(", "));
    } else differences.push("Эталон ещё не сохранён.");
    const hook = {enabled:"подключено", inactive:"нет права запуска", foreign:"неизвестный файл",
      unavailable:"нет защищённого каталога on_boot.d", off:"выключено"};
    differences.push("Скрипт on_boot.d · " + (hook[data.boot.hook] || "неизвестно"));
    if (data.boot.firmware) differences.push(firmwareSummary(data.boot.firmware));
    bootAdvice(data.boot);
    output.textContent = differences.join(" · ");
    showServices(data);
    retry = data.job?.running || Object.values(data.modules?.items || {}).some(row=>row.state==="pending");
  } catch (error) {
    retry = true;
    if (session === token && epoch === serviceEpoch) {
      output.textContent = error.message;
      if (latest?.role === "admin" && (error.status === 503 || error.name === "AbortError")) bootAdvice(null);
    }
  } finally {
    if (session === token && epoch === serviceEpoch) {
      button.disabled = false;
      if (retry && Date.now() < retryUntil) serviceRefresh = setTimeout(() => checkDrift(retryUntil), 6000);
    }
  }
}
el("drift-check").onclick = () => checkDrift();
el("service-apply").onclick = async () => {
  serviceButtons();
  if (el("service-apply").disabled) return;
  const action = el("service-action").value, optional = serviceView.modules?.allowed?.includes(action);
  const expected = optional ? serviceView.modules.expected : serviceView.expected;
  const password = el("service-password").value, session = token;
  el("service-password").value = "";
  serviceButtons();
  if (!confirm(el("service-note").textContent + "\n" + "Продолжить?")) return;
  resetServices();
  const epoch = serviceEpoch, output = el("drift-status");
  output.textContent = "Запрашиваю обслуживание служб…";
  el("drift-check").disabled = true;
  try {
    const value = await api("services/apply", {action, expected, password, confirm:true});
    if (session !== token || !value || epoch !== serviceEpoch) return;
    output.textContent = "Запрос принят. Повторная сверка начнётся автоматически.";
    serviceRefresh = setTimeout(() => checkDrift(Date.now() + 180000), optional ? 2000 : 8000);
  } catch (error) {
    if (session === token && epoch === serviceEpoch) {
      output.textContent = error.message;
      el("drift-check").disabled = false;
    }
  }
};
function readHour() {
  const idx = Number(el("report-hour").value), row = hourly[idx];
  if (!row) {
    el("report-reading").textContent = "Нет данных.";
    el("report-marker").setAttribute("d","");
    return;
  }
  const stamp = new Date(row.hour * 1000).toLocaleString(locale,{day:"2-digit", month:"2-digit", hour:"2-digit", minute:"2-digit"});
  el("report-marker").setAttribute("d","M" + (2 + 636 * idx / 23).toFixed(1) + " 0 V118");
  el("report-reading").textContent = stamp + " · " + (row.samples ?
    ["CPU " + percent(row.cpu_pct), "RAM " + percent(row.memory_pct), "conntrack " + percent(row.conntrack_pct),
     (row.temperature_c ?? "—") + " °C", "свободно " + mibText(row.disk_free_bytes)].join(" · ") : "нет данных");
}
el("report-hour").oninput = readHour;
const hostLabels = {cpu_pct:"CPU", memory_pct:"Память", disk_free_bytes:"Свободно в /data",
  temperature_c:"Температура", conntrack_pct:"Соединения"};
let hostField = "";
function hostValue(field, n) {
  if (!Number.isFinite(n)) return "—";
  if (field === "temperature_c") return n.toLocaleString(locale) + " °C";
  if (field === "disk_free_bytes") return mibText(n);
  return percent(n);
}

function showHostMeters(data) {
  const values = data.host || {}, warnings = data.warnings || [];
  const space = "http://www.w3.org/2000/svg";
  el("host-meters").replaceChildren(...Object.entries(hostLabels).map(([field, label]) => {
    const button = document.createElement("button"), name = document.createElement("span");
    button.type = "button";
    button.dataset.key = field;
    button.toggleAttribute("data-alert", warnings.includes(field) ||
      (field === "disk_free_bytes" && warnings.some(w => w === "space" || w === "forecast")));
    button.onclick = () => { hostField = field; drawHost(); };
    const graphic = document.createElementNS(space, "svg");
    graphic.setAttribute("viewBox", "0 0 64 64");
    graphic.setAttribute("aria-hidden", "true");
    const ring = document.createElementNS(space, "circle");
    for (const [k,v] of Object.entries({cx:32,cy:32,r:26,pathLength:100,transform:"rotate(-90 32 32)"}))
      ring.setAttribute(k, String(v));
    graphic.append(ring);
    const value = values[field], max = field === "disk_free_bytes" ? values.disk_total_bytes : 100;
    if (Number.isFinite(value) && value > 0 && max > 0) {
      const fill = ring.cloneNode();
      fill.setAttribute("class","fill");
      fill.setAttribute("stroke-dasharray", Math.min(100, 100*value/max) + " 100");
      graphic.append(fill);
    }
    const current = document.createElement("strong");
    current.textContent = hostValue(field, value);
    name.textContent = label;
    button.append(graphic, name, current);
    return button;
  }));
}

function drawHost() {
  const keys = hostField ? [hostField] : ["cpu_pct","memory_pct"];
  const values = hourly.flatMap(row => keys.map(k => row[k])).filter(Number.isFinite);
  const ceiling = hostField === "disk_free_bytes" ? Math.max(1048576, ...values) :
    hostField === "temperature_c" ? Math.ceil(Math.max(100, ...values)) : 100;
  const legend = el("host-legend");
  legend.replaceChildren(...keys.map((key,i) => {
    const name = document.createElement("span");
    name.className = i ? "tx-key" : "rx-key";
    name.textContent = hostLabels[key];
    return name;
  }));
  legend.append(values.length ? " · 0–" + hostValue(keys[0], ceiling) : " · " + "Нет данных.");
  el("host-chart").setAttribute("aria-label", keys.map(k => hostLabels[k]).join(" · ") + " · " + "Последние 24 часа");
  el("host-axis").replaceChildren(...[0,6,12,18,23].map(i => {
    const label = document.createElement("span");
    if (hourly[i]) label.textContent = new Date(hourly[i].hour*1000).toLocaleTimeString(locale, {hour:"2-digit", minute:"2-digit"});
    return label;
  }));
  for (const item of el("host-meters").children) item.setAttribute("aria-pressed", String(keys.includes(item.dataset.key)));
  for (const [i, name] of ["cpu","memory"].entries()) {
    let path = "", last = false;
    for (const [index, point] of hourly.entries()) {
      const v = point[keys[i]];
      if (!Number.isFinite(v)) { last = false; continue; }
      const x = (2 + 636 * index / 23).toFixed(1), y = (118 - 116 * Math.min(v,ceiling) / ceiling).toFixed(1);
      path += (last ? "L" : "M") + x + " " + y + " h0.8 ";
      last = true;
    }
    el("report-" + name).setAttribute("d",path);
  }
  readHour();
}
el("host-reset").onclick = () => { hostField = ""; drawHost(); };
el("host-chart").onclick = event => {
  const box = event.currentTarget.getBoundingClientRect();
  el("report-hour").value = Math.max(0, Math.min(23, Math.round(23 * (event.clientX - box.left) / box.width)));
  readHour();
};
function renderReport(data) {
  el("report-status").textContent = "Отсчётов за период · " + data.samples +
    (data.last_sample ? " · последний " + new Date(data.last_sample * 1000).toLocaleString(locale) : "");
  el("report-warning").textContent = data.warnings.map(key => warningText[key] || key).join("\n");
  const rows = el("report-rows");
  rows.replaceChildren();
  for (const [slot,row] of Object.entries(data.profiles).sort(([a],[b]) => Number(b === "primary") - Number(a === "primary"))) {
    const tr = rows.insertRow();
    for (const value of [readableProfile(slot),percent(row.up_pct),duration(row.main),duration(row.backup),
      duration(extraRoles.reduce((sum,key) => sum + (row[key] || 0), 0)),duration(row.wan || 0),duration(row.blocked),
                         duration(row.unknown),row.switches,mibText(row.rx),mibText(row.tx)]) tr.insertCell().textContent = value;
  }
  hourly = data.hours;
  el("report-hour").value = 23;
  showHostMeters(data);
  drawHost();
  const c = data.checks, status = v => v == null ? "—" : v ? "да" : "нет";
  el("report-checks").textContent = [
    "Синхронизация часов · " + status(c.clock), "Служба активна · " + status(c["udr-vless"]),
    "Панель активна · " + status(c["udr-vless-web"]),
    ...("lan_tso" in c ? ["Обход TSO IPv4 на LAN · " + status(c.lan_tso)] : []),
    ...("workers" in c ? ["Данные профилей актуальны · " + status(c.workers)] : []),
    ...("vpn_subnets" in c ? ["Маршруты VPN-подсетей · " + status(c.vpn_subnets)] : []),
    "Соединения · " + (data.conntrack?.count ?? "—") + " / " + (data.conntrack?.max ?? "—"),
    "Сообщения OOM за сутки · " + (c.oom ?? "—"), "Ошибки диска · " + (c.io ?? "—"),
    data.disk_days_left != null ? "До заполнения /data около " + data.disk_days_left + " д" : "Нет прогноза заполнения /data"
  ].join(" · ");
  el("report-processes").textContent = data.processes.map(p => p.name + " × " + p.count + " · RSS " + mibText(p.rss_bytes)).join("\n") || "Нет данных.";
  el("report-speed").textContent = data.speeds.slice().reverse().map(s =>
    [new Date(s.time*1000).toLocaleString(locale),readableProfile(s.profile),s.role==="wan"?"WAN":channelName(s.profile,s.role),
     s.streams + " потоков",s.download_mbps + " ↓", (s.upload_mbps ?? "—") + " ↑ Мбит/с"].join(" · ")).join("\n") || "Нет замеров за период.";
}
async function showReport() {
  const select = el("report-days"), refresh = el("report-refresh"), session = token;
  if (refresh.disabled) return;
  select.disabled = refresh.disabled = true;
  try {
    const data = await api("report/" + select.value);
    if (data && session === token && el("report-panel").open) renderReport(data);
  } catch (error) { el("report-status").textContent = error.message; }
  finally {select.disabled = refresh.disabled = false;}
}
el("report-days").onchange = el("report-refresh").onclick = showReport;
el("report-panel").ontoggle = () => {
  if (el("report-panel").open) showReport();
  else { resetServices(); el("reconnect-panel").open = false; resetReconnect(); }
};

function saveDiagnostic(filename, data) {
  if (data) saveFile(filename, new Blob([JSON.stringify(data, null, 2)], {type:"application/json"}));
}

function saveFile(filename, file) {
  if (!token || el("dashboard").hasAttribute("data-limited")) return;
  const link = document.createElement("a");
  link.download = filename;
  const url = URL.createObjectURL(file);
  link.href = url;
  try { link.click(); }
  finally { setTimeout(() => URL.revokeObjectURL(url), 5000); }
}

let logView = null, logSelection = [], supportData = null, logSequence = 0, supportSequence = 0;
const logSources = {cli:"CLI", panel:"Панель", monitor:"Мониторинг", api:"API", bot:"Telegram", mqtt:"MQTT",
  installer:"Установщик", notify:"Уведомления", controller:"Служба маршрутизации", web:"Служба панели",
  updates:"Обновление приложения", core:"Обновление Xray"};
const logLevels = {ok:"Успешно", error:"Ошибка", warning:"Предупреждение", info:"Информация"};
for (const [value, label] of Object.entries(logSources)) el("events-source").add(new Option(label, value));
for (const [value, label] of Object.entries(logLevels)) el("events-level").add(new Option(label, value));
for (const slot of ["primary", ..."12345678"]) el("events-profile").add(new Option(readableProfile(slot), slot));

function clearLogs() {
  logSequence++;
  logView = null; logSelection = [];
  el("events-text").disabled = el("events-download").disabled = true;
  el("events-refresh").disabled = false;
  el("events-list").replaceChildren();
  el("events-info").textContent = "";
}

function filterEvents() {
  if (!logView) return;
  const source = el("events-source").value, level = el("events-level").value;
  const kind = el("events-kind").value;
  const profile = el("events-profile").value, seconds = Number(el("events-hours").value) * 3600;
  const query = el("events-find").value.trim().toLowerCase();
  logSelection = logView.events.filter(row =>
    (!kind || (row.kind || "service") === kind) &&
    (!source || row.origin === source) && (!level || row.level === level) &&
    (!profile || row.profile === profile) && (!query || row.operation.includes(query)) &&
    (!seconds || (row.time <= logView.time && row.time >= logView.time - seconds)));
  el("events-text").disabled = el("events-download").disabled = !logSelection.length;
  const counts = Object.entries(logLevels).map(([key, text]) =>
    text + " " + logSelection.filter(row => row.level === key).length);
  const info = [("Показано " + logSelection.length + " / " + logView.events.length) + " · " + counts.join(" · ")];
  if (!logView.journal) info.push("Журнал служб недоступен. Показаны действия приложения.");
  if (logView.limited) info.push("Показана только часть последних записей.");
  if (!logSelection.length) info.push(logView.events.length ? "Нет совпадений." : "Пока нет событий.");
  el("events-info").textContent = info.join("\n");
  el("events-list").replaceChildren(...logSelection.map(row => {
    const item = document.createElement("li"), time = document.createElement("time");
    const status = document.createElement("strong"), detail = document.createElement("span");
    const when = new Date(row.time * 1000);
    time.dateTime = when.toISOString();
    time.textContent = when.toLocaleString(locale);
    status.dataset.level = row.level;
    status.textContent = logLevels[row.level];
    detail.textContent = [logSources[row.origin], row.operation, row.profile && readableProfile(row.profile)]
      .filter(Boolean).join(" · ");
    item.append(time, status, detail);
    return item;
  }));
}

async function showEvents() {
  const button = el("events-refresh");
  if (!token || button.disabled || !el("events-panel").open || el("dashboard").hasAttribute("data-limited")) return;
  clearLogs();
  const id = logSequence;
  button.disabled = true;
  el("events-info").textContent = "Загружаем журнал…";
  try {
    const data = await api("logs");
    if (!data || id !== logSequence || !el("events-panel").open) return;
    logView = data;
    filterEvents();
  } catch (error) {
    if (id === logSequence) el("events-info").textContent = error.message;
  } finally { if (id === logSequence) button.disabled = false; }
}
el("events-panel").ontoggle = () => el("events-panel").open ? showEvents() : clearLogs();
el("events-refresh").onclick = showEvents;
el("events-filters").oninput = filterEvents;
el("events-filters").onchange = filterEvents;
el("events-filters").onsubmit = event => { event.preventDefault(); filterEvents(); };
// A real reset button restores controls after the reset listener returns.
el("events-filters").onreset = () => setTimeout(filterEvents, 0);
el("events-download").onclick = () => {
  if (logSelection.length) saveDiagnostic("udr-vless-events.json", logSelection);
};
el("events-text").onclick = () => {
  if (!logSelection.length) return;
  const text = logSelection.map(row => [new Date(row.time * 1000).toISOString().replace(".000Z","Z"),
    row.level, row.origin, row.profile || "-", row.operation].join("\t") + "\n").join("");
  saveFile("udr-vless-events.txt", new Blob([text], {type:"text/plain;charset=utf-8"}));
};

const auditTitles = {private_state:"Права и владелец настроек", installation:"Программа и Xray",
  units:"Файлы служб и автозапуск", service:"Служба маршрутизации", panel:"Служба панели",
  clock:"Синхронизация часов", space:"Место на диске", oom:"Сбои памяти", io:"Ошибки диска",
  configuration:"Чтение профилей", fresh:"Состояние контроллера", route:"Маршрут и защита",
  duplicates:"Повторы правил", process:"Процесс Xray", tun:"Активный TUN",
  owner:"Связь TUN с процессом", mtu:"MTU", https:"Проба HTTPS", backup:"Резервное копирование"};

function clearSupport() {
  supportSequence++;
  supportData = null;
  el("support-run").disabled = false;
  el("support-download").disabled = true;
  el("support-status").textContent = el("support-json").textContent = "";
  el("support-results").replaceChildren();
  el("support-preview").hidden = true;
  el("support-preview").open = false;
}
function clearDiagnostics() {
  el("events-panel").open = el("support-panel").open = false;
  clearLogs(); clearSupport();
  el("events-filters").reset();
}
window.addEventListener("pagehide", clearDiagnostics);

function displaySupport(data) {
  const audit = data.audit, counts = audit.counts, output = el("support-results");
  const summary = ["UDR-VLESS " + (audit.version || "—") + " · Xray " + (audit.xray || "—"),
    ["Пройдено " + counts.passed, "Ошибок " + counts.failed, "Без данных " + counts.unknown].join(" · ")];
  if (!audit.ok) summary.push("Для подробной проверки по SSH выполните udr-vless diagnose и udr-vless drift.");
  if (!data.profiles) summary.push("Текущая статистика каналов недоступна.");
  if (!data.logs.journal) summary.push("Системный журнал недоступен.");
  el("support-status").textContent = summary.join("\n");
  function checksFor(label, checks, details = []) {
    const item = document.createElement("div");
    const parts = Object.entries(checks).map(([key, value]) =>
      (value === true ? "✓ " : value === false ? "✗ " : "? ") + auditTitles[key]);
    if (Object.values(checks).includes(false)) item.dataset.failed = "";
    item.textContent = [[label, ...details].join(" · "), parts.join(" · ")].filter(Boolean).join("\n");
    output.append(item);
  }
  checksFor("Роутер", audit.checks);
  for (const [slot, profile] of Object.entries(audit.profiles)) {
    const status = data.profiles?.[slot];
    const state = !profile.enabled ? "Выключен" : status?.ready ? "Работает" : "Нет свежих данных";
    const guard = status?.kill_switch;
    const details = [state];
    if (profile.enabled) details.push("Kill Switch " + (guard === true ? "✓" : guard === false ? "✗" : "?"));
    if (status?.emergency_wan) details.push("Аварийный WAN");
    if (status?.native_ipv4 || status?.native_ipv6)
      details.push("Исключение UniFi" + " · " + [status.native_ipv4 && "IPv4",status.native_ipv6 && "IPv6"].filter(Boolean).join(" + "));
    checksFor(readableProfile(slot), profile.checks, details);
    for (const [role, checks] of Object.entries(profile.channels)) {
      const row = status?.channels?.[role], observed = [];
      if (role === status?.active) observed.push("Выбран");
      if (row?.ms != null) observed.push(row.ms + " " + "мс");
      if (row?.loss_pct != null) observed.push("Потери проб " + row.loss_pct + "%");
      checksFor(channelName(slot,role), checks, observed);
    }
  }
  el("support-json").textContent = JSON.stringify(data, null, 2);
  el("support-preview").hidden = false;
  supportData = data;
  el("support-download").disabled = false;
}
el("support-panel").ontoggle = () => { if (!el("support-panel").open) clearSupport(); };
el("support-run").onclick = async () => {
  if (!token || !el("support-panel").open || el("dashboard").hasAttribute("data-limited")) return;
  clearSupport();
  const id = supportSequence;
  el("support-run").disabled = true;
  el("support-status").textContent = "Проверяем службы, маршруты и каналы…";
  try {
    const data = await api("support");
    if (data && id === supportSequence && el("support-panel").open) displaySupport(data);
  } catch (error) {
    if (id === supportSequence) el("support-status").textContent = error.message;
  } finally { if (id === supportSequence) el("support-run").disabled = false; }
};
el("support-download").onclick = () => saveDiagnostic("udr-vless-support.json", supportData);

let archiveView = null, archiveSequence = 0;
const archiveDate = value => new Date(value * 1000).toLocaleString(locale);
const archiveSelected = () => archiveView?.items.find(i => i.id === el("archives-file").value);
const archiveOpen = () => token && el("archives-panel").open && el("copies-panel").open && copiesView;
const sftpFields = ["ip","user","port","directory","fingerprint"];
function resetArchives() {
  archiveSequence++; archiveView = null;
  el("archives-form").reset();
  el("archives-file").replaceChildren();
  for (const id of ["count","info","command","result","destination"]) el("archives-" + id).textContent = "";
  archiveButtons();
}
function canInspectPassword(item) {
  return item?.password_format && item.sha256 && (item.manual || copiesView?.can_schedule_udrbak);
}
function archiveButtons() {
  const view = archiveView, selected = archiveSelected(), blocked = occupied() || !view || !copiesView;
  el("archives-refresh").disabled = occupied() || !copiesView;
  el("archives-fields").disabled = blocked;
  el("archives-prev").disabled = blocked || !view?.page;
  el("archives-next").disabled = blocked || !view?.more;
  const selector = el("archives-action");
  for (const item of selector.options) {
    const option = item.value;
    item.disabled = option === "verify-file" ? !selected :
      option === "once-password" ? !view?.password_available :
      option === "inspect-password" ? !view?.password_available || !canInspectPassword(selected) :
      option === "download" ? !selected?.sha256 :
      option === "delete-file" ? !selected?.sha256 || selected.waiting :
      option.startsWith("sftp-") && !["sftp-set","sftp-key"].includes(option) && !view?.target;
  }
  if (selector.selectedOptions[0]?.disabled) selector.value = selected ? "verify-file" : "once";
  const action = selector.value;
  el("archives-owner").hidden = !selected;
  const withPassword = action === "once-password" || action === "inspect-password";
  el("archives-crypto").hidden = view?.password_available !== false;
  el("archives-secret").hidden = el("archive-key").disabled = !withPassword;
  el("archive-key").required = withPassword;
  el("archive-repeat-label").hidden = el("archive-repeat").disabled = action !== "once-password";
  el("archive-repeat").required = action === "once-password";
  el("archives-file").disabled = !selected;
  el("archives-password-label").hidden = el("archives-password").disabled = action === "verify-file";
  el("archives-password").required = action !== "verify-file";
  el("archives-recipient").required = action === "once";
  el("archives-pem").hidden = el("archives-recipient").disabled = action !== "once";
  el("archives-retention").hidden = el("sftp-keep").disabled = action !== "sftp-rotation";
  el("sftp-keep").required = action === "sftp-rotation";
  el("archives-remote").hidden = action !== "sftp-set";
  for (const name of sftpFields) {
    el("sftp-" + name).disabled = action !== "sftp-set";
    el("sftp-" + name).required = action === "sftp-set";
  }
  el("archives-submit").textContent = selector.selectedOptions[0]?.text || "";
}
function showArchive(clear = true) {
  const item = archiveSelected();
  if (clear) {
    el("archives-password").value = "";
    el("archive-key").value = el("archive-repeat").value = "";
    el("archives-recipient").value = "";
    el("archives-result").textContent = "";
  }
  const lines = [];
  if (item) {
    lines.push(item.name, "SHA-256 · " + (item.sha256 || "Нет исходной суммы"),
      !item.sha256 ? "Доступно только вычисление контрольной суммы." :
      item.password_format && item.manual ? "Копия с паролем. Автоматическая отправка отключена." : "При создании проверена расшифровка одноразовым ключом.");
    if (item.waiting) lines.push("В очереди доставки");
    if (item.inspected) lines.push((item.password_format ? "Архив расшифрован и проверен" : "Ключ получателя проверен") + " · " + archiveDate(item.inspected.time) +
        " · " + "Файлов" + " " + item.inspected.files + " · " + "Профилей" + " " + item.inspected.profiles);
    else lines.push("Полная проверка не зарегистрирована.");
  }
  el("archives-info").textContent = lines.join("\n");
  el("archives-command").textContent = !item ? "" : "udr-vless backup inspect /data/udr-vless/backups/" +
    (item.manual ? "manual/" : "scheduled/") + item.name +
    (item.password_format ? " --password" : " --recipient backup.crt --key backup.key --ask-key-passphrase");
  archiveButtons();
}
async function loadArchives(page) {
  if (!archiveOpen()) return;
  const session = token, serial = ++archiveSequence, count = el("archives-count");
  archiveView = null;
  archiveButtons();
  count.textContent = "Проверяем…";
  try {
    const view = await api("backup",{action:"catalog", page, expected:copiesView.revision});
    if (!view || serial !== archiveSequence || !archiveOpen() || token !== session) return;
    archiveView = view;
    el("archives-file").replaceChildren(...view.items.map(item => new Option(
      archiveDate(item.time) + " · " + (item.manual ? "Разовая" : "По расписанию") + " · " +
      (item.password_format ? ".udrbak" : "CMS") + " · " + mibText(item.bytes),item.id)));
    count.textContent = "Архивов" + " " + view.total + " · " + "Страница" + " " + (view.page+1);
    const t = view.target;
    el("archives-destination").textContent = t ? "SFTP · " + t.user + "@" + t.ip + ":" + t.port +
      " · " + t.directory + "\n" + t.fingerprint : "";
    for (const k of sftpFields) el("sftp-"+k).value = t?.[k] ?? (k==="port" ? 22 : "");
    el("sftp-keep").value = copiesView.remote?.rotation?.keep || 0;
    el("archives-action").value = view.items.length ? "verify-file" : "once";
    showArchive();
  } catch(e) {if (serial===archiveSequence) count.textContent=e.message;}
}
el("archives-panel").ontoggle = () => archiveOpen() ? loadArchives(0) : resetArchives();
el("archives-refresh").onclick = () => loadArchives(archiveView?.page || 0);
el("archives-next").onclick = () => loadArchives(archiveView.page+1);
el("archives-prev").onclick = () => loadArchives(archiveView.page-1);
el("archives-file").onchange = el("archives-action").onchange = () => showArchive();
el("archives-form").onsubmit = async event => {
  event.preventDefault();
  if (occupied() || !archiveView || !archiveOpen()) return;
  const item = archiveSelected(), view = archiveView, session = token, out = el("archives-result");
  const action = el("archives-action").value, fields = {action,expected:copiesView.revision};
  const valid = () => archiveOpen() && session===token && archiveView===view;
  const password = el("archives-password").value;
  const phrase = el("archive-key").value, repeat = el("archive-repeat").value;
  el("archives-password").value=el("archive-key").value=el("archive-repeat").value="";
  let result="", started=false;
  try {
    if (["verify-file","download","delete-file","inspect-password"].includes(action)) fields.id=item.id;
    if (["once-password","inspect-password"].includes(action)) {
      if (!view.password_available || (action==="inspect-password" && !canInspectPassword(item))) return;
      if (phrase.trim().length<12 || phrase.trim()===password.trim()) throw new Error("Для архива нужен отдельный пароль от 12 символов.");
      if (action==="once-password" && phrase!==repeat) throw new Error("Пароли архива не совпадают.");
      fields.passphrase=phrase;
    }
    if (action.startsWith("sftp-")) fields.target=view.remote_revision;
    if (action==="sftp-set") {
      for (const k of sftpFields) fields[k]=el("sftp-"+k).value.trim();
      fields.port=Number(fields.port);
    }
    if (action==="sftp-rotation") fields.keep=el("sftp-keep").valueAsNumber;
    if (action==="once") Object.assign(fields,await readRecipient(el("archives-recipient").files[0]));
    if (!valid() || action!==el("archives-action").value || occupied()) return;
    if (action!=="verify-file") {
      const t=action==="sftp-set" ? fields : view.target;
      const details=action==="once" ? "SHA-256 · "+fields.fingerprint :
        action==="once-password" ? "Сохраните пароль отдельно. Без него восстановление невозможно." :
        action.startsWith("sftp-") ? (t ? t.user+"@"+t.ip+":"+t.port+" "+t.directory+"\n"+t.fingerprint : "") : item.name;
      const note=action==="delete-file" ? "Удаление необратимо. Удалённая копия сохранится." :
        action==="sftp-set" ? "Существующие копии по расписанию тоже будут отправлены." :
        action==="sftp-sync" ? "Возможна отправка архива и ротация старых файлов на VPS." :
        action==="sftp-rotation" ? "Лимит управляемых файлов на VPS" + " · " + fields.keep : "";
      if(!confirm([el("archives-submit").textContent+"?",details,note].filter(Boolean).join("\n")))return;
      Object.assign(fields,{password,confirm:true});
    }
    el("archives-recipient").value="";
    started=busy=true; buttons(); out.textContent="Проверяем…";
    const data=await api("backup",fields);
    if(!data || !valid()) return;
    if (action==="download") {
      const sha=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",data)), n=>n.toString(16).padStart(2,"0")).join("");
      if(sha!==item.sha256)throw new Error("Сумма скачанного архива не совпадает.");
      if(!valid())return;
      const link=document.createElement("a");
      link.download=item.name; link.href=URL.createObjectURL(new Blob([data],{
        type:item.password_format ? "application/octet-stream" : "application/pkcs7-mime"}));
      link.click(); setTimeout(()=>URL.revokeObjectURL(link.href),5000);
      result="SHA-256 совпадает."+"\n"+sha;
    } else if (action==="verify-file") result=(data.verified ? "SHA-256 совпадает." : "Нет исходной суммы")+"\n"+data.sha256;
    else if(action==="inspect-password") {
      item.inspected=data.inspected;
      showArchive(false);
      result="Архив расшифрован и проверен"+"\nSHA-256 · "+data.sha256;
    }
    else if(action==="sftp-key") result=data.public;
    else if(action==="sftp-test") result="SFTP · "+data.count+"\n"+data.names.join("\n");
    else if(action==="sftp-sync") result=data.sent || "Очередь проверена.";
    else result=data.name || "Готово.";
    if(!["sftp-key","sftp-test","download","verify-file","inspect-password"].includes(action)){
      const updated=await api("backup");
      if(!updated || !valid())return;
      showCopies(updated);
      el("copies-result").textContent=result;
    } else {out.textContent=result;out.dataset.ok="true";}
  } catch(e) {if(valid()){out.textContent=e.message;out.dataset.ok="false";}}
  finally {
    delete fields.passphrase;
    delete fields.password;
    if(started) {busy=false;buttons();}
  }
};

let revisions = [], revisionCatalog = null;
let copiesView = null, copiesSerial = 0;
function copiesButtons() {
  archiveButtons();
  const operation = el("copies-action"), enabled = copiesView?.enabled;
  const setup = ["set","set-password","retime"].includes(operation.value);
  el("copies-refresh").disabled = occupied();
  el("copies-check").disabled = occupied() || !enabled || !copiesView?.copies;
  el("copies-fields").disabled = occupied() || !copiesView;
  const tg = copiesView?.telegram;
  for (const option of operation.options) {
    option.disabled = option.value !== "set" && !enabled;
    if (option.value === "set-password") option.disabled = !copiesView?.can_schedule_udrbak;
    if (option.value === "run" && copiesView?.format === "udrbak" && !copiesView.can_schedule_udrbak) option.disabled = true;
    if (option.value === "telegram-on") option.disabled = !enabled || !tg?.ready || tg.enabled;
    if (option.value === "telegram-off") option.disabled = !tg?.enabled && !tg?.paused;
  }
  el("copies-telegram").hidden = el("copies-chat").disabled = el("copies-admins").disabled = operation.value !== "telegram-on";
  el("copies-setup").hidden = !setup;
  el("copies-crypto").hidden = !copiesView || !!copiesView.can_schedule_udrbak;
  el("copies-cms").hidden = el("copies-recipient").disabled = operation.value !== "set";
  el("copies-key-box").hidden = el("copies-key").disabled = el("copies-repeat").disabled = operation.value !== "set-password";
  for (const key of ["hours","keep"]) el("copies-" + key).disabled = !setup;
  el("copies-submit").textContent = operation.selectedOptions[0].text;
}

function resetCopies() {
  resetArchives();
  copiesView = null; copiesSerial++;
  el("copies-form").reset();
  el("copies-info").textContent = el("copies-result").textContent = "";
  copiesButtons();
}

function showCopies(data) {
  copiesView = data;
  const stamp = time => time ? new Date(time * 1000).toLocaleString(locale) : "—";
  const tg = data.telegram, rotation = data.remote.rotation;
  const issue = data.failed || data.overdue || data.remote.failed || tg?.failed || tg?.paused;
  const lines = data.enabled ? [
    "Сохранено копий" + " · " + data.copies + " / " + data.keep + " · " + data.hours + " ч",
    "Последняя копия" + " · " + stamp(data.latest) + (data.latest ?
      (data.verified_at_creation ? " · проверена при создании" : " · нет отметки о проверке") : ""),
    "Следующая копия" + " · " + (data.latest ? stamp(data.next_due) : "в течение минуты"),
    (data.format === "udrbak" ? ".udrbak · SHA-256" : "Сертификат SHA-256") + " · " + data.recipient_sha256
  ] : ["Расписание выключено."];
  const support = data.udrbak_support;
  if (support?.manual) lines.push("Ручные копии .udrbak" + " · " + support.aes256_gcm);
  if (support?.scheduled) lines.push("Расписание .udrbak" + " · " + support.x25519_hkdf);
  if (data.failed || data.overdue) lines.push("Ошибка или задержка копирования. Проверьте расписание и место на диске.");
  if (data.remote.enabled) lines.push("Доставлено по SFTP" + " · " + data.remote.delivered + " · " + "В очереди" + " " + data.remote.pending);
  if (data.remote.failed) lines.push("SFTP не подтвердил копию. Проверьте очередь по SSH.");
  if (rotation?.enabled) lines.push("Ротация SFTP" + " · " + rotation.managed + " / " + rotation.keep);
  if (tg?.enabled) {
    lines.push("Доставлено в Telegram" + " · " + tg.sent + " · " + "В очереди" + " " + tg.pending);
    if (tg.recipients) lines.push("Личных чатов" + " · " + tg.recipients +
      (tg.pending ? " · " + "Подтвердили текущую копию" + " · " + tg.delivered : ""));
    if (tg.latest) lines.push("Последняя отправка" + " · " + stamp(tg.latest));
    if (tg.failed) lines.push("Повтор отправки" + " · " + stamp(tg.retry) + " · " + tg.failure);
  } else if (tg?.paused) lines.push("Получатель изменился. Заново подтвердите личный чат Telegram.");
  else if (data.enabled && !tg?.ready) lines.push("Для доставки в Telegram сначала настройте уведомления в личный чат.");
  el("copies-info").textContent = lines.join("\n");
  el("copies-info").dataset.ok = issue ? "false" : "";
  el("copies-hours").value = data.hours || 24;
  el("copies-keep").value = data.keep || 7;
  const canRun = data.enabled && (data.format !== "udrbak" || data.can_schedule_udrbak);
  el("copies-action").value = canRun ? "run" : "set";
  copiesButtons();
  if (el("archives-panel").open) loadArchives(0);
}

async function refreshCopies() {
  if (!token || !el("copies-panel").open) return;
  resetCopies();
  const id = copiesSerial, info = el("copies-info");
  info.dataset.ok = ""; info.textContent = "Проверяем…";
  try {
    const data = await api("backup");
    if (data && id === copiesSerial) showCopies(data);
  } catch (e) {
    if (id === copiesSerial) {info.textContent = e.message; info.dataset.ok = "false";}
  }
}

async function readRecipient(file) {
  const error = "Загрузите один открытый сертификат PEM без закрытого ключа.";
  if (!file || file.size > 16384) throw new Error(error);
  const recipient = (await file.text()).replace(/\r\n/g, "\n");
  if (!/^-----BEGIN CERTIFICATE-----\n(?:[a-zA-Z0-9+/=]+\n)+-----END CERTIFICATE-----\n?$/.test(recipient))
    throw new Error(error);
  try {
    const bytes = Uint8Array.from(atob(recipient.trim().split("\n").slice(1,-1).join("")), ch => ch.charCodeAt(0));
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const fingerprint = Array.from(hash, n => n.toString(16).padStart(2,"0")).join("");
    return {recipient,fingerprint};
  } catch {throw new Error(error);}
}

async function changeCopies(action) {
  if (!token || occupied() || !copiesView) return;
  const current = copiesView, session = token, output = el("copies-result");
  const password = el("copies-password").value, file = el("copies-recipient").files[0];
  const phrase = el("copies-key").value, repeat = el("copies-repeat").value;
  const fields = {action,expected:current.revision};
  const valid = () => token === session && el("copies-panel").open && copiesView === current;
  el("copies-password").value = el("copies-key").value = el("copies-repeat").value = "";
  sequence++; clearTimeout(timer);
  busy = el("logout").disabled = true;
  buttons();
  output.textContent = ""; output.dataset.ok = "";
  try {
    if (action !== "check") {
      let prompt = action === "run" ? "Создать и проверить новую копию? Старые копии сверх лимита будут удалены после проверки."
        : "Отключить расписание? Уже созданные копии останутся на UDR.";
      if (["set","set-password","retime"].includes(action)) {
        fields.hours = el("copies-hours").valueAsNumber;
        fields.keep = el("copies-keep").valueAsNumber;
        if (action === "set") {
          Object.assign(fields, await readRecipient(file));
          prompt = "Сохранить расписание для этого отпечатка? При следующем копировании старые копии сверх лимита будут удалены." +
            "\nSHA-256 · " + fields.fingerprint;
        } else if (action === "set-password") {
          if (!current.can_schedule_udrbak || phrase.trim().length<12 || phrase.trim()===password.trim())
            throw new Error("Для архива нужен отдельный пароль от 12 символов.");
          if (phrase!==repeat) throw new Error("Пароли архива не совпадают.");
          fields.passphrase=phrase;
          prompt = "Создать новый ключ расписания? Для старых копий сохраните прежний пароль или ключ. Заново подтвердите Telegram и ротацию SFTP.";
        } else {
          prompt = "Сохранить без замены ключа? При следующем копировании старые копии сверх лимита будут удалены.";
        }
        prompt += "\n" + fields.hours + " ч · " + fields.keep;
      }
      if (action === "telegram-on") {
        fields.chat = el("copies-chat").value;
        const admins = el("copies-admins").value.trim();
        el("copies-chat").value = el("copies-admins").value = "";
        if (admins) fields.admins = admins;
        prompt = "Отправлять новые зашифрованные копии в эти личные чаты Telegram?" +
          "\nID " + fields.chat + (admins ? "\nID " + admins : "") + "\nSHA-256 · " + current.recipient_sha256;
      }
      if (action === "telegram-off")
        prompt = "Остановить доставку в Telegram? Очередь будет отменена. Сохранённые архивы останутся на UDR.";
      if (!valid() || !confirm(prompt)) return;
      Object.assign(fields,{password,confirm:true});
    }
    output.textContent = "Проверяем…";
    const data = await api("backup",fields);
    if (!data || !valid()) return;
    el("copies-recipient").value = "";
    showCopies(data);
    output.textContent = data.check ? "SHA-256 совпадает." + "\n" + data.check.sha256 :
      action === "telegram-on" ? "Разрешена отправка новых копий подтверждённым получателям." :
      action === "telegram-off" ? "Отправка копий в Telegram отключена." :
      action === "run" ? "Копия создана и проверена." :
      ["set","set-password","retime"].includes(action) ? "Расписание сохранено." : "Расписание выключено.";
    output.dataset.ok = "true";
  } catch (e) {
    if (valid()) {output.textContent = e.message; output.dataset.ok = "false";}
  } finally {
    busy = el("logout").disabled = false;
    buttons();
    if (token) refresh();
  }
}

el("copies-panel").ontoggle = () => el("copies-panel").open ? refreshCopies() : resetCopies();
el("copies-action").onchange = () => {
  el("copies-key").value = el("copies-repeat").value = "";
  el("copies-admins").value = el("copies-chat").value = el("copies-recipient").value = el("copies-password").value = el("copies-result").textContent = "";
  copiesButtons();
};
el("copies-refresh").onclick = refreshCopies;
el("copies-check").onclick = () => changeCopies("check");
el("copies-form").onsubmit = event => {event.preventDefault(); changeCopies(el("copies-action").value);};

function transferControls() {
  const operation = el("transfer-action");
  const settings = el("transfer-target").value === "settings";
  if (!settings) el("transfer-format").value = "sealed";
  const plain = settings && el("transfer-format").value === "json";
  const download = operation.value === "export";
  const preview = operation.value === "preview";
  el("transfer-format-label").hidden = el("transfer-format").disabled = !settings;
  el("transfer-sealed").hidden = plain;
  el("transfer-json").hidden = !plain;
  el("transfer-sources-label").hidden = el("transfer-sources").disabled = !plain || download;
  el("transfer-pass-label").hidden = el("transfer-pass").disabled = plain;
  el("transfer-pass").required = !plain;
  el("transfer-source").accept = plain ? ".json" : ".udrvless";
  el("transfer-source-label").hidden = el("transfer-source").disabled = download;
  el("transfer-source").required = !download;
  el("transfer-repeat-label").hidden = el("transfer-repeat").disabled = !download || plain;
  el("transfer-repeat").required = download && !plain;
  el("transfer-admin-label").hidden = el("transfer-admin").disabled = preview;
  el("transfer-admin").required = !preview;
  el("transfer-fields").disabled = occupied();
  operation.options[0].text = plain ? "Скачать JSON" : "Скачать зашифрованный файл";
  el("transfer-submit").textContent = operation.selectedOptions[0].text;
}

function clearTransfer() {
  for (const id of ["pass","repeat","admin"]) el("transfer-"+id).value = "";
}

function resetTransfer() {
  clearTransfer();
  el("transfer-sources").checked = false;
  el("transfer-source").value = "";
  el("transfer-result").textContent = "";
  transferControls();
}

function forwardingDraft(draft) {
  const guard = nativeFamily[draft.mode] ? "Исключение UniFi" + " · " + nativeFamily[draft.mode] : "Блокировать прямой выход";
  return ["Защита из файла", guard, draft.ipv6 === "route" ? "IPv6 через туннель" : "IPv6 без маршрута через туннель",
    "Для применения откройте настройки маршрутизации."].join(" · ");
}

function transferSummary(view) {
  const flag = on => on ? "да" : "нет";
  if (view.target === "policy" || view.target === "settings") {
    const n = view.counts;
    const info = view.imported;
    return [
      ...(info ? [
        info.source + " · " + "Полей учтено" + " " + info.keys.length,
        "Пропущенные поля" + " · " + (info.skipped.join(", ") || "—"),
        ...Object.entries(info.labels).map(([name,role]) => name + " → " + role),
        "Без привязки к каналу" + " · " + info.other_labels
      ] : []),
      "DNS " + view.dns + " · " + "Перехват " + flag(view.intercept) + " · " + "Роутер " + flag(view.router),
      "DoT " + (view.block_dot ? "блок" : "—") + " · UniFi Cloud " + flag(view.cloud),
      "Временно переходить на резервный DoH" + " · " + flag(view.doh_backoff),
      "Не перехватывать DNS на порту 53 для устройств с правилом MAC" + " · " + flag(view.mac_exempt),
      "PBR " + view.mode + " · " + view.scope + " · " + (view.countries || "—"),
      "PBR роутера " + view.router_pbr + " · " + "Списки " + view.list_path,
      "Напрямую · домены / сети " + n.direct_domains + " / " + n.direct_subnets,
      "Туннель · " + n.tunnel_domains + " / " + n.tunnel_subnets + " · MAC " + n.devices,
      "Дополнительные подсети LAN и VPN" + " · " + n.extra_subnets,
      ...(view.target === "settings" ? [
        "Профилей с подписями" + " " + view.display_count,
        "Возврат " + view.quality.recover + " с · TLS " + view.quality.network_interval + " с",
        "Черновик защиты WAN" + " · " + flag(view.wan_draft),
        ...(info?.inbound_enabled === false ? ["В исходном файле входящая защита выключена."] : []),
        ...(view.forwarding ? [forwardingDraft(view.forwarding)] : []),
        ...(view.services ? [serviceDraft(view.services)] : []),
        info?.source_count ? "Заменить адреса списков из файла" + " · " + info.source_count :
          "Действующая защита WAN, доступ к панели и адреса списков сохранятся."
      ] : [])
    ].join("\n");
  }
  const q = view.quality;
  return [
    view.rail + " · " + "Каналы " + view.previous + " → " + view.channels.length,
    view.same_ip ? "Два порта одного IPv4. При отказе сервера оба канала станут недоступны." : "",
    ...view.channels.map((s,i) => (i+1) + ". " + s.host + ":" + s.port + " · " + s.type + " · " + s.security + " · MTU " + s.mtu),
    "Приоритет " + q.preferred + " · " + "Возврат " + q.recover + " с",
    "HTTPS " + q.latency_limit_ms + " мс · " + q.loss_limit_pct + "% · RX " + q.check_rx_min,
    "Интервал смены " + q.min_dwell + " с · " + "Срок пробы " + q.check_max_age + " с",
    view.following ? "Автозамена из подписки отключится." : ""
  ].filter(Boolean).join("\n");
}

el("transfer-format").onchange = el("transfer-action").onchange = el("transfer-target").onchange = resetTransfer;
el("transfer-source").onchange = () => {
  el("transfer-sources").checked = false;
  el("transfer-result").textContent = "";
};
el("transfer-sources").onchange = () => { el("transfer-result").textContent = ""; };
el("transfer-panel").ontoggle = () => {
  if (!el("transfer-panel").open) {
    el("transfer-format").value = "sealed";
    resetTransfer();
  }
  else {
    transferControls();
    if (!profileView) refreshProfiles();
  }
};
el("transfer-form").onsubmit = async event => {
  event.preventDefault();
  if (occupied() || !token) return;
  const session = token, output = el("transfer-result");
  const action = el("transfer-action").value, target = el("transfer-target").value;
  const plain = target === "settings" && el("transfer-format").value === "json";
  const include = plain && action !== "export" && el("transfer-sources").checked;
  el("transfer-sources").checked = false;
  const password = el("transfer-admin").value, file = el("transfer-source").files[0];
  const pass = el("transfer-pass").value, repeat = el("transfer-repeat").value;
  const current = () => session === token && el("transfer-panel").open;
  clearTransfer();
  output.dataset.ok = "false";
  if (!plain && (!globalThis.crypto?.subtle || typeof portableFile === "undefined")) {
    output.textContent = "Для переноса нужен браузер с Web Crypto и защищённое соединение.";
    return;
  }
  if (!plain && (pass.trim().length < 12 || (action === "export" && pass === password))) {
    output.textContent = "Задайте отдельный пароль файла от 12 символов.";
    return;
  }
  if (!plain && action === "export" && pass !== repeat) {output.textContent = "Пароли не совпадают."; return;}
  sequence++; clearTimeout(timer);
  busy = el("logout").disabled = true;
  buttons();
  output.dataset.ok = ""; output.textContent = "Проверяем…";
  try {
    if (action === "export") {
      const data = await api("transfer/export", {target,password});
      if (!data || !current()) return;
      if (plain && data.format !== "UDR-VLESS-settings-1") throw new Error("Проверьте раздел настроек.");
      const bytes = plain ? JSON.stringify(data, null, 2) : await portableFile.seal(data, pass);
      if (!plain) await portableFile.open(bytes, pass);
      if (!current()) return;
      const filename = "udr-vless-" + target + "-" + new Date().toISOString().slice(0,10) + (plain ? ".json" : ".udrvless");
      saveFile(filename, new Blob([bytes], {type:plain ? "application/json" : "application/octet-stream"}));
      output.textContent = plain ? "Файл JSON подготовлен без шифрования." : "Зашифрованный файл подготовлен и проверен. Сохраните пароль отдельно.";
    } else {
      let bundle;
      try {
        if (!file || file.size > (plain ? 384 * 1024 : portableFile.maximum)) throw new Error("size");
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (plain) {
          bundle = JSON.parse(new TextDecoder("utf-8", {fatal:true}).decode(bytes));
          if (!["UDR-VLESS-settings-1","udr-vless-public-settings","udr-amnezia-settings"].includes(bundle.format))
            throw new Error("format");
          // Source URLs can carry credentials, including in their path. Consent never comes from the file.
          if (!include && bundle.format === "udr-amnezia-settings" && Object.hasOwn(bundle.settings,"LIST_URLS"))
            bundle.settings.LIST_URLS = "";
        } else bundle = await portableFile.open(bytes, pass);
      } catch {
        throw new Error(plain ? "Проверьте формат JSON и размер файла до 384 КиБ." : "Не удалось открыть файл. Проверьте пароль и целостность файла .udrvless.");
      }
      if (!current()) return;
      const request = include ? {target,bundle,include_sources:true} : {target,bundle};
      const view = await api("transfer/preview", request);
      if (!view || !current()) return;
      const summary = transferSummary(view);
      output.textContent = "Файл проверен. Изменений нет." + "\n" + summary;
      if (action === "apply") {
        const warning = target === "policy" || target === "settings"
          ? "Заменить DNS и маршрутизацию? Явные исключения и GeoIP могут отправлять трафик напрямую. Правила применятся ко всем выбранным клиентам."
          : "Заменить каналы этого профиля? Соединения могут прерваться. Проверьте количество резервов и адреса серверов.";
        if (!confirm(summary + "\n\n" + warning)) return;
        const result = await api("transfer/apply", {...request,ticket:view.ticket,confirm:true,password});
        if (!result || !current()) return;
        output.textContent = result.changed ? "Настройки перенесены. Проверьте маршруты и каналы." : "Настройки уже совпадают.";
        if (target === "settings" && view.services) {
          output.textContent += "\n" + serviceDraft(view.services);
          resetExporter();
        }
        if (target === "settings" && view.forwarding) {
          output.textContent += "\n" + forwardingDraft(view.forwarding);
          resetWan();
        }
        if (result.changed && target !== "policy") await loadProfiles();
      }
    }
    if (current()) output.dataset.ok = "true";
  } catch (e) {
    if (current()) {output.dataset.ok = "false"; output.textContent = e.message;}
  } finally {
    busy = el("logout").disabled = false;
    buttons();
    if (token) refresh();
  }
};

function renderHistory() {
  const scope = el("history-scope"), role = scope.value;
  const items = revisionCatalog?.channels || [];
  const choices = ["main","backup",...extraRoles].filter(name => items.some(item => item.role === name));
  scope.replaceChildren(new Option("Весь профиль",""),...choices.map(name => new Option(names[name],name)));
  if (choices.includes(role)) scope.value = role;
  revisions = scope.value ? items.filter(item => item.role === scope.value) : (revisionCatalog?.versions || []);
  el("history-password").value = "";
  el("history-list").replaceChildren(...revisions.map(item => {
    const stamp = item.time ? new Date(item.time * 1000).toLocaleString(locale) : "текущая";
    if (item.role) return new Option([item.rail, stamp, item.host + ":" + item.port, "MTU " + item.mtu].join(" · "), item.version);
    return new Option([item.rail, stamp, item.main.host + ":" + item.main.port,
      (item.backup ? item.backup.host + ":" + item.backup.port : "без резерва") + (item.standbys ? " +" + item.standbys : ""),
      item.same_ip ? "Два порта одного IPv4" : ""].filter(Boolean).join(" · "), item.version);
  }));
  delete el("history-role").dataset.row;
  historyButtons();
}
function historyButtons() {
  const row = revisions[el("history-list").selectedIndex];
  const active = row && revisions.find(r => r.profile === row.profile && r.time === null);
  const select = el("history-role");
  const key = row ? row.profile + ":" + row.version : "";
  if (select.dataset.row !== key) {
    select.dataset.row = key;
    const common = !row?.time || !active ? [] : ["main", ...(active.backup && row.backup ? ["backup"] : []),
      ...extraRoles.slice(0, Math.min(row.standbys || 0, active.standbys || 0))];
    select.replaceChildren(new Option("Весь профиль",""),...common.map(role => new Option(names[role],role)));
  }
  el("history-scope").disabled = occupied() || !revisionCatalog?.channels?.length;
  el("history-form").hidden = el("history-role-label").hidden = !!row?.role;
  select.disabled = occupied() || !row?.time || !!row.role;
  el("history-refresh").disabled = occupied();
  el("history-list").disabled = occupied() || !revisions.length;
  el("history-restore").disabled = occupied() || !row?.time;
  el("history-export").disabled = occupied() || !row || !!row.role;
}
async function historyRequest(action) {
  if (occupied()) return;
  const row = revisions[el("history-list").selectedIndex];
  const result = el("history-result");
  const password = el("history-password").value;
  el("history-password").value = "";
  if (action && !row || action === "export" && row.role) return;
  const role = row?.role || el("history-role").value;
  if (action === "restore" && !confirm("Восстановить настройки туннелей для " + row.rail +
    (role ? " · " + names[role] : "") + "? Туннели могут перезапуститься.")) return;
  busy = true; buttons(); result.textContent = "Проверяем…";
  try {
    if (action === "export") {
      const pair = await api("history/export", {profile:row.profile, version:row.version, password});
      if (!pair) return;
      const link = document.createElement("a");
      link.href = URL.createObjectURL(new Blob([JSON.stringify(pair, null, 2)], {type:"application/json"}));
      link.download = "vless-" + row.rail + "-" + row.version + ".json";
      link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 5000);
      result.textContent = "Файл подготовлен. Он содержит секретные ссылки.";
      return;
    }
    if (action === "restore") {
      const current = revisions.find(r => r.profile === row.profile && r.time === null)?.version;
      if (!await api("history/restore", {profile:row.profile, version:row.version, current,...(role ? {role} : {})})) return;
    }
    const data = await api("history");
    if (!data) return;
    revisionCatalog = data;
    renderHistory();
    result.textContent = action ? "Настройки восстановлены." : revisions.length ? "" : "Пока нет сохранённых версий.";
  } catch (error) { result.textContent = error.message; }
  finally { busy = false; buttons(); }
}
el("history-panel").ontoggle = () => { if (el("history-panel").open) historyRequest(""); };
el("history-refresh").onclick = () => historyRequest("");
el("history-scope").onchange = () => { el("history-result").textContent = ""; renderHistory(); };
el("history-list").onchange = historyButtons;
el("history-restore").onclick = () => historyRequest("restore");
el("history-form").onsubmit = event => { event.preventDefault(); historyRequest("export"); };

let latestSources = {}, subTargets = {}, subRun = null, subRound = null;
const nodeChecks = new Map();
const subProfile = () => el("sub-profile").value;
const subOne = () => el("sub-target").value !== "pair";
const subRows = () => subTargets[subProfile()]?.channels || [];
function subOptions(preferred = "pair") {
  const selector = el("sub-target"), channels = subRows();
  selector.replaceChildren(new Option("Основная пара", "pair"));
  for (const row of channels) {
    selector.add(new Option(names[row.role] + " · " + row.host + ":" + row.port, row.role));
  }
  if (channels.length && channels.length < 8) selector.add(new Option("Новый резерв", "append"));
  if ([...selector.options].some(o => o.value === preferred)) selector.value = preferred;
  el("sub-target-label").hidden = !channels.length;
  el("sub-verify").checked = true;
  el("sub-password").value = "";
  el("sub-follow").checked = false;
}

function subOrder(a, b) {
  return ((a?.https_ms ?? Infinity) - (b?.https_ms ?? Infinity)) ||
         ((a?.tcp_ms ?? Infinity) - (b?.tcp_ms ?? Infinity)) ||
         ((a?.node || "") < (b?.node || "") ? -1 : (a?.node || "") > (b?.node || "") ? 1 : 0);
}

function clearComparison() {
  subRun = subRound = null;
  el("sub-more").hidden = true;
  el("sub-ranking").replaceChildren();
  el("sub-ranking").hidden = true;
  el("sub-cancel").hidden = true;
  el("sub-progress").textContent = "";
}

function chooseCompared(selector, role) {
  const select = el("sub-" + role);
  if (select.disabled || ![...select.options].some(o => o.value === selector)) return;
  select.value = selector;
  el("sub-password").value = "";
  el("sub-result").textContent = "Узел выбран в форме. Настройки пока не изменены.";
  el("sub-result").dataset.ok = "";
  subscriptionButtons();
  select.focus();
}

function rankCompared(rows) {
  const list = el("sub-ranking");
  list.replaceChildren(...rows.map((entry, index) => {
    const [feed, id] = entry.node.split("/");
    const node = latestSources[feed].nodes.find(n => n.id === id);
    const line = document.createElement("li"), group = document.createElement("div");
    const title = document.createElement("strong"), detail = document.createElement("span");
    title.textContent = node.name || node.host;
    detail.textContent = [node.name ? node.host : "", node.security + "/" + node.type, nodeReading(entry)].filter(Boolean).join(" · ");
    group.append(title, detail);
    line.append(group);
    if (!index && entry.status === "ok") {
      const best = document.createElement("b");
      best.textContent = "Лучший по HTTPS";
      line.className = "verified";
      group.prepend(best);
    }
    if (entry.status === "ok") {
      const actions = document.createElement("div");
      actions.className = "row";
      for (const role of ["main", "backup"]) {
        const button = document.createElement("button");
        button.type = "button";
        button.dataset.pick = role;
        button.className = index || role === "backup" ? "quiet" : "";
        button.onclick = () => chooseCompared(entry.node, role);
        actions.append(button);
      }
      line.append(actions);
    }
    return line;
  }));
  list.hidden = !rows.length;
}

async function compareNodes(more = false, applyBest = false) {
  if (subRun || occupied() || el("sub-compare").disabled || more && !subRound) return;
  if (!more) clearComparison();
  const profile = subProfile(), name = el("sub-source").value, country = el("sub-country").value;
  const source = latestSources[name], rows = more ? subRound.map(row => ({...row})) : [], state = {session:token};
  const target = el("sub-target").value;
  const follow = el("sub-follow").checked;
  const usable = row => {
    if (applyBest && follow) {
      const node = source.nodes.find(n => name + "/" + n.id === row.node);
      if (!node?.country || !["tls","reality"].includes(node.security)) return false;
    }
    return !row.assigned || row.assigned === target || target === "pair" && ["main","backup"].includes(row.assigned);
  };
  if (applyBest && (!subOne() || el("sub-best").disabled || !el("sub-password").value)) return;
  const password = applyBest ? el("sub-password").value : "";
  const snapshot = {profile, current:subTargets[profile].current, revision:source.revision};
  const active = () => subRun === state && token === state.session && profile === subProfile() &&
    el("subscriptions-panel").open && currentPage === "tunnels" && el("sub-source").value === name &&
    el("sub-target").value === target && el("sub-country").value === country &&
    subTargets[profile]?.current === snapshot.current && latestSources[name]?.revision === snapshot.revision;
  const progress = el("sub-progress");
  el("sub-result").textContent = el("sub-password").value = "";
  progress.dataset.ok = "";
  if (!more) for (const node of source.nodes) {
    if (!country || node.country === country) nodeChecks.delete(profile + "/" + name + "/" + node.id);
  }
  subRun = state;
  subscriptionButtons();
  try {
    const count = source.nodes.filter(n => !country || country === n.country).length;
    while (rows.length < count) {
      progress.textContent = "Сравниваю TCP по WAN · " + rows.length + " / " + count;
      const batch = await api("subscriptions/compare", {...snapshot, name, country, offset:rows.length});
      if (!active() || !batch) return;
      if (batch.total !== count || batch.offset !== rows.length || !batch.rows?.length) throw new Error("Обновите список подписки.");
      rows.push(...batch.rows);
    }
    const candidates = rows.filter(r => r.status === "tcp_ok" && usable(r)).sort(subOrder);
    const shortlist = candidates.slice(0, 3);
    for (const [i, row] of shortlist.entries()) {
      progress.textContent = "Проверяю HTTPS через VLESS · " + (i + 1) + " / " + shortlist.length;
      const detail = await api("subscriptions/confirm", {...snapshot, node:row.node});
      if (!active() || !detail) return;
      if (detail.node !== row.node || detail.profile !== profile) throw new Error("Обновите список подписки.");
      Object.assign(row, detail, {checked:true});
    }
    for (const row of rows) nodeChecks.set(profile + "/" + row.node, row);
    showSubscriptions(latestSources);
    const verified = rows.filter(row => row.checked && usable(row)).sort(subOrder);
    rankCompared(verified.slice(0, 3));
    const passed = verified.filter(r => r.status === "ok").length;
    const reserved = rows.filter(row => !usable(row)).length;
    const remaining = candidates.length - shortlist.length;
    subRound = remaining > 0 ? rows : null;
    el("sub-more").textContent = "Проверить ещё · " + Math.min(3, remaining);
    progress.textContent = "TCP ответили · " + rows.filter(row => row.tcp_ms != null).length + " / " + count +
      " · HTTPS " + passed + " / " + verified.length + (reserved ? " · Занято в профиле · " + reserved : "") +
      (passed ? "" : " · Нет проверенного узла.");
    progress.dataset.ok = String(passed > 0);
    if (applyBest && passed && active() && !trafficPaused()) {
      const winner = verified.find(row => row.status === "ok");
      subRun = null;
      el("sub-main").value = winner.node;
      return subscriptionRequest("assign", {...snapshot, node:winner.node, role:target, follow, password}, "");
    }
  } catch (error) {
    if (active()) { progress.dataset.ok = "false"; progress.textContent = error.message; }
  } finally {
    if (subRun === state) { subRun = null; subscriptionButtons(); }
  }
}

el("sub-compare").onclick = () => compareNodes();
el("sub-more").onclick = () => compareNodes(true);
el("sub-best").onclick = () => {
  if (el("sub-best").disabled || !subOne()) return;
  const scope = ["profile","target","source","country"].map(k => el("sub-"+k).selectedOptions[0].text);
  if (el("sub-follow").checked) scope.push("Заменять исчезнувшие узлы после проверки HTTPS через VLESS");
  if (confirm(scope.join("\n") + "\n" + "Назначить лучший проверенный узел? Соединения могут прерваться."))
    return compareNodes(false, true);
  el("sub-password").value = "";
  subscriptionButtons();
};
el("sub-cancel").onclick = () => {
  clearComparison();
  el("sub-progress").textContent = "Сравнение остановлено. Текущий запрос завершится на UDR.";
  subscriptionButtons();
};

function nodeReading(item) {
  if (!item) return "";
  const stamp = new Date(item.time * 1000).toLocaleTimeString(locale);
  const tcp = item.status === "dns_failed" ? "Нет публичного IPv4" :
    item.tcp_ms == null ? "TCP недоступен" : "TCP " + item.tcp_ms + " мс";
  const tunnel = item.status === "ok" ? "HTTPS " + item.https_ms + " мс" :
    item.status === "https_failed" ? "HTTPS через VLESS не прошёл" :
    item.status === "xray_failed" ? "Не удалось запустить Xray" :
    item.status === "unprotected" ? "только TCP, нет шифрования" : "";
  return [tcp, tunnel, stamp].filter(Boolean).join(" · ");
}
function showNodeCheck(role, selector, slot, disabled) {
  el("sub-check-"+role).disabled = disabled || !selector;
  const output = el("sub-read-"+role);
  const item = selector && nodeChecks.get(slot+"/"+selector);
  output.dataset.ok = !item || ["unprotected","tcp_ok"].includes(item.status) ? "" : String(item.status === "ok");
  output.textContent = nodeReading(item);
}
async function checkNode(role) {
  if (occupied() || el("sub-check-"+role).disabled) return;
  const profile = el("sub-profile").value, node = el("sub-"+role).value, session = token;
  const key = profile+"/"+node;
  nodeChecks.delete(key);
  clearComparison();
  sequence++; clearTimeout(timer);
  busy = el("logout").disabled = true;
  buttons();
  const result = el("sub-result");
  result.dataset.ok = "";
  result.textContent = "Проверяю узел…";
  try {
    const item = await api("subscriptions/check", {profile, node});
    if (item && token === session && item.profile === profile && item.node === node) {
      nodeChecks.set(key, item);
      result.textContent = "";
    }
  } catch (error) {
    if (token === session) {result.dataset.ok = "false"; result.textContent = error.message;}
  } finally {
    busy = el("logout").disabled = false;
    buttons();
    if (token) refresh();
  }
}
for (const role of ["main","backup"]) el("sub-check-"+role).onclick = () => checkNode(role);
function subscriptionButtons() {
  const disabled = occupied() || !!subRun, source = el("sub-source").value;
  const main = el("sub-main").value, backup = el("sub-backup").value, slot = subProfile();
  const following = slot === "primary" ? latest?.following : profileView?.profiles?.[slot]?.following;
  const channels = subRows(), one = subOne(), target = el("sub-target").value;
  const tracked = channels.filter(row => row.source);
  const allowSingle = !one && (slot === "primary" ? !latest?.backup?.host : profileView?.profiles?.[slot]?.roles?.length === 1);
  const feed = latestSources[source], country = el("sub-country").value;
  const count = feed?.nodes.filter(n => !country || n.country === country).length || 0;
  const info = el("sub-inventory");
  info.hidden = !feed;
  if (feed) {
    const route = Array.from(el("sub-path").options).find(o => o.value === feed.path);
    const attempt = feed.last_refresh;
    const refreshLabel = attempt?.state === "failed" ? "Не удалось обновить подписку. Используется сохранённый список." :
      attempt?.state === "checking" ? "Обновление начато." : "";
    info.textContent = [
      route?.text, feed.compat === "v2rayn" ? "v2rayN" : "", "Принято" + " " + feed.nodes.length,
      "пропущено" + " " + (feed.skipped || 0), "дубликатов" + " " + (feed.duplicates || 0),
      feed.updated ? new Date(feed.updated * 1000).toLocaleString(locale) : "",
      feed.refresh_on_failure ? "Проверка при отказе включена" : "",
      refreshLabel ? refreshLabel + " " + new Date(attempt.time * 1000).toLocaleString(locale) : "",
      attempt?.state === "failed" ? attempt.reason : "",
      feed.overflow ? "За пределами лимита" + " " + feed.overflow + ". " + "Автозамена приостановлена до получения полного списка." : ""
    ].filter(Boolean).join(" · ");
  } else info.textContent = "";
  el("sub-mode").textContent = tracked.length ? "Автозамена включена. " + tracked.map(row =>
    names[row.role] + " · " + row.source + (latestSources[row.source]?.nodes.some(n => n.id === row.id) ? "" :
    " · узел отсутствует в списке")).join(" / ") : following ? "Автозамена включена." : "Сейчас в профиле автозамена выключена.";
  el("sub-unfollow").disabled = disabled || !(following || tracked.length);
  for (const id of ["profile","save","list","main","country","source","single","follow","target","compat","path","recovery"]) el("sub-"+id).disabled = disabled;
  el("sub-compare").disabled = disabled || !count || !feed?.revision || !subTargets[slot]?.current;
  el("sub-best-row").hidden = !one;
  el("sub-best").disabled = !one || el("sub-compare").disabled || !el("sub-password").value || trafficPaused();
  el("sub-compare").textContent = count ? "Сравнить узлы · " + count : "Сравнить узлы";
  el("sub-cancel").hidden = !subRun;
  el("sub-more").hidden = !subRound || !!subRun;
  el("sub-more").disabled = disabled;
  el("sub-refresh").disabled = el("sub-remove").disabled = disabled || !source;
  el("sub-single-label").hidden = !allowSingle;
  if (!one && !allowSingle) el("sub-single").checked = false;
  const single = one || el("sub-single").checked;
  el("sub-main-label").textContent = one ? "Узел VLESS" : "Основной сервер";
  el("sub-check-main").textContent = one ? "Проверить узел" : "Проверить основной узел";
  el("sub-backup-label").hidden = el("sub-check-backup").parentElement.hidden = single;
  el("sub-backup").disabled = disabled || single;
  const verify = one || el("sub-verify").checked;
  el("sub-verify-label").hidden = one || !Object.keys(latestSources).length;
  el("sub-verify").disabled = disabled;
  el("sub-assign").hidden = !verify || !Object.keys(latestSources).length;
  const change = el("sub-change");
  change.hidden = !main;
  const preview = (value, role) => {
    const [feedName, id] = value.split("/");
    const next = latestSources[feedName]?.nodes.find(row => row.id === id);
    const before = channels.find(row => row.role === role);
    const current = one ? el("sub-target").selectedOptions[0].text :
      names[role] + (before ? " · " + before.host + ":" + before.port : "");
    return next ? current + " → " + next.host + ":" + next.port : "";
  };
  change.textContent = change.hidden ? "" : [preview(main, one ? target : "main"), single ? "" : preview(backup, "backup")]
    .filter(Boolean).join("\n");
  el("sub-password").disabled = disabled || !verify;
  for (const button of el("sub-ranking").querySelectorAll("[data-pick]")) {
    const second = button.dataset.pick === "backup";
    button.disabled = disabled;
    button.hidden = second && single;
    button.textContent = second ? "В резерв" : one || single ? "Выбрать" : "В основной";
  }
  showNodeCheck("main", main, slot, disabled);
  showNodeCheck("backup", single ? "" : backup, slot, disabled);
  el("sub-apply").textContent = !one ? "Применить к профилю" : target === "append" ? "Добавить резерв" : "Заменить узел";
  el("sub-apply").disabled = disabled || !main || (!single && (!backup || main === backup)) ||
    (verify && (!el("sub-password").value || !subTargets[slot]?.current));
}

function showSubscriptions(sources) {
  latestSources = sources;
  const country = el("sub-country"), selectedCountry = country.value;
  const countries = [...new Set(Object.values(sources).flatMap(feed => feed.nodes.map(row => row.country))
    .filter(code => /^[A-Z]{2}$/.test(code)))].sort();
  country.replaceChildren(new Option("Все страны", ""),
    ...countries.map(code => new Option(countryName(code), code)));
  if (countries.includes(selectedCountry)) country.value = selectedCountry;
  const source=el("sub-source");
  const previous=source.value;
  source.replaceChildren(new Option("Выберите подписку",""));
  for(const [name, feed] of Object.entries(sources)){
    source.add(new Option(name+" · "+feed.nodes.length+" узлов",name));
  }
  if (Object.hasOwn(sources, previous)) source.value = previous;
  else if (Object.keys(sources).length === 1) source.selectedIndex = 1;
  const measurements = (name, row) => nodeChecks.get(subProfile() + "/" + name + "/" + row.id);
  for(const role of ["main","backup"]){
    const select=el("sub-"+role), selected=select.value;
    select.replaceChildren(new Option("Выберите узел",""));
    for(const [name, feed] of Object.entries(sources)){
      const group=document.createElement("optgroup");
      group.label=name;
      const ordered = [...feed.nodes].sort((a,b) => subOrder(measurements(name,a), measurements(name,b)));
      for (const row of ordered) {
        const value = name + "/" + row.id;
        const filtered = country.value && row.country !== country.value;
        if (filtered && selected !== value) continue;
        const status = measurements(name, row);
        const timing = status?.https_ms ? "HTTPS " + status.https_ms + " мс" : status?.status === "https_failed" ?
          "Ошибка HTTPS" : status?.status === "xray_failed" ? "Ошибка Xray" : status?.tcp_ms ? "TCP " + status.tcp_ms + " мс" : status ? "нет ответа" : "";
        group.append(new Option([filtered ? "Выбран ранее" : "", timing, row.name, row.host + ":" + row.port,
          row.security + "/" + row.type].filter(Boolean).join(" · "), value));
      }
      if (group.children.length) select.append(group);
    }
    if([...select.options].some(option=>option.value===selected))select.value=selected;
  }
}

async function subscriptionRequest(action, data, message) {
  if (occupied() || subRun) return;
  const preferred = el("sub-target").value, session = token;
  el("sub-password").value = "";
  clearComparison();
  sequence++;clearTimeout(timer);busy=el("logout").disabled=true;buttons();
  const result=el("sub-result");
  result.dataset.ok="";result.textContent="Загрузка…";
  try{
    const saved = action ? await api("subscriptions/"+action,data) : {};
    if (!saved) return;
    const current=await api("subscriptions");
    if(!current)return;
    nodeChecks.clear();
    subTargets = current.targets || {};
    el("sub-add").open = Object.keys(current.sources).length === 0;
    showSubscriptions(current.sources);
    if (action === "set" && Object.hasOwn(current.sources,data.name)) el("sub-source").value = data.name;
    if (["apply","pair","assign","unfollow"].includes(action) || !profileView) await loadProfiles();
    if (!session || token !== session) return;
    subOptions(saved.role || preferred);
    if (action === "pair") message = (saved.updated ? "Выбранные узлы сохранены." : "Профиль уже настроен.") + " " +
      Object.entries(saved.https_ms).map(([role, ms]) => names[role] + " · HTTPS " + ms + " мс").join(" / ");
    if (action === "assign") message = names[saved.role] + " · HTTPS " + saved.https_ms + " мс · " +
      (saved.updated ? "Узел сохранён." : "Узел уже выбран.");
    result.dataset.ok="true";
    result.textContent=Object.keys(current.sources).length?message:"Подписок пока нет.";
  }catch(e){result.dataset.ok="false";result.textContent=e.message;}
  finally{busy=el("logout").disabled=false;buttons();if(token)refresh();}
}

el("sub-add").ontoggle = () => {
  if (!el("sub-add").open) {
    el("sub-url").value = "";
    el("sub-compat").checked = el("sub-recovery").checked = false;
    el("sub-path").value = "auto";
  }
};
el("sub-create").onsubmit=event=>{
  event.preventDefault();
  if(el("sub-save").disabled)return;
  const input=el("sub-url"), url=input.value.trim();
  input.value="";
  subscriptionRequest("set",{name:el("sub-name").value,url,path:el("sub-path").value,
    ...(el("sub-compat").checked ? {compat:"v2rayn"} : {}),
    ...(el("sub-recovery").checked ? {refresh_on_failure:true} : {})},"Подписка сохранена.");
};
el("subscriptions-panel").ontoggle = () => {
  if (el("subscriptions-panel").open) subscriptionRequest("", null, "");
  else {
    clearComparison();
    el("sub-password").value = "";
    el("sub-url").value = "";
    subscriptionButtons();
  }
};
el("sub-profile").onchange = () => {
  clearComparison();
  const slot = subProfile();
  subOptions();
  el("sub-single").checked = slot === "primary" ? Boolean(latest?.single) : profileView?.profiles?.[slot]?.roles?.length === 1;
  showSubscriptions(latestSources);
  el("sub-result").textContent = "";
  subscriptionButtons();
};
el("sub-country").onchange = el("sub-source").onchange = () => {
  clearComparison();
  el("sub-password").value = "";
  showSubscriptions(latestSources);
  subscriptionButtons();
};
el("sub-unfollow").onclick = () => subscriptionRequest("unfollow", {profile:subProfile()}, "Автозамена отключена.");
el("sub-target").onchange = () => {
  clearComparison();
  el("sub-follow").checked = false;
  el("sub-password").value = "";
  el("sub-result").textContent = "";
  subscriptionButtons();
};
el("sub-password").oninput = subscriptionButtons;
el("sub-verify").onchange = el("sub-single").onchange = el("sub-main").onchange = el("sub-backup").onchange = () => {
  el("sub-password").value = "";
  subscriptionButtons();
};
el("sub-list").onclick=()=>subscriptionRequest("",null,"Списки загружены.");
el("sub-refresh").onclick=()=>subscriptionRequest("refresh",{name:el("sub-source").value},"Подписка обновлена.");
el("sub-remove").onclick=()=>{
  if(!el("sub-remove").disabled&&confirm("Удалить подписку из списка?")){
    subscriptionRequest("remove",{name:el("sub-source").value},"Подписка удалена.");
  }
};
el("sub-apply").onclick=()=>{
  const slot = el("sub-profile");
  if (el("sub-apply").disabled) return;
  const main = el("sub-main").value, single = el("sub-single").checked;
  const backup = single ? "" : el("sub-backup").value, follow = el("sub-follow").checked;
  if (subOne() || el("sub-verify").checked) {
    if (!confirm(slot.selectedOptions[0].text + "\n" + el("sub-change").textContent + "\n" +
        "Проверить и применить? Соединения могут прерваться.")) {
      el("sub-password").value = "";
      subscriptionButtons();
      return;
    }
    const fields = {profile:slot.value, current:subTargets[slot.value].current, follow, password:el("sub-password").value};
    const revision = node => latestSources[node.split("/")[0]].revision;
    if (subOne()) return subscriptionRequest("assign", {...fields, node:main, role:el("sub-target").value,
      revision:revision(main)}, "");
    return subscriptionRequest("pair", {...fields, main, backup, single,
      revisions:[main,backup].filter(Boolean).map(revision)}, "");
  }
  if(confirm("Применить выбранные серверы к профилю «" + slot.selectedOptions[0].text +
      "» без проверки HTTPS? Соединения могут прерваться.")){
    subscriptionRequest("apply",{main, backup, ...(single ? {single:true} : {}),
      profile:slot.value, follow},"Выбранные узлы сохранены.");
  }
};

function connectionHint() {
  const single = el("single-mode").checked;
  el("hint").textContent = latest?.single && single
    ? "Настроен один сервер. Для добавления резерва снимите флажок и заполните второе поле."
    : single ? "Выберите сохранённый туннель, ссылку VLESS, настройку VPS по SSH или Nexus через QUIC и HTTP/3."
    : !latest?.backup?.host
    ? "Для каждого канала можно выбрать любой сохранённый туннель. Для независимого резерва используйте разные IPv4."
    : latest.same_ip ? "Каналы используют один IPv4. При замене ссылки подтвердите этот режим заново или укажите разные IPv4."
    : "Если меняете один сервер, оставьте поле ссылки второго сервера пустым.";
}

function display(data) {
  if (el("link-dialog").open && (token !== data.csrf || data.role !== "admin")) linkEditor.close();
  if (token !== data.csrf || data.role !== "admin" || latest?.traffic_mode?.phase !== data.traffic_mode?.phase) {
    closeDirect();
    trafficError("");
  }
  token = data.csrf;
  el("dashboard").hidden = el("logout").hidden = false;
  const version = typeof data.panel_version === "string" ? data.panel_version : "";
  el("brand-version").textContent = version;
  el("brand-version").hidden = !version;
  el("login").hidden = true;
  const current = data.running && roleByDevice(data.active, data);
  syncStandbys(data);
  const limited = Boolean(data.role && data.role !== "admin");
  el("dashboard").toggleAttribute("data-limited", limited);
  el("reboot-overview").hidden = el("reboot-report").hidden = data.role !== "admin";
  el("limited-profiles").hidden = !limited;
  el("operator-controls").hidden = data.role !== "operator";
  const setup = limited ? !data.rail : !assignedTunnels(data);
  if (Boolean(data.single) !== Boolean(latest?.single) || data.backup.host) {
    el("single-mode").checked = Boolean(data.single);
    if (el("sub-profile").value === "primary") el("sub-single").checked = Boolean(data.single);
    if (data.single) { tuningDirty.delete("preferred"); tuningDirty.delete("mtu_backup"); }
  }
  el("single-mode-label").hidden = limited || Boolean(data.backup.host);
  el("channels").hidden = setup;
  const grouped = !limited && !setup && !trafficPaused() && data.connection_group;
  el("connection-override").hidden = !grouped;
  el("connection-link").textContent = grouped || "";
  el("profiles-panel").hidden = setup;
  el("chain-panel").hidden = el("history-panel").hidden = setup;
  el("display-panel").hidden = setup || limited;
  if (setup || limited) resetDisplay();
  latest = data;
  paintNames(data.display || {});
  showTuning(data, setup); showMetrics(data); el("tools").hidden = setup;
  showDNS(data);
  showRouting(data);
  el("quality-panel").hidden = limited || setup || trafficPaused();
  if (el("quality-panel").hidden) clearQuality();
  pageMenu(limited, setup);
  if (currentPage === "tunnels") window.UDRTunnels?.updateLive(data);
  el("form-title").textContent = setup ? "Подключить серверы" : "Изменить серверы";
  connectionHint();
  el("active").textContent = setup ? "Нужна настройка" : data.emergency_wan ? "WAN без туннеля" : current ? channelName("primary",current) : (data.running ? "Нет канала" : "Служба остановлена");
  el("active").dataset.ok = setup ? "" : Boolean(current && data[current]?.ok && !data.emergency_wan);
  el("rail").textContent = data.rail ? readableProfile("primary",data.rail) : "—";
  showProtection(el("primary-guard"), data);
  el("wan").textContent = data.wan || "—";
  el("recover").textContent = data.temporary_priority ? "Ручной выбор" : data.recover == null ? "—" : data.recover === 0 ? "Сразу" : "Через " + data.recover + " с";
  showTrafficMode();
  for (const [key, card] of Object.entries(channels)) {
    const item = data[key];
    card.hidden = Boolean(data.single && key === "backup");
    if (sources[key]) sources[key].link.required = !item.host;
    const ok = data.running ? item.ok : null;
    card.classList.toggle("active", current === key);
    const state = card.querySelector(".state");
    const starting = data.running && !ok && startupLabel(item.quality);
    state.dataset.ok = starting ? "" : ok;
    state.textContent = starting || (ok == null ? "Нет данных" : ok ? "Доступен" : "Недоступен");
    card.querySelector(".address").textContent = limited ? "Адрес скрыт" : item.host ? item.host + ":" + item.port : "Не настроен";
    card.querySelector(".transport").textContent = [item.type, item.security].filter(Boolean).join(" · ").toUpperCase();
    const timing = card.querySelector(".ms");
    timing.textContent = ok && item.ms != null ? item.ms + " мс" : "—";
    timing.title = limited ? "" : "Открыть диагностику канала";
    timing.setAttribute("aria-label", names[key] + " · " + timing.textContent +
      (limited ? "" : " · " + timing.title));
    timing.onclick = () => openChannelTest("primary", key);
    card.querySelector(".probe-details").textContent = probeSummary(item.quality);
    dayButton(card, key);
    card.querySelector(".activate").dataset.activate = key;
    const mtu = card.querySelector(".mtu-details");
    mtu.textContent = "MTU: " + (item.mtu ?? "—") + " · интерфейс: " + (item.mtu_actual ?? "—");
    mtu.dataset.ok = item.mtu_actual == null ? "" : item.mtu_actual === item.mtu;
  }
  const roles = primaryChoices(data);
  const reserved = primaryRoles(data).filter(role => !roles.includes(role));
  el("reserved-channels").hidden = !reserved.length;
  el("reserved-channels").textContent = reserved.length
    ? "Только для дополнительных маршрутов" + " · " + reserved.map(role => channelName("primary", role)).join(", ") : "";
  showChoice("primary", el("channels"), el("primary-choice"), {
    enabled:!setup, roles, rail:data.rail, active:current, active_ok:current && data[current]?.ok,
    kill_switch:data.kill_switch, emergency_wan:data.emergency_wan, temporary_priority:data.temporary_priority,
    latency_ms:Object.fromEntries(roles.map(key => [key, data.running && data[key].ok ? data[key].ms : null]))
  });
  el("timestamp").textContent = "Обновлено " + new Date().toLocaleTimeString(locale);
}

function displayJob(job) {
  const started = job.running && !running;
  const finished = running && !job.running;
  const changed = !previousJob || previousJob.ok !== job.ok || previousJob.message !== job.message;
  previousJob = job;
  running = job.running;
  if (started) clearSecrets();
  if (job.maintenance) {
    el("fleet-job").textContent = job.message || "";
    el("fleet-job").dataset.ok = job.ok;
    el("fleet-fields").disabled = running || fleetBusy;
    if (finished && el("fleet-panel").open) requestFleet();
    return;
  }
  if (finished && job.ok) {
    resetEditors();
    if (el("fleet-panel").open) requestFleet();
  }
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
    if (state.role && state.role !== "admin") await showLimited(state, n);
    if (n !== sequence) return;
    overviewSeen = Date.now();
    displayJob(job);
    showTool(tool);
    trafficPath();
    if (currentPage === "overview" && !el("quality-panel").hidden) loadQuality();
    buttons();
  } catch (_) {
    if (n !== sequence) return;
    clearPath();
    overviewSeen = 0;
    quickButtons();
    closeDirect();
    trafficButtons();
    message("Нет связи с панелью. Данные могут быть устаревшими.");
  }
  const switching = ["pausing","resuming"].includes(latest?.traffic_mode?.phase);
  if (n === sequence) timer = setTimeout(refresh, switching ? 1000 : running || toolRunning ? 2000 : 5000);
}

function trafficPaused() {
  return ["pausing", "direct", "resuming", "expired"].includes(latest?.traffic_mode?.phase);
}
function showTrafficMode() {
  const mode = latest.traffic_mode, phase = mode?.phase;
  const paused = trafficPaused();
  const admin = latest.role === "admin";
  el("router-actions").hidden = !admin;
  el("direct-open").hidden = !admin || paused;
  if (el("direct-open").hidden) closeDirect();
  if (!admin && el("reboot-dialog").open) el("reboot-dialog").close();
  if (el("reboot-dialog").open && !rebootBusy) rebootState();
  el("dashboard").toggleAttribute("data-paused", paused);
  el("traffic-banner").hidden = !phase;
  el("vpn-resume").hidden = latest.role !== "admin" || !["direct", "expired", "pausing"].includes(phase);
  if (!phase) return;
  const messages = {
    pausing:["Останавливаем VPN…", "Проверяем профили UniFi и готовим прямой выход. Дождитесь подтверждения."],
    direct:["Весь трафик профилей идёт напрямую", "Туннели остановлены. Kill Switch и защита DNS приостановлены до включения VPN или перезапуска контроллера."],
    resuming:["Включаем VPN…", "Восстанавливаем защиту и проверяем каналы. Дождитесь статуса активного канала."],
    expired:["Прямой выход не подтверждён", "Срок действия временных правил истёк. Проверьте состояние контроллера."],
    failed:["Прямой выход прерван", "Проверьте активный канал, защиту и журнал событий."]
  };
  const [title, note] = messages[phase];
  el("traffic-title").textContent = title;
  el("traffic-note").textContent = note;
  el("traffic-pending").hidden = !mode.cloud_pending;
  if (paused) {
    el("active").textContent = phase === "direct" ? "Напрямую · WAN" : title;
    el("active").dataset.ok = "";
    el("primary-guard").textContent = phase === "direct" ? "Kill Switch · пауза" : "—";
    el("primary-guard").dataset.ok = "";
    el("recover").textContent = "После включения VPN";
  }
}
function trafficButtons() {
  const stale = !overviewSeen || Date.now() - overviewSeen > 25000;
  el("direct-open").disabled = el("direct-submit").disabled = occupied() || stale;
  el("vpn-resume").disabled = Boolean(trafficRequest);
  el("reboot-resume").disabled = Boolean(trafficRequest) || el("vpn-resume").hidden;
  el("direct-cancel").disabled = Boolean(trafficRequest);
}
function trafficError(text) {
  el("traffic-error").textContent = text;
  el("traffic-error").hidden = !text;
  if (text) el("traffic-error").scrollIntoView({block:"nearest"});
}
function closeDirect() {
  directPlan = null;
  el("direct-dialog").close();
  for (const id of ["direct-result","direct-rails","direct-wan","direct-disabled-rails"]) el(id).textContent = "";
  el("direct-password").value = "";
}
async function changeTraffic(action) {
  const dialog = el("direct-dialog");
  if (!token || latest?.role !== "admin" || trafficRequest) return;
  const approve = action === "direct", resume = action === "vpn";
  if (resume ? el("vpn-resume").hidden : el("direct-open").hidden || occupied()) return;
  if (approve && (!dialog.open || !directPlan)) return;
  const request = trafficRequest = {session:token};
  const current = () => trafficRequest === request && token === request.session && latest?.role === "admin";
  trafficError("");
  el("direct-result").textContent = "";
  buttons();
  try {
    const plan = approve ? directPlan : await api("traffic-mode");
    if (!plan || !current()) return;
    if (resume) {
      if (el("vpn-resume").hidden || !["direct","pausing"].includes(plan.mode)) return;
      await api("traffic-mode", {mode:"vpn", expected:plan.expected});
    } else if (approve) {
      const password = el("direct-password").value;
      el("direct-password").value = "";
      await api("traffic-mode", {mode:"direct", expected:plan.expected, confirm_direct:true, password});
      if (current()) closeDirect();
    } else if (plan.mode === "vpn" && !el("direct-open").hidden && overviewSeen) {
      directPlan = plan;
      el("direct-rails").textContent = plan.rails.join(", ");
      el("direct-wan").textContent = plan.wan;
      el("direct-unassigned").hidden = assignedTunnels(latest);
      el("direct-disabled").hidden = !plan.disabled.length;
      el("direct-disabled-rails").textContent = plan.disabled.join(", ");
      dialog.showModal();
      el("direct-password").focus();
    }
  } catch (e) {
    if (!current()) return;
    if (dialog.open && e.status === 403) {
      el("direct-result").textContent = e.message;
      el("direct-password").focus();
    } else {
      closeDirect();
      trafficError(e.status ? e.message : "Не удалось подтвердить переключение. Проверьте режим трафика.");
    }
  } finally {
    if (trafficRequest === request) {
      if (current() && !dialog.open) await refresh();
      if (trafficRequest === request) { trafficRequest = null; buttons(); }
    }
  }
}
el("direct-open").onclick = () => changeTraffic("preview");
el("direct-cancel").onclick = closeDirect;
el("direct-dialog").oncancel = event => {
  event.preventDefault();
  if (!trafficRequest) closeDirect();
};
el("direct-form").onsubmit = event => {
  event.preventDefault();
  changeTraffic("direct");
};
el("vpn-resume").onclick = () => changeTraffic("vpn");

let rebootBusy = false;
function rebootState() {
  const paused = trafficPaused();
  el("reboot-paused").hidden = !paused;
  el("reboot-confirm").hidden = el("reboot-submit").hidden = paused;
  el("reboot-password").disabled = paused;
  if (paused) el("reboot-password").value = "";
}
el("reboot-resume").onclick = () => {
  if (el("vpn-resume").hidden || !trafficPaused()) return;
  el("reboot-dialog").close();
  changeTraffic("vpn");
};
for (const id of ["reboot-overview", "reboot-report"]) el(id).onclick = () => {
  if (rebootBusy || !token || latest?.role !== "admin" || el(id).hidden) return;
  rebootState();
  el("reboot-result").textContent = "";
  el("reboot-dialog").showModal();
};
el("reboot-cancel").onclick = () => el("reboot-dialog").close();
el("reboot-dialog").onclose = () => { el("reboot-password").value = ""; };
el("reboot-dialog").oncancel = event => { if (rebootBusy) event.preventDefault(); };
async function waitForRouter() {
  signedOut();
  el("login").hidden = true;
  message("");
  const progress = el("reboot-progress"), start = Date.now();
  progress.hidden = false;
  progress.textContent = "UDR перезагружается. Ожидаю восстановления связи…";
  while (Date.now() - start < 300000) {
    await new Promise(resolve => setTimeout(resolve, 4000));
    const signal = new AbortController();
    const timeout = setTimeout(() => signal.abort(), 5000);
    try {
      const status = await fetch("/api/status", {cache:"no-store", mode:"same-origin", signal:signal.signal});
      if (status.status === 401) { location.reload(); return; }
      if (status.ok && Date.now() - start > 120000) break;
    } catch (_) {
      // The panel is unavailable while UniFi OS is starting.
    } finally { clearTimeout(timeout); }
  }
  progress.hidden = true;
  el("login").hidden = false;
  message("Перезагрузка не подтверждена. Проверьте UDR и обновите страницу.");
}
el("reboot-form").onsubmit = async event => {
  event.preventDefault();
  if (rebootBusy || !token || latest?.role !== "admin" || trafficPaused() || !el("reboot-dialog").open) return;
  rebootBusy = el("reboot-submit").disabled = el("reboot-cancel").disabled = true;
  const password = el("reboot-password").value;
  el("reboot-password").value = "";
  el("reboot-result").textContent = "Проверяю состояние UDR…";
  try {
    const response = await api("router/reboot", {password, confirm:true});
    if (response) await waitForRouter();
  } catch (error) {
    el("reboot-result").textContent = error.status ? error.message :
      "Нет ответа. Проверьте состояние UDR перед повтором.";
  } finally { rebootBusy = el("reboot-submit").disabled = el("reboot-cancel").disabled = false; }
};

let accessBusy = false, touchTime = 0, operatorEntries = {};
let notificationState, notificationBusy = false;
const notificationNames = {telegram:"Telegram",ntfy:"ntfy",webhook:"Вебхук"};
function clearNotifications() {
  for (const id of ["token", "chat", "url", "header", "value", "confirm","lan","spki"]) el("notify-" + id).value = "";
  el("notify-http").checked = false;
  deliveryMode();
  el("bot-viewers").value = el("bot-admins").value = el("notify-recipients").value = "";
}
let fleetView = null, fleetGeneration = 0, fleetPin = null, fleetBusy = false;
let protectionPlan = null, keyPlan = null, serverReleasePlan = null, keyOnlyPlan = null;
const keyOnlyWarning = "Вход по паролю и интерактивная аутентификация отключатся для всех пользователей VPS. Не закрывайте консоль провайдера. Без подтверждения нового соединения по ключу UDR таймер отменит пробный режим через 3 минуты.";
const keyWarning = "Ключ UDR будет добавлен в authorized_keys выбранного пользователя. Подтвердите адрес, отпечаток и открытый ключ. Для установки нужны пароль SSH и повторный ввод пароля панели.";
const protectionWarning = "Только для своего VPS. Возможны установка пакетов и запуск служб, автоматические обновления по действующим правилам APT и временная блокировка попыток входа по SSH. Подготовьте доступ к консоли провайдера. Настройки sshd и UFW не меняются.";
function clearFleetSecrets() {
  protectionPlan = null;
  keyPlan = null;
  serverReleasePlan = null;
  keyOnlyPlan = null;
  el("fleet-console").checked = false;
  el("fleet-console-box").hidden = true;
  el("fleet-protect").hidden = el("fleet-protect").disabled = true;
  el("fleet-confirm").checked = false;
  el("fleet-login").value = el("fleet-password").value = "";
}
function fleetStatus(text, ok) {
  const box = el("fleet-result");
  box.textContent = text;
  if (ok == null) delete box.dataset.ok; else box.dataset.ok = ok;
}
function clearFleetPin() {
  fleetPin = null;
  el("fleet-pin").textContent = "";
  el("fleet-trust").checked = false;
  el("fleet-trust").disabled = true;
}
function clearServerBuild() {
  el("fleet-built").open = false;
  for (const id of ["fleet-built-version","fleet-built-arch","fleet-built-sha"]) el(id).value = "";
}
function serverBuild() {
  const arch = el("fleet-built-arch").value, version = el("fleet-built-version").value.trim();
  const sha256 = el("fleet-built-sha").value.trim().toLowerCase();
  if (!arch && !version && !sha256) return {};
  return arch && /^[1-9]\d{0,3}(?:\.(?:0|[1-9]\d{0,2})){2}$/.test(version) && /^[a-f0-9]{64}$/.test(sha256)
    ? {version,arch,sha256} : null;
}
function resetFleet() {
  clearServerBuild();
  fleetGeneration++; fleetView = null; fleetBusy = false;
  el("fleet-panel").open = false;
  el("fleet-fields").disabled = true;
  el("fleet-action").value = "audit";
  el("fleet-pending").textContent = el("fleet-job").textContent = "";
  el("fleet-pending").hidden = el("fleet-maintenance").hidden = true;
  el("fleet-user").value = "root"; el("fleet-port").value = "22";
  el("fleet-id").replaceChildren(); el("fleet-channel").replaceChildren();
  el("fleet-path").replaceChildren();
  delete el("fleet-path").dataset.current;
  el("fleet-version").value = "";
  el("fleet-verify").checked = false;
  el("fleet-summary").textContent = el("fleet-name").value = "";
  clearFleetSecrets(); clearFleetPin(); fleetStatus("");
}
const fleetTitle = row => (row.profile === "primary" ? "Основной профиль" : "Профиль " + row.profile) + " · " + names[row.role];
const maintenanceWarnings = {
  rotate:"Новые UUID, short ID и ключи REALITY заменят прежние данные во всех привязанных профилях. Ссылки вне этого UDR перестанут работать. Разрешение аварийного WAN после смены ссылок сбрасывается.",
  update:"Сервер будет переведён на закреплённый Xray 26.11.9. Проверка и обновление поддерживают управляемые установки 26.10.31.",
  recover:"UDR проверит, какие данные закреплены на сервере, отменит незавершённый пробный запуск и согласует локальные профили."
};
function fleetSelect() {
  const action = el("fleet-action").value, registering = action === "register";
  const row = fleetView?.servers.find(s => s.id === el("fleet-id").value);
  const channel = fleetView?.channels[el("fleet-channel").selectedIndex];
  const key = action === "key";
  el("fleet-register").hidden = !registering;
  el("fleet-id-box").hidden = registering || key;
  el("fleet-name-box").hidden = !registering && action !== "rename";
  const maintenance = Object.hasOwn(maintenanceWarnings, action);
  const pending = fleetView?.pending;
  const previewKey = action === "key-preview";
  const versionCheck = action === "versions";
  const versionApply = versionCheck && row && serverReleasePlan?.id === row.id && !pending;
  el("fleet-version-box").hidden = !versionCheck;
  el("fleet-verify-box").hidden = !versionCheck;
  const routing = action === "route";
  el("fleet-path-box").hidden = !routing && !registering;
  const currentPath = (routing && row?.via) || "system";
  const pathKey = JSON.stringify([action,row?.id,currentPath,fleetView?.paths]);
  if (el("fleet-path").dataset.current !== pathKey) {
    const choices = [new Option(registering ? "Сохранённый маршрут или системный" : "Системный маршрут", "system")];
    for (const item of fleetView?.paths || []) choices.push(new Option(fleetTitle(item), item.value));
    if (!choices.some(option => option.value === currentPath)) choices.push(new Option(currentPath, currentPath));
    el("fleet-path").replaceChildren(...choices);
    el("fleet-path").value = currentPath;
    el("fleet-path").dataset.current = pathKey;
  }
  const canInstall = previewKey && row && keyPlan?.id === row.id && !pending;
  el("fleet-login-box").hidden = !registering && action !== "audit" && !maintenance && !canInstall && !versionCheck;
  el("fleet-pending").hidden = !pending;
  el("fleet-pending").textContent = pending ? "Незавершённая операция на " + pending.id + ". Выберите этот сервер и завершите восстановление." : "";
  const checking = action === "protect-check";
  const canProtect = checking && row && protectionPlan?.id === row.id && !pending;
  const sshCheck = action === "key-only-check";
  const sshApply = sshCheck && row && keyOnlyPlan?.id === row.id && !pending;
  el("fleet-console-box").hidden = !sshApply;
  el("fleet-maintenance").hidden = !maintenance && !canProtect && !canInstall && !versionApply && !sshApply;
  el("fleet-protect").hidden = !canProtect;
  el("fleet-protect").disabled = !canProtect || running || !el("fleet-password").value || !el("fleet-confirm").checked;
  el("fleet-warning").textContent = versionApply ? "Сверьте SHA-256 архива с выпуском XTLS. Установка начнёт пробный запуск. При единственном канале возможен перерыв связи." :
    sshApply ? keyOnlyWarning : canInstall ? keyWarning : canProtect ? protectionWarning : maintenance ? maintenanceWarnings[action] +
    (action === "recover" ? "" : " Сначала UDR проверит резерв. При единственном канале доступ прервётся на время проверки.") : "";
  el("fleet-execute").textContent = versionApply ? "Установить Xray " + serverReleasePlan.release.version :
    sshApply ? "Разрешить только ключи SSH" : canInstall ? "Добавить ключ и проверить вход" : el("fleet-action").selectedOptions[0].textContent;
  el("fleet-scan").disabled = !channel;
  el("fleet-execute").disabled = running || !el("fleet-password").value ||
    (maintenance && (!el("fleet-confirm").checked ||
      (action === "recover" ? (!pending || pending.id !== row?.id) : Boolean(pending) || !row?.bindings.length))) ||
    (routing && (pending || !row?.route_revision || currentPath === el("fleet-path").value)) ||
    ((checking || previewKey || versionCheck || sshCheck) && (pending || !row?.bindings.length)) ||
    (sshApply && (!el("fleet-confirm").checked || !el("fleet-console").checked)) ||
    (versionApply && !el("fleet-confirm").checked) ||
    (canInstall && (!el("fleet-login").value || !el("fleet-confirm").checked)) ||
    (Boolean(pending) && ["register","forget"].includes(action)) ||
    (registering ? !channel || !fleetPin || !el("fleet-trust").checked || !serverBuild() : !key && !row);
  el("fleet-summary").textContent = key ?
    "Если ключа нет, UDR создаст Ed25519. На вашем VPS ничего не изменится. Для входа по ключу добавьте открытую часть нужному пользователю VPS." :
    registering ? (channel ? "Выберите собственный сервер из мастера. Для подключения будет выполнена проверка по SSH." :
      "Нет каналов VLESS TCP REALITY с Vision и закреплённым IPv4.") :
    !row ? "В реестре пока нет серверов. Установите свой VPS или подключите ранее настроенный." :
    [row.user + "@" + row.ip + ":" + row.ssh_port, row.fingerprint, "SSH · " + (row.via || "Системный маршрут"),
      row.bindings.map(fleetTitle).join(", ") || "Нет привязанных каналов"].join(" · ") +
    (checking || sshCheck && !sshApply ? " · " + "Проверка без изменений. Нужен вход по ключу UDR. Пароль SSH не используется." :
      previewKey && !canInstall ? " · " + "Будет показан или создан открытый ключ UDR. Запись на VPS потребует отдельного подтверждения." : "");
}
function renderFleet(data, selected = "") {
  fleetView = data;
  el("fleet-id").replaceChildren(...data.servers.map(row =>
    new Option((row.name || row.id) + " · " + row.ip + ":" + row.port, row.id)));
  if (data.servers.some(s => s.id === selected)) el("fleet-id").value = selected;
  el("fleet-channel").replaceChildren(...data.channels.map((row, i) =>
    new Option(fleetTitle(row) + " · " + row.ip + ":" + row.port, String(i))));
  const server = data.servers.find(s => s.id === el("fleet-id").value);
  el("fleet-name").value = el("fleet-action").value === "rename" ? server?.name || "" : "";
  clearFleetPin();
  fleetSelect();
}
function fleetReport(data) {
  const state = value => value ? "да" : "нет";
  const options = [["active","Служба активна"],["enabled","Автозапуск"],["unit","Файл службы совпадает"],
    ["config","Конфигурация проверена"],["listening","TCP-порт доступен локально"],["bbr","BBR в настройках"],
    ["logs","Журнал Xray"],["auto_updates","Таймер APT"],["fail2ban","Служба Fail2ban"]];
  return ["Xray " + data.version + " · свободно " + data.free_mib + " МиБ",
    ...options.map(([k,label]) => label + " · " + state(data[k])),
    ...data.bindings.map(row => fleetTitle(row) + " · " + (row.matches ? "данные VLESS совпадают" : "проверьте данные VLESS"))].join("\n");
}
function protectionReport(data) {
  const yes = ok => ok ? "да" : "нет";
  return ["Вход по ключу UDR подтверждён.",
    "Основные пакеты к установке с зависимостями · " + (data.missing.join(", ") || "нет"),
    "Fail2ban · " + yes(data.fail2ban) + " · " + "Фильтр sshd · " + yes(data.sshd),
    data.sshd && !data.managed_jail ? "Действующий фильтр сохранится. Проверьте охват порта SSH на VPS." :
      "Порт SSH для Fail2ban · " + data.ssh_port,
    "Автообновления APT · " + yes(data.periodic) + " · " + "Таймеры · " + yes(data.timers),
    data.ok ? "Изменения не нужны." : "Для применения снова введите пароль панели и подтвердите действие."].join("\n");
}
async function requestFleet(action = "") {
  if (fleetBusy || !el("fleet-panel").open || !token) return;
  const gen = ++fleetGeneration, selected = el("fleet-id").value;
  const payload = {operation:action, password:el("fleet-password").value};
  if (action === "versions" && el("fleet-version").value.trim()) payload.version = el("fleet-version").value.trim();
  if (action === "versions" && el("fleet-verify").checked) payload.verify = true;
  if (action === "update" && el("fleet-action").value === "versions") {
    if (serverReleasePlan?.id !== selected || !el("fleet-confirm").checked || running) return;
    const release = serverReleasePlan.release;
    if (!confirm(["Установить проверенный выпуск Xray на VPS?",el("fleet-summary").textContent,
        release.current + " → " + release.version,release.file,release.sha256].join("\n"))) {
      clearFleetSecrets();
      fleetStatus("");
      fleetSelect();
      return;
    }
    Object.assign(payload, {version:release.version, sha256:release.sha256});
  }
  const via = el("fleet-path").value;
  if (action === "route") {
    const row = fleetView?.servers.find(s => s.id === selected);
    if (!row?.route_revision) return;
    if (!confirm(["Изменить маршрут для всех записей этого адреса и порта SSH?",
      el("fleet-summary").textContent, el("fleet-path").selectedOptions[0].textContent,
      via === "system" ? "Системный маршрут может использовать прямой WAN." :
        "При отказе выбранного канала SSH останется недоступным до восстановления или смены маршрута."].join("\n"))) {
      clearFleetSecrets();
      fleetSelect();
      return;
    }
    Object.assign(payload, {id:selected, via, confirm:true, expected:row.route_revision});
  }
  if (action === "register" && via !== "system") payload.via = via;
  if (action === "key-only") {
    if (keyOnlyPlan?.id !== selected || el("fleet-execute").disabled ||
        !el("fleet-confirm").checked || !el("fleet-console").checked) return;
    if (!confirm([keyOnlyWarning, el("fleet-summary").textContent, "Разрешить только ключи SSH?"].join("\n"))) {
      clearFleetSecrets();
      fleetStatus("");
      fleetSelect();
      return;
    }
    Object.assign(payload, {confirm:true, console:true, expected:keyOnlyPlan.expected});
  }
  if (action === "addkey") {
    if (!keyPlan || selected !== keyPlan.id || el("fleet-execute").disabled || !el("fleet-confirm").checked) return;
    if (!confirm([keyWarning,keyPlan.target,keyPlan.fingerprint,keyPlan.public_key].join("\n"))) {
      clearFleetSecrets();
      fleetStatus("");
      fleetSelect();
      return;
    }
    Object.assign(payload, {confirm:true, expected:keyPlan.expected, ssh_password:el("fleet-login").value});
  }
  const channel = fleetView?.channels[el("fleet-channel").selectedIndex];
  const valid = () => gen === fleetGeneration && el("fleet-panel").open && token;
  if (action === "forget" && !confirm("Убрать сервер из реестра? Каналы и настройки VPS останутся без изменений.")) return;
  const maintenance = Object.hasOwn(maintenanceWarnings, action);
  if (maintenance) {
    if (!el("fleet-confirm").checked || running) return;
    Object.assign(payload, {confirm:true, ssh_password:el("fleet-login").value});
  }
  if (action === "protect") {
    if (el("fleet-protect").disabled || !protectionPlan || protectionPlan.id !== selected || !el("fleet-confirm").checked) return;
    if (!confirm(protectionWarning + "\n" + el("fleet-summary").textContent + "\n" + "Продолжить?")) {
      el("fleet-password").value = "";
      el("fleet-confirm").checked = false;
      fleetSelect();
      return;
    }
    Object.assign(payload, {confirm:true, expected:protectionPlan.expected});
  }
  if (maintenance || ["audit","forget","rename","protect-check","protect","key-preview","addkey","versions","key-only-check","key-only"].includes(action)) payload.id = selected;
  if (["register","rename"].includes(action)) payload.name = el("fleet-name").value.trim();
  if (["register","audit","versions"].includes(action)) payload.ssh_password = el("fleet-login").value;
  if (action === "register") {
    const build = serverBuild();
    if (!build || !fleetPin || !el("fleet-trust").checked || !channel || fleetPin.ip !== channel.ip) return;
    Object.assign(payload, build);
    Object.assign(payload, {ip:channel.ip, profile:channel.profile, role:channel.role, user:el("fleet-user").value.trim(),
      ssh_port:el("fleet-port").value, fingerprint:fleetPin.fingerprint});
  }
  clearFleetSecrets();
  fleetBusy = true; el("fleet-fields").disabled = true;
  fleetStatus(action ? "Проверяю…" : "Загружаю список…");
  try {
    if (action === "scan") {
      clearFleetPin();
      const info = await api("vps/scan", {host:channel.ip, ssh_port:el("fleet-port").value, ...(via === "system" ? {} : {via})});
      if (valid() && info && info.ip === channel.ip) {
        fleetPin = info; el("fleet-trust").disabled = false;
        el("fleet-pin").textContent = info.fingerprint; fleetStatus("");
      }
      return;
    }
    const result = action ? await api("vps/manage", payload) : await api("vps");
    if (!result || !valid()) return;
    if ((maintenance || action === "protect" || action === "addkey" || action === "key-only") && result.running) {
      el("fleet-job").textContent = "Проверяю состояние VPS…";
      running = true; fleetStatus(""); buttons(); refresh();
      return;
    }
    if (result.release && result.id === selected) {
      const release = result.release;
      if (release.available) serverReleasePlan = result;
      fleetStatus(["Xray · " + release.arch + " · " + release.current + " → " + release.version,
        release.file, "SHA-256 · " + release.sha256,
        ...(release.binary ? ["ELF · " + release.arch + " · SHA-256 · " + release.binary] : []),
        release.available ?
          "Для установки проверьте хеш, снова введите пароль панели и подтвердите действие." :
          "Для этой версии обновление не требуется."].join("\n"), true);
    } else if (result.ssh && result.id === selected) {
      if (!result.ssh.key_only && result.expected) keyOnlyPlan = {id:result.id, expected:result.expected};
      const state = result.ssh;
      fleetStatus(["Вход по ключу UDR подтверждён.", "PasswordAuthentication · " + (state.password ? "да" : "нет"),
        "KbdInteractiveAuthentication · " + (state.interactive ? "да" : "нет"),
        state.key_only ? "На VPS уже разрешены только ключи SSH." :
          "Для применения снова введите пароль панели и подтвердите действие."].join("\n"), true);
    } else if (result.protection && result.id === selected) {
      if (!result.protection.ok && result.expected) protectionPlan = {id:result.id, expected:result.expected};
      fleetStatus(protectionReport(result.protection), result.protection.ok);
    } else if (result.audit) {
      if (action === "register") {
        const updated = await api("vps");
        if (!updated || !valid()) return;
        el("fleet-action").value = "audit";
        clearServerBuild();
        renderFleet(updated,result.id);
      }
      fleetStatus((action === "register" ? "Сервер добавлен.\n" : "") + fleetReport(result.audit), result.audit.healthy);
    } else if (action === "key-preview" && result.id === selected && result.public_key && result.expected) {
      keyPlan = result;
      fleetStatus([result.target, result.fingerprint, result.public_key].join("\n"), true);
    } else if (result.public_key) {
      fleetStatus(result.public_key, true);
    } else {
      renderFleet(result,selected);
      fleetStatus(action === "forget" ? "Сервер убран из реестра." : action === "rename" ? "Подпись сохранена." :
        action === "route" ? "Маршрут SSH сохранён." : "", true);
    }
  } catch(e) {if (valid()) fleetStatus(e.message, false);}
  finally {
    if (valid()) {
      fleetBusy = false; el("fleet-fields").disabled = running; fleetSelect();
    }
  }
}
el("fleet-panel").ontoggle = () => {if (el("fleet-panel").open) requestFleet(); else resetFleet();};
el("fleet-reload").onclick = () => requestFleet();
el("fleet-scan").onclick = () => requestFleet("scan");
el("fleet-execute").onclick = () => {
  const action = el("fleet-action").value;
  if (serverReleasePlan && action === "versions") return requestFleet("update");
  if (keyOnlyPlan && action === "key-only-check") return requestFleet("key-only");
  requestFleet(keyPlan && action === "key-preview" ? "addkey" : action);
};
el("fleet-login").oninput = fleetSelect;
el("fleet-protect").onclick = () => requestFleet("protect");
el("fleet-password").oninput = el("fleet-trust").onchange = el("fleet-confirm").onchange = el("fleet-console").onchange = fleetSelect;
for (const id of ["fleet-id","fleet-channel","fleet-action","fleet-user","fleet-port","fleet-path","fleet-version","fleet-verify",
                  "fleet-built-version","fleet-built-arch","fleet-built-sha"]) {
  const changed = () => {
    clearFleetPin(); clearFleetSecrets(); fleetStatus("");
    if (id === "fleet-channel" || id === "fleet-action") clearServerBuild();
    if (id === "fleet-id" || id === "fleet-action") {
      el("fleet-version").value = "";
      el("fleet-verify").checked = false;
      const row = fleetView?.servers.find(s => s.id === el("fleet-id").value);
      el("fleet-name").value = el("fleet-action").value === "rename" ? row?.name || "" : "";
    }
    fleetSelect();
  };
  if (el(id).tagName === "SELECT") el(id).onchange = changed; else el(id).oninput = changed;
}

let chainView = null, chainBusy = false, chainGeneration = 0;
const chainActions = {append:"Добавить", replace:"Заменить", up:"Поднять", down:"Опустить", remove:"Удалить"};
function clearChainSecrets() {
  el("chain-link").value = el("chain-password").value = "";
}
function chainButtons() {
  const row = chainView?.profiles[el("chain-profile").value], channels = row?.channels || [];
  const selected = el("chain-role").value, index = channels.findIndex(c => c.role === selected);
  const existing = index >= 1, locked = busy || chainBusy || !row;
  el("chain-refresh").disabled = busy || chainBusy;
  for (const id of ["profile","role","password","link","mtu"]) el("chain-" + id).disabled = locked;
  el("chain-up").disabled = locked || index <= 2;
  el("chain-down").disabled = locked || !existing || index === channels.length - 1;
  el("chain-remove").disabled = locked || !existing;
  el("chain-replace").disabled = locked || index < 2;
  el("chain-append").disabled = locked || existing || channels.length >= 8;
  el("chain-append").hidden = existing;
  el("chain-remove").hidden = !existing;
  for (const id of ["up","down","replace"]) el("chain-" + id).hidden = index < 2;
  if (index === 1) el("chain-link").disabled = el("chain-mtu").disabled = true;
  el("chain-link-draft").disabled = el("chain-link").disabled;
}
function chainSelection() {
  clearChainSecrets();
  const row = chainView?.profiles[el("chain-profile").value];
  const entry = row?.channels.find(c => c.role === el("chain-role").value);
  el("chain-mtu").value = entry?.mtu ?? row?.channels[0].mtu ?? 1400;
  el("chain-result").textContent = "";
  chainButtons();
}
function renderChain(prefer, keepDraft = false) {
  const row = chainView?.profiles[el("chain-profile").value], channels = row?.channels || [];
  el("chain-list").replaceChildren(...channels.map(c => {
    const line = document.createElement("li"), heading = document.createElement("strong");
    heading.textContent = channelName(el("chain-profile").value,c.role) + (c.active ? " · выбран" : "");
    line.append(heading, " · " + c.host + ":" + c.port + " · MTU " + c.mtu + " · " +
      (c.ms == null ? "нет свежей пробы" : c.ms + " мс"));
    if (c.active) line.classList.add("current");
    return line;
  }));
  const select = el("chain-role");
  select.replaceChildren(...(channels.length < 8 ? [new Option("Новый резерв", "new")] : []),
    ...channels.slice(channels.length === 2 ? 1 : 2).map(c => new Option(names[c.role] + " · " + c.host, c.role)));
  if ([...select.options].some(o => o.value === prefer)) select.value = prefer;
  el("chain-note").textContent = !row ? "Сначала настройте туннель." :
    (row.enabled ? "" : "Профиль отключён. ") +
    "Изменение списка сбросит разрешение аварийного WAN и временный приоритет. Если изменится активный резерв, соединения могут прерваться.";
  if (keepDraft && select.value === prefer) {
    el("chain-result").textContent = roleDraftHint;
    chainButtons();
  } else chainSelection();
}
function resetChain() {
  ++chainGeneration;
  chainView = null; chainBusy = false;
  el("chain-panel").open = false;
  el("chain-profile").replaceChildren();
  renderChain();
}
async function refreshAssignedChain(slot, session) {
  const view = chainView, generation = chainGeneration;
  const before = view?.profiles[slot];
  if (!before || chainBusy) return;
  const data = await api("chain").catch(() => null);
  const updated = data?.profiles?.[slot];
  if (!updated || updated.rail !== before.rail || token !== session ||
      view !== chainView || generation !== chainGeneration) return;
  view.profiles[slot] = updated;
  if (el("chain-profile").value !== slot) return;
  const role = el("chain-role").value;
  const mtu = before.channels.find(c => c.role === role)?.mtu ?? before.channels[0]?.mtu ?? 1400;
  const keepDraft = Boolean(el("chain-link").value.trim()) || el("chain-mtu").valueAsNumber !== mtu;
  el("chain-password").value = "";
  renderChain(role, keepDraft);
}
async function requestChain(action) {
  if (chainBusy || !el("chain-panel").open) return;
  const profile = el("chain-profile").value, role = el("chain-role").value;
  const output = el("chain-result");
  let body, prefer = role;
  if (action) {
    if (el("chain-" + action).disabled) return;
    const row = chainView.profiles[profile];
    const password = el("chain-password").value;
    if (!password) { output.textContent = "Введите пароль администратора."; return; }
    body = {action, profile, current:row.current, password};
    if (action !== "append") body.role = role;
    if (action === "append" || action === "replace") {
      const mtu = Number(el("chain-mtu").value), link = el("chain-link").value.trim();
      if (!Number.isInteger(mtu) || mtu < 1280 || mtu > 1500 || !/^vless:\/\//i.test(link)) {
        output.textContent = "Проверьте ссылку VLESS и MTU от 1280 до 1500."; return;
      }
      Object.assign(body, {mtu, link});
    }
    const index = row.channels.findIndex(c => c.role === role);
    if (action === "up" || action === "down") prefer = row.channels[index + (action === "up" ? -1 : 1)].role;
    if (action === "remove") prefer = "new";
    const question = role === "backup" && action === "remove" ?
      "Оставить только основной канал в профиле " + row.rail + "? При его отказе помеченный трафик будет заблокирован." :
      chainActions[action] + " " + (names[role] || "резерв") + " в профиле " + row.rail + "?";
    if (!confirm(question)) return;
  }
  clearChainSecrets();
  const id = ++chainGeneration;
  chainBusy = true; chainButtons();
  output.textContent = action ? "Проверяю конфигурации Xray…" : "Обновляю список…";
  try {
    const view = await api("chain", body);
    if (!view || id !== chainGeneration || !el("chain-panel").open) return;
    chainView = view;
    const select = el("chain-profile");
    select.replaceChildren(...Object.entries(view.profiles).sort(([a],[b]) => Number(b === "primary") - Number(a === "primary"))
      .map(([slot, row]) => new Option(readableProfile(slot) + " · " + row.rail, slot)));
    if (view.profiles[profile]) select.value = profile;
    renderChain(prefer);
    if (action) {
      output.textContent = "Сохранено. Дождитесь проверки HTTPS и обновите список.";
      if (profile !== "primary" && profileView) {
        const previous = profileView.profiles[profile];
        if (previous && view.profiles[profile]) {
          previous.roles = view.profiles[profile].channels.map(c => c.role);
          if (el("profile-id").value === profile) el("profile-single").checked = previous.roles.length === 1;
          previous.temporary_priority = null;
          previous.quality = {};
          previous.active = null;
          profileButtons();
        }
      }
      await refresh();
    }
  } catch (error) {
    if (id === chainGeneration) output.textContent = error.message;
  } finally {
    if (id === chainGeneration) { chainBusy = false; chainButtons(); }
  }
}
el("chain-panel").ontoggle = () => { if (el("chain-panel").open) requestChain(); else resetChain(); };
el("chain-profile").onchange = () => renderChain("new");
el("chain-role").onchange = chainSelection;
el("chain-refresh").onclick = () => requestChain();
for (const action of Object.keys(chainActions)) el("chain-" + action).onclick = () => requestChain(action);

let ipv6View = null, ipv6Busy = false, ipv6Id = 0;
const ipv6Statuses = {checking:"Идёт проверка HTTPS", waiting:"Ожидаем данные монитора", no_channel:"Нет доступного туннеля",
  blocked:"Блокировка", native:"Возможен прямой выход через WAN.", probe_failed:"Проверка HTTPS не прошла", route_error:"Ядро не подтвердило маршрут",
  guard_error:"Не удалось проверить защиту", routed:"Маршрут изменился, обновите данные"};
function ipv6Buttons() {
  const row = ipv6View?.profiles[el("ipv6-profile").value];
  el("ipv6-profile").disabled = el("ipv6-refresh").disabled = ipv6Busy;
  el("ipv6-route").disabled = ipv6Busy || !row?.enabled || row.mode === "route";
  el("ipv6-block").disabled = ipv6Busy || row?.mode !== "route";
}
function showIPv6() {
  const row = ipv6View?.profiles[el("ipv6-profile").value];
  for (const id of ["state","path","warning","result"]) el("ipv6-" + id).textContent = "";
  el("ipv6-password").value = "";
  ipv6Buttons();
  if (!row) {
    el("ipv6-state").textContent = "Нет настроенных профилей.";
    return;
  }
  const route = {wan:"WAN",vless:"TUN",blocked:"нет маршрута",other:"другой интерфейс"};
  const native = row.status === "native";
  el("ipv6-state").textContent = (native ? "Исключение UniFi" : row.mode === "route" ? "Выбран туннель" : "Выбрана блокировка") + " · " +
    (!row.enabled ? "Профиль выключен" : row.active ? "HTTPS через туннель · " + row.latency_ms + " мс" :
    ipv6Statuses[row.status] || "Нет данных");
  el("ipv6-path").textContent = "Правило IPv6 " + (row.rule ? "найдено" : "отсутствует") +
    " · Защита " + (native ? "правила UniFi" : row.guard ? "проверена" : "не подтверждена") +
    " · Ядро до фильтрации, с меткой — " + route[row.marked_route] + ", без метки — " + route[row.unmarked_route] +
    " · LAN с глобальным IPv6 — " + ipv6View.lan_global;
  const warnings = [];
  if (native) warnings.push("Вернуть блокировку можно в разделе защиты трафика и аварийного WAN.");
  else if (!row.guard) warnings.push("Не удалось подтвердить защиту IPv6. Проверьте правила UniFi.");
  if (row.unmarked_route === "wan") warnings.push("Немаркированный IPv6 может идти через WAN. Проверьте правило для нужных клиентов.");
  if (row.wan_global && !row.rule) warnings.push("На WAN есть глобальный IPv6, а у профиля нет IPv6-правила.");
  el("ipv6-warning").textContent = warnings.join(" ");
}
function resetIPv6() {
  ipv6View = null;
  ipv6Busy = false;
  ipv6Id++;
  el("ipv6-panel").open = false;
  el("ipv6-profile").replaceChildren();
  showIPv6();
}
async function requestIPv6(mode) {
  if (ipv6Busy || !el("ipv6-panel").open) return;
  const profile = el("ipv6-profile").value, output = el("ipv6-result"), session = token;
  let body = null;
  if (mode) {
    if (el("ipv6-" + mode).disabled) return;
    const password = el("ipv6-password").value;
    el("ipv6-password").value = "";
    if (!password) { output.textContent = "Введите пароль администратора."; return; }
    body = {profile, mode, current:ipv6View.profiles[profile].current, password};
  }
  const id = ++ipv6Id;
  ipv6Busy = true; ipv6Buttons();
  output.textContent = "Сверяем маршруты…";
  try {
    const view = await api("ipv6", body);
    if (!view || id !== ipv6Id || session !== token || !el("ipv6-panel").open) return;
    ipv6View = view;
    const select = el("ipv6-profile");
    select.replaceChildren(...Object.entries(view.profiles).sort(([a],[b]) => Number(b === "primary") - Number(a === "primary"))
      .map(([key,row]) => new Option(readableProfile(key) + " · " + row.rail, key)));
    if (view.profiles[profile]) select.value = profile;
    showIPv6();
    if (mode) output.textContent = "Режим сохранён. Через несколько секунд снова сверьте маршруты.";
  } catch (error) {
    if (id === ipv6Id) output.textContent = error.message;
  } finally {
    if (id === ipv6Id) { ipv6Busy = false; ipv6Buttons(); }
  }
}
el("ipv6-panel").ontoggle = () => { if (el("ipv6-panel").open) requestIPv6(); else resetIPv6(); };
el("ipv6-refresh").onclick = () => requestIPv6();
el("ipv6-profile").onchange = showIPv6;
for (const mode of ["route","block"]) el("ipv6-" + mode).onclick = () => requestIPv6(mode);

let wanRows = {}, wanBusy = false, wanRequest = 0;
function wanButtons() {
  const item = wanRows[el("wan-profile").value];
  el("wan-profile").disabled = wanBusy;
  el("wan-refresh").disabled = wanBusy;
  el("wan-warning").hidden = !item?.enabled || Boolean(item?.allowed);
  el("wan-enable").disabled = wanBusy || !item?.enabled || item.allowed || !el("wan-ack").checked;
  el("wan-disable").disabled = wanBusy || !item?.allowed;
  const guard = item?.guard, select = el("guard-mode");
  el("guard-settings").hidden = !guard;
  select.disabled = wanBusy || !item?.enabled || !guard;
  for (const option of select.options)
    option.disabled = Boolean(guard?.ipv6_route && ["ipv6","both"].includes(option.value));
  el("guard-conflict").hidden = !guard?.ipv6_route;
  const draft = guard?.draft;
  el("guard-draft").hidden = !draft || guard.mode === draft.mode;
  el("guard-draft").disabled = select.disabled || !draft || (guard?.ipv6_route && ["ipv6","both"].includes(draft.mode));
  const direct = select.value !== "strict";
  el("guard-warning").hidden = !direct || guard?.mode === select.value;
  el("guard-apply").disabled = select.disabled || !select.selectedOptions.length || select.selectedOptions[0].disabled ||
    select.value === guard?.mode || (direct && !el("guard-ack").checked);
}
function showWan() {
  el("wan-password").value = "";
  el("wan-ack").checked = false;
  el("guard-ack").checked = false;
  el("wan-result").textContent = "";
  const item = wanRows[el("wan-profile").value];
  const guard = item?.guard;
  el("guard-mode").value = guard?.mode || "strict";
  el("guard-suggestion").hidden = !guard?.draft;
  el("guard-suggestion").textContent = guard?.draft ? forwardingDraft(guard.draft) : "";
  el("guard-status").textContent = !guard ? "" : guard.mode === "strict" ? "Исключений для UniFi нет." :
    nativeFamily[guard.mode] + " · " + (guard.error ? "Исключение не подтверждено. Проверьте защиту." :
    guard.active ? "Исключение действует." : "Исключение сохранено. Сейчас не используется.");
  el("wan-view").textContent = !item ? "Нет настроенных профилей." : !item.enabled ? "Профиль отключён." :
    item.active ? "Сейчас IPv4 идёт через WAN без туннеля." :
    item.allowed ? "Аварийный выход разрешён. Сейчас не используется." : "Аварийный выход запрещён.";
  if (item?.shared) {
    el("wan-view").textContent += " " + "Общие каналы" + " · " +
      item.shared.map(role => channelName("primary",role)).join(" → ") + ". " +
      "Разрешение действует только для этой группы. Смена каналов или серверов отменит его.";
  }
  wanButtons();
}
function resetWan() {
  wanRequest++;
  wanBusy = false;
  wanRows = {};
  el("wan-panel").open = false;
  el("wan-profile").replaceChildren();
  showWan();
}
async function requestWan(allowed, changeGuard=false) {
  if (wanBusy || !el("wan-panel").open) return;
  const profile = el("wan-profile").value, output = el("wan-result"), item = wanRows[profile];
  let body = null;
  if (allowed !== undefined || changeGuard) {
    if (!item || el(changeGuard ? "guard-apply" : allowed ? "wan-enable" : "wan-disable").disabled) return;
    const password = el("wan-password").value;
    el("wan-password").value = "";
    if (!password) { output.textContent = "Введите пароль администратора."; return; }
    if (changeGuard) {
      const mode = el("guard-mode").value;
      if (mode !== "strict" && !confirm([el("wan-profile").selectedOptions[0].text, nativeFamily[mode],
        "Разрешить прямой выход через WAN по правилам UniFi?"].join("\n"))) return;
      body = {profile, current:item.guard.current, mode, confirm_native:mode !== "strict" && el("guard-ack").checked, password};
    } else {
      body = {profile, current:item.current, allowed, confirm_direct:allowed && el("wan-ack").checked, password};
    }
  }
  const id = ++wanRequest, session = token;
  wanBusy = true;
  wanButtons();
  output.textContent = "Проверяем настройки…";
  try {
    const view = await api(changeGuard ? "forwarding-guard" : "wan-fallback", body);
    if (!view || id !== wanRequest || session !== token || !el("wan-panel").open) return;
    wanRows = view.profiles;
    const select = el("wan-profile");
    select.replaceChildren(...Object.entries(wanRows).sort(([a],[b]) => Number(b === "primary") - Number(a === "primary"))
      .map(([key,row]) => new Option(readableProfile(key) + " · " + row.rail, key)));
    if (wanRows[profile]) select.value = profile;
    showWan();
    if (body) output.textContent = "Настройки сохранены.";
  } catch (error) {
    if (id === wanRequest) { showWan(); output.textContent = error.message; }
  } finally {
    if (id === wanRequest) { wanBusy = false; wanButtons(); }
  }
}
el("wan-panel").ontoggle = () => { if (el("wan-panel").open) requestWan(); else resetWan(); };
el("wan-refresh").onclick = () => requestWan();
el("wan-profile").onchange = showWan;
el("wan-ack").onchange = wanButtons;
el("guard-mode").onchange = () => {
  el("guard-ack").checked = el("wan-ack").checked = false;
  el("wan-password").value = el("wan-result").textContent = "";
  wanButtons();
};
el("guard-ack").onchange = wanButtons;
el("guard-draft").onclick = () => {
  const draft = wanRows[el("wan-profile").value]?.guard?.draft;
  if (!draft || el("guard-draft").disabled) return;
  el("guard-mode").value = draft.mode;
  el("guard-mode").onchange();
};
el("guard-apply").onclick = () => requestWan(undefined,true);
el("wan-enable").onclick = () => requestWan(true);
el("wan-disable").onclick = () => requestWan(false);

let updateState = null, updateTimer = null, updateBusy = false, systemRequest = 0;
async function showVersions() {
  const request = ++systemRequest, note = el("version-note"), list = el("version-items");
  list.replaceChildren();
  note.textContent = "Проверяем версии…";
  try {
    const data = await api("system");
    if (!data || request !== systemRequest || !el("update-panel").open) return;
    for (const [title,value] of [
      ["UDR-VLESS", data.app], ["Установщик", data.installer], ["Панель", data.panel],
      ["Xray", data.xray], ["Xray в комплекте", data.pinned], ["Python", data.python],
      ["OpenSSL", data.openssl], ["UniFi OS", data.os], ["UniFi Network", data.network],
      ["Linux", data.kernel], ["Архитектура", data.arch]
    ]) {
      const row = document.createElement("div"), key = document.createElement("dt"), item = document.createElement("dd");
      key.textContent = title;
      item.textContent = value || "—";
      row.append(key,item);
      list.append(row);
    }
    note.textContent = !data.verified || !data.xray ? "Проверьте файлы командой udr-vless drift." :
      data.app !== data.panel ? "Версия панели отличается от установленного комплекта." : "Комплект проверен.";
  } catch (error) {
    if (request === systemRequest) note.textContent = error.status ? error.message : "Не удалось получить версии компонентов.";
  }
}
el("update-log").onclick = async function() {
  const session = token;
  this.disabled = true;
  try {
    const data = await api("update/log");
    if (data && el("update-panel").open) saveFile("udr-vless-update.txt", new Blob([data], {type:"text/plain;charset=utf-8"}));
  } catch (error) {
    if (session === token && el("update-panel").open)
      el("version-note").textContent = error.status ? error.message : "Не удалось получить журнал обновления.";
  } finally { this.disabled = false; }
};
const updateActions = ["channel","check","verify","apply","rollback"];
function resetUpdate() {
  clearTimeout(updateTimer);
  systemRequest++;
  el("version-items").replaceChildren();
  el("version-note").textContent = "";
  updateState = null;
  el("update-panel").open = false;
  el("update-password").value = "";
  el("update-branch").value = "";
  el("update-branch-box").hidden = el("update-branch-note").hidden = true;
  el("update-notes").hidden = true;
  el("update-notes").open = false;
  el("update-notes-text").textContent = "";
  for (const id of ["view","kit","result"]) el("update-" + id).textContent = "";
  for (const action of updateActions) el("update-" + action).disabled = true;
}
function showUpdate(view, restoreChannel = false) {
  updateState = view;
  const job = view.job || {}, select = el("update-select");
  el("update-result").textContent = job.message || "";
  el("update-kit").textContent = "";
  el("update-notes").hidden = true;
  el("update-notes-text").textContent = "";
  for (const action of updateActions) el("update-" + action).disabled = true;
  select.disabled = el("update-branch").disabled = Boolean(job.running);
  if (job.running) {
    el("update-view").textContent = "Ожидаем результат…";
    updateTimer = setTimeout(() => updateAction(), 3000);
    return;
  }
  if (restoreChannel) {
    select.value = view.channel;
    el("update-branch").value = view.branch || "";
  }
  const chosen = select.value;
  const branch = chosen === "branch" ? el("update-branch").value.trim() : "";
  const working = chosen === "branch" || chosen === "beta";
  const missing = chosen === "branch" && !branch;
  el("update-branch-box").hidden = chosen !== "branch";
  el("update-branch-note").hidden = !working;
  el("update-view").textContent = "Установлена " + view.current +
    (view.previous ? " · для отката " + view.previous.version : " · нет комплекта для отката") +
    (view.channel === "stable" ? " · сохранён стабильный канал" : view.channel === "candidate" ? " · включены релиз-кандидаты" :
     " · " + (view.branch || "main"));
  const valid = job.ok && job.expected === view.installed && job.channel === chosen &&
    (job.branch || "") === branch && (!working || /^[0-9a-f]{40}$/.test(job.commit)) &&
    ["check","verify"].includes(job.operation);
  if (valid) el("update-kit").textContent = "Версия " + job.version + " · SHA-256 " + job.sha256 +
    (job.ref ? " · " + job.ref : "") + (job.commit ? " · Git " + job.commit + " · CI " + job.ci : "");
  if (valid && job.notes) {
    el("update-notes-text").textContent = job.notes;
    el("update-notes").hidden = false;
  }
  el("update-channel").disabled = missing || (chosen === view.channel && branch === (view.branch || ""));
  el("update-check").disabled = missing;
  el("update-verify").disabled = !valid || !job.ready;
  el("update-apply").disabled = !valid || !job.ready || job.operation !== "verify";
  el("update-rollback").disabled = !view.previous;
}
async function updateAction(action, restoreChannel = false) {
  if (updateBusy || !el("update-panel").open) return;
  const session = token, output = el("update-result");
  let body = null;
  if (action) {
    if (!updateState?.current || el("update-" + action).disabled) return;
    const target = action === "rollback" ? updateState.previous :
      ["verify","apply"].includes(action) ? updateState.job : null;
    body = {operation:action, channel:el("update-select").value, expected:updateState.installed,
      version:target?.version || null, sha256:target?.sha256 || null};
    if (action === "rollback") body.channel = updateState.channel;
    if (body.channel === "branch") body.branch = action === "rollback" ? updateState.branch : el("update-branch").value.trim();
    if (["branch","beta"].includes(body.channel) && ["verify","apply"].includes(action)) body.commit = target.commit;
    if (!["check","verify"].includes(action)) {
      body.password = el("update-password").value;
      el("update-password").value = "";
      if (!body.password) { output.textContent = "Введите пароль администратора."; return; }
      if (target && !confirm("Установить UDR-VLESS " + target.version + "?\nSHA-256 " + target.sha256 +
          (action === "apply" && target.commit ? "\n" + (target.ref || body.branch || body.channel) + " · " + target.commit : "") +
          "\nТуннели перезапустятся. После обновления перезагрузите страницу.")) return;
    }
  }
  clearTimeout(updateTimer);
  updateBusy = true;
  el("update-select").disabled = el("update-branch").disabled = true;
  for (const item of updateActions) el("update-" + item).disabled = true;
  try {
    let result = await api("update", body);
    if (!result || session !== token || !el("update-panel").open) return;
    if (action) result = await api("update");
    if (result && session === token && el("update-panel").open) {
      if (updateState?.job?.running && !result.job?.running) showVersions();
      showUpdate(result, restoreChannel);
    }
  } catch (error) {
    if (session !== token || !el("update-panel").open) return;
    if (updateState) showUpdate(updateState);
    output.textContent = error.status ? error.message : "Связь прервана. Сверьте состояние после перезапуска.";
  } finally { updateBusy = false; }
}
el("update-panel").ontoggle = () => {
  if (el("update-panel").open) { showVersions(); updateAction(null,true); }
  else resetUpdate();
};
el("update-branch").oninput = el("update-select").onchange = () => {
  el("update-password").value = "";
  if (updateState) showUpdate(updateState);
};
el("update-refresh").onclick = () => { showVersions(); updateAction(null,true); };
for (const action of updateActions) el("update-" + action).onclick = () => updateAction(action);

let coreState = null, coreTimer = null, coreBusy = false;
const coreActions = ["latest","check","update","rollback","pinned"];
function resetCore() {
  clearTimeout(coreTimer);
  coreState = null;
  el("core-panel").open = false;
  el("core-password").value = "";
  el("core-view").textContent = el("core-result").textContent = "";
  for (const action of coreActions) el("core-" + action).disabled = true;
}
function showCore(view) {
  coreState = view;
  const job = view.job || {}, item = view.current, prev = view.previous;
  el("core-result").textContent = job.message || "";
  const locked = !item || view.pending || job.running;
  for (const action of coreActions) el("core-" + action).disabled = true;
  if (locked) {
    el("core-view").textContent = view.pending ? "Нужно восстановление по SSH. Выполните udr-vless xray recover." : "Ожидаем результат…";
    if (job.running) coreTimer = setTimeout(() => coreAction(), 3000);
    return;
  }
  const lines = ["Сейчас " + item.version + (item.managed ? " · выбран вручную" : " · из комплекта"),
    "В комплекте " + view.pinned, prev ? "Для отката " + prev.version : "Копии для отката пока нет"];
  el("core-view").textContent = lines.join(" · ");
  const checked = job.ok && job.expected === item.sha256 && ["latest","check"].includes(job.action);
  el("core-latest").disabled = false;
  el("core-check").disabled = !checked;
  el("core-update").disabled = !checked || job.version.localeCompare(item.version, "en", {numeric:true}) <= 0;
  el("core-rollback").disabled = !prev;
  el("core-pinned").disabled = !item.managed && item.version === view.pinned;
}
async function coreAction(action) {
  if (coreBusy || !el("core-panel").open) return;
  const session = token, output = el("core-result");
  let body = null;
  if (action) {
    const view = coreState;
    if (!view?.current || el("core-" + action).disabled) return;
    const version = action === "latest" ? null : action === "pinned" ? view.pinned :
      action === "rollback" ? view.previous.version : view.job.version;
    body = {operation:action, expected:view.current.sha256, version};
    if (!["latest","check"].includes(action)) {
      body.password = el("core-password").value;
      el("core-password").value = "";
      if (!body.password) { output.textContent = "Введите пароль администратора."; return; }
      if (!confirm("Установить Xray " + version + "? Связь кратко прервётся.")) return;
    }
  }
  clearTimeout(coreTimer);
  coreBusy = true;
  for (const item of coreActions) el("core-" + item).disabled = true;
  try {
    let result = await api("xray", body);
    if (!result || session !== token || !el("core-panel").open) return;
    if (action) result = await api("xray");
    if (result && session === token && el("core-panel").open) showCore(result);
  } catch (error) {
    if (session !== token || !el("core-panel").open) return;
    if (coreState) showCore(coreState);
    output.textContent = error.status ? error.message : "Связь прервана. Обновите состояние после перезапуска.";
  } finally { coreBusy = false; }
}
el("core-panel").ontoggle = () => { if (el("core-panel").open) coreAction(); else resetCore(); };
el("core-refresh").onclick = () => coreAction();
for (const action of coreActions) el("core-" + action).onclick = () => coreAction(action);

function resetNotifications() {
  notificationState = null;
  clearNotifications();
  el("notify-panel").open = el("bot-panel").open = false;
  el("bot-status").textContent = "";
  el("bot-mode").value = "off";
  el("notify-kind").value = "telegram";
  el("notify-list").textContent = el("notify-result").textContent = "";
  notificationTarget();
}
function notificationTarget() {
  const kind = el("notify-kind").value;
  const row = notificationState?.targets[kind];
  el("notify-url-label").hidden = el("notify-lan-label").hidden = kind === "telegram";
  el("notify-chat-label").hidden = el("notify-recipients-label").hidden = kind !== "telegram";
  el("notify-token-label").hidden = kind === "webhook";
  el("notify-header-label").hidden = el("notify-value-label").hidden = kind !== "webhook";
  el("notify-test").disabled = el("notify-off").disabled = el("notify-schedule").disabled = !row;
  el("notify-at").value = row?.at || "09:00";
  el("notify-clock").value = row?.clock || "router";
  for (const key of ["daily","weekly","wan"]) el("notify-" + key).checked = !!row?.[key];
  deliveryMode();
}
function notificationPause() {
  const index = el("notify-scope").value;
  const paused = index ? notificationState?.targets.telegram?.chats?.[Number(index)-1]?.muted_until : notificationState?.muted_until;
  el("notify-mute").textContent = paused ? "Снять паузу" : "Пауза на час";
  return paused;
}
el("notify-scope").onchange = () => { notificationPause(); el("notify-confirm").value=""; };
function showNotifications(data) {
  notificationState = data;
  el("bot-group-read").checked = !!data.bot?.group_read;
  el("bot-extended").checked = !!data.bot?.extended;
  el("bot-mode").value = data.bot?.mode || "off";
  el("bot-status").textContent = data.bot?.mode && data.bot.mode !== "off" ? "Дополнительных читателей · " + data.bot.viewers : "Команды выключены";
  const lines = Object.entries(notificationNames).map(([kind,label]) => {
    const row = data.targets[kind];
    if (!row) return label + " · выключено";
    const path = row.local ? "только LAN" + " · " + (row.http ? "HTTP" : row.pinned ? "HTTPS · SPKI" : "HTTPS") :
      row.wan ? "Туннель и резерв WAN" : "только туннель";
    const last = row.last ? " · " + new Date(row.last*1000).toLocaleString(locale) + " · " + row.outcome : "";
    return label + " · " + path + " · в очереди " + row.pending + last;
  });
  if (data.dropped) lines.push("Истекло или вытеснено сообщений · " + data.dropped);
  if (data.muted_until) lines.push("Пауза до " + new Date(data.muted_until*1000).toLocaleString(locale) + " кроме критических событий");
  if (data.bot?.admins) el("bot-status").textContent += " · " + "Дополнительных администраторов" + " " + data.bot.admins;
  const selector = el("notify-scope"), last = selector.value;
  selector.replaceChildren(new Option("Все получатели",""));
  for (const row of data.targets.telegram?.chats || []) {
    const name="Telegram #" + row.index;
    selector.add(new Option(name,String(row.index)));
    lines.push(name + " · в очереди " + row.pending + (row.outcome ? " · " + row.outcome : "") +
      (row.muted_until ? " · " + "Пауза до " + new Date(row.muted_until*1000).toLocaleString(locale) : ""));
  }
  if ([...selector.options].some(o=>o.value===last)) selector.value=last;
  notificationPause();
  el("notify-list").textContent = lines.join("\n");
  notificationTarget();
}
async function notifications(action = "") {
  if (notificationBusy) return;
  const session = token, output = el("notify-result"), kind = el("notify-kind").value;
  const data = action ? {password:el("notify-confirm").value} : null;
  if (action === "bot") {
    data.mode = el("bot-mode").value; data.viewers = el("bot-viewers").value;
    data.admins = el("bot-admins").value;
    data.extended = el("bot-extended").checked;
    data.group_read = el("bot-group-read").checked;
    if (!confirm("Заменить права бота и список читателей? Режим " + data.mode)) { clearNotifications(); return; }
  } else if (action === "mute") {
    data.seconds = notificationPause() ? 0 : 3600;
    if (el("notify-scope").value) data.index = Number(el("notify-scope").value);
  } else if (action) data.kind = kind;
  const timing = {at:el("notify-at").value, clock:el("notify-clock").value,
    daily:el("notify-daily").checked, weekly:el("notify-weekly").checked};
  if (action === "schedule") Object.assign(data,timing);
  if (action === "set") {
    const settings = {...timing,wan:el("notify-wan").checked};
    if (kind!=="telegram" && el("notify-lan").value.trim()) settings.lan_ip=el("notify-lan").value.trim();
    if (settings.lan_ip && el("notify-http").checked) settings.lan_http=true;
    if (settings.lan_ip && el("notify-spki").value.trim()) settings.lan_spki=el("notify-spki").value.trim();
    if (kind==="telegram") settings.recipients = el("notify-recipients").value.split(/[,\s]+/).filter(Boolean);
    for (const key of ({telegram:["chat","token"],ntfy:["url","token"],webhook:["url","header","value"]})[kind])
      settings[key] = el("notify-" + key).value.trim();
    data.settings = settings;
  }
  if (action && !["mute","bot","schedule"].includes(action)) {
    const prompt = {test:"Отправить проверочное сообщение", off:"Отключить и очистить очередь", set:"Сохранить настройки и очистить прежнюю очередь"};
    if (!confirm(prompt[action] + " · " + notificationNames[kind] + "?")) { clearNotifications(); return; }
  }
  clearNotifications();
  notificationBusy = true; output.textContent = "";
  try {
    const result = await api(action ? "notify/" + action : "notify", data);
    if (!result || session !== token || !el("notify-panel").open) return;
    showNotifications(result);
    if (action) output.textContent = action === "test" ? "Проверка поставлена в очередь." : "Сохранено.";
  } catch (error) { output.textContent = error.message; }
  finally { notificationBusy = false; }
}
el("notify-panel").ontoggle = () => {
  if (el("notify-panel").open) notifications();
  else clearNotifications();
};
el("notify-kind").onchange = () => {clearNotifications();notificationTarget();};
function deliveryMode() {
  const local = el("notify-kind").value !== "telegram" && !!el("notify-lan").value.trim();
  el("notify-wan").disabled = local;
  if (local) el("notify-wan").checked = false;
  el("notify-http-label").hidden = !local;
  if (!local) el("notify-http").checked = false;
  const plain = local && el("notify-http").checked;
  el("notify-spki-label").hidden = !local || plain;
  if (!local || plain) el("notify-spki").value = "";
  for (const id of ["token","header","value"]) {
    const input=el("notify-"+id);
    if (plain) input.value="";
    input.disabled=plain;
  }
}
el("notify-lan").oninput = () => {
  el("notify-http").checked=false;
  el("notify-spki").value="";
  deliveryMode();
};
el("notify-http").onchange = deliveryMode;
el("notify-refresh").onclick = () => notifications();
for (const action of ["set","off","test","mute","bot","schedule"]) el("notify-" + action).onclick = () => notifications(action);

const mqttInputs = ["address", "port", "node", "hostname", "fingerprint", "username","prefix","interval"];
let mqttBusy = false;
let exporterView = null, exporterSerial = 0;
function serviceDraft(draft) {
  const state = yes => yes ? "да" : "нет";
  return ["На исходном роутере", "Учёт трафика" + " · " + state(draft.traffic),
    "Prometheus HTTP" + " · " + (draft.metrics_port || "выключен"),
    "awg_*" + " · " + state(draft.metrics_compat),
    "Аварийный WAN" + " · " + state(draft.emergency_wan),
    "Здесь эти параметры нужно включить отдельно."].join("\n");
}
function resetExporter() {
  exporterSerial++; exporterView = null;
  el("exporter-panel").open = false;
  el("exporter-form").reset();
  el("exporter-draft").hidden = true;
  el("exporter-suggestion").textContent = el("exporter-state").textContent = "";
  exporterButtons();
}
function exporterButtons() {
  const http = el("exporter-mode").value === "http", blocked = occupied() || !exporterView;
  el("exporter-http").hidden = !http;
  for (const id of ["bind", "port", "allow", "confirm"]) {
    const field = el("exporter-" + id);
    field.required = http; field.disabled = !http || blocked;
  }
  for (const id of ["mode", "compat", "password", "copy"]) el("exporter-" + id).disabled = blocked;
  el("exporter-save").disabled = blocked || !el("exporter-form").checkValidity();
  el("exporter-refresh").disabled = occupied();
}
function exporterFill(port, compat) {
  el("exporter-mode").value = port ? "http" : "file";
  el("exporter-compat").checked = compat;
  el("exporter-port").value = port || 9105;
  el("exporter-confirm").checked = false;
  el("exporter-password").value = "";
  exporterButtons();
}
async function exporterAction(save = false) {
  if (occupied() || save && (!exporterView || !el("exporter-form").reportValidity())) return;
  const session = token, serial = ++exporterSerial, notice = el("exporter-state");
  const current = () => token === session && serial === exporterSerial && el("exporter-panel").open;
  let body;
  if (save) {
    const settings = {compat:el("exporter-compat").checked}, http = el("exporter-mode").value === "http";
    if (http) Object.assign(settings, {bind:el("exporter-bind").value.trim(), port:Number(el("exporter-port").value),
      allow:el("exporter-allow").value.split(/\s+/).filter(Boolean)});
    body = {settings, expected:exporterView.expected, password:el("exporter-password").value,
      confirm:http && el("exporter-confirm").checked ? "HTTP" : ""};
  }
  el("exporter-password").value = "";
  el("exporter-confirm").checked = false;
  busy = true; buttons(); notice.textContent = "Проверяем…";
  try {
    const result = await api("exporter", body);
    if (!result || !current()) return;
    exporterView = result;
    const cfg = result.settings;
    el("exporter-bind").value = cfg.bind || "";
    el("exporter-allow").value = (cfg.allow || []).join("\n");
    exporterFill(cfg.port, cfg.compat);
    el("exporter-draft").hidden = !result.draft;
    el("exporter-suggestion").textContent = result.draft ? serviceDraft(result.draft) : "";
    const status = !cfg.port ? "Отдельный порт выключен" : result.listening ?
      "HTTP работает" + " · " + cfg.bind + ":" + cfg.port + "/metrics" :
      result.fresh ? "Порт недоступен. Проверьте адрес и порт." : "Ожидается запуск HTTP";
    notice.textContent = [result.fresh ? "Файл обновляется" : "Ожидается обновление файла", status].join(" · ");
  } catch (error) {
    if (current()) {
      if (error.status === 409) exporterView = null;
      notice.textContent = error.message;
    }
  } finally { if (body) delete body.password; busy = false; buttons(); }
}
el("exporter-panel").ontoggle = () => {
  if (el("exporter-panel").open) exporterAction();
  else resetExporter();
};
el("exporter-refresh").onclick = () => exporterAction();
el("exporter-form").onsubmit = event => { event.preventDefault(); exporterAction(true); };
el("exporter-form").oninput = event => {
  if (!["exporter-password", "exporter-confirm"].includes(event.target.id)) el("exporter-confirm").checked = false;
  exporterButtons();
};
el("exporter-copy").onclick = () => {
  const draft = exporterView?.draft;
  if (draft) exporterFill(draft.metrics_port, draft.metrics_compat);
};

function clearMqttPasswords() {
  el("mqtt-password").value = el("mqtt-confirm").value = el("mqtt-reboot-code").value = "";
}
function mqttRights() {
  const allowed = el("mqtt-tls").checked && el("mqtt-control").checked;
  el("mqtt-control").disabled = !el("mqtt-tls").checked;
  el("mqtt-reboot").disabled = !allowed;
  if (!allowed) el("mqtt-reboot").checked=false;
  el("mqtt-reboot-label").hidden=!el("mqtt-reboot").checked;
  el("mqtt-reboot-code").value="";
}
function resetMqtt() {
  el("mqtt-panel").open = false;
  clearMqttPasswords();
  for (const id of mqttInputs) el("mqtt-" + id).value = "";
  el("mqtt-tls").checked = true; el("mqtt-control").checked = false;
  mqttRights();
  el("mqtt-state").textContent = "";
}
async function mqttAction(action = "") {
  if (mqttBusy) return;
  const notice = el("mqtt-state");
  const session = token;
  mqttBusy = true;
  try {
    if (action) {
      const data = {password:el("mqtt-confirm").value};
      if (action === "set" || action === "test") {
        const settings = {tls:el("mqtt-tls").checked, control:el("mqtt-control").checked, password:el("mqtt-password").value};
        for (const id of mqttInputs) settings[id] = el("mqtt-" + id).value.trim();
        settings.port = Number(settings.port);
        settings.interval = Number(settings.interval);
        data.settings = settings;
        if (action==="set" && el("mqtt-reboot").checked) {
          if (el("mqtt-reboot-code").value!=="REBOOT") {
            notice.textContent="Для разрешения перезагрузки через MQTT введите REBOOT.";
            return;
          }
          data.confirm_reboot="REBOOT";
        }
        const prompt=action==="test" ? "Проверить вход MQTT без публикации?" : data.confirm_reboot ?
          "Разрешить перезагрузку самого UDR через MQTT?" :
          settings.control ? "Включить датчики и управление каналами из MQTT?" : "Включить передачу показателей на брокер MQTT?";
        if (!confirm(prompt)) return;
      } else if (!confirm("Отключить MQTT и убрать параметры подключения?")) return;
      clearMqttPasswords();
      if (!(await api("mqtt/" + action, data)) || token !== session) return;
      if (action==="test") {
        if (el("mqtt-panel").open) notice.textContent="Брокер подтвердил вход. Настройки не изменены.";
        return;
      }
    }
    const result = await api("mqtt");
    if (!result || token !== session || !el("mqtt-panel").open) return;
    clearMqttPasswords();
    const settings = result.settings;
    for (const id of mqttInputs) el("mqtt-" + id).value = settings[id];
    el("mqtt-control").checked = settings.control;
    el("mqtt-tls").checked = settings.tls;
    el("mqtt-reboot").checked = settings.reboot;
    mqttRights();
    el("mqtt-off").disabled = !result.enabled;
    const descriptions = {online:"Брокер подключён", disabled:"Выключено", tls:"Не удалось проверить TLS брокера",
      unavailable:"Не удалось подключиться к брокеру", pending:"Ожидается подключение"};
    notice.textContent = (descriptions[result.state] || "Нет данных") + (settings.reboot ? " · разрешена перезагрузка UDR" : "");
  } catch (error) { notice.textContent = error.message; }
  finally { if (action) clearMqttPasswords(); mqttBusy = false; }
}
el("mqtt-panel").ontoggle = () => {
  if (el("mqtt-panel").open) mqttAction();
  else clearMqttPasswords();
};
el("mqtt-tls").onchange = () => {
  const tls = el("mqtt-tls").checked;
  el("mqtt-port").value = tls ? 8883 : 1883;
  if (!tls) {
    for (const id of ["username", "password", "hostname", "fingerprint"]) el("mqtt-" + id).value = "";
    el("mqtt-control").checked = false;
  }
  mqttRights();
};
el("mqtt-control").onchange = el("mqtt-reboot").onchange = mqttRights;
el("mqtt-test").onclick = () => mqttAction("test");
el("mqtt-refresh").onclick = () => mqttAction();
el("mqtt-save").onclick = () => mqttAction("set");
el("mqtt-off").onclick = () => mqttAction("off");

const roleNames = {admin:"Администратор", operator:"Оператор", viewer:"Просмотр"};
function clearApiToken() {
  el("api-token-secret").textContent = "";
  el("api-token-output").hidden = true;
}
let accessGeneration = 0, refreshAccess = false, enrollmentExpiry;
function hideEnrollment() {
  const canvas = el("factor-qr");
  canvas.hidden = el("factor-secret").hidden = true;
  canvas.width = canvas.width; // Reset the bitmap, including the backing pixels.
  el("factor-key").textContent = "";
}
function endEnrollment() {
  clearTimeout(enrollmentExpiry);
  hideEnrollment();
  if (!el("factor-finish").hidden) {
    el("factor-finish").hidden = el("factor-code-wrap").hidden = true;
    el("factor-code").value = "";
  }
}
function beginEnrollment(updated, started) {
  endEnrollment();
  const remaining = Math.min(300, updated.expires_in || 300) * 1000 - (performance.now() - started);
  if (!(remaining > 0)) throw new Error("Начните подключение TOTP заново.");
  const canvas = el("factor-qr");
  try {
    const grid = totpMatrix(updated.user, updated.secret);
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#fff";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#000";
    for (let y=0; y<grid.length; y++) for (let x=0; x<grid.length; x++) {
      if (grid[y][x]) ctx.fillRect(5*(x+4), 5*(y+4), 5, 5);
    }
    canvas.hidden = false;
  } catch {
    // Manual enrollment remains available without Canvas support.
    hideEnrollment();
  }
  el("factor-secret").hidden = el("factor-code-wrap").hidden = el("factor-finish").hidden = false;
  el("factor-key").textContent = updated.secret;
  el("factor-code").focus({preventScroll:true});
  enrollmentExpiry = setTimeout(() => {
    endEnrollment();
    el("access-result").textContent = "Начните подключение TOTP заново.";
  }, remaining);
}
let portTimer;
function endPortTrial() {
  clearTimeout(portTimer);
  el("port-link").removeAttribute("href");
  el("port-link").textContent = "";
  el("port-pin").value = "";
  el("port-trial").hidden = true;
  el("panel-port").disabled = el("port-check").disabled = false;
}
function startPortTrial(view) {
  endPortTrial();
  const url = new URL("https://" + view.host + "/");
  if (url.hostname !== location.hostname || url.username || url.password ||
      Number(url.port) !== Number(el("panel-port").value) || url.host !== view.host) {
    throw Error("Проверьте адрес панели.");
  }
  el("port-link").href = el("port-link").textContent = url.href;
  el("port-trial").hidden = false;
  el("panel-port").disabled = el("port-check").disabled = true;
  portTimer = setTimeout(() => {
    endPortTrial();
    el("access-result").textContent = "Проверка порта завершилась. Запустите её заново.";
  }, Math.min(view.seconds, 120) * 1000);
  el("port-link").focus();
}
function clearAccessInputs() {
  clearApiToken();
  el("api-token-ack").value = "";
  for (const id of ["factor-code", "access-password", "access-new", "access-repeat", "own-password", "own-repeat"]) el(id).value = "";
}
function resetAccess() {
  accessGeneration++;
  endEnrollment();
  clearAccessInputs();
  operatorEntries = {};
  el("access-panel").open = false;
  el("session-settings").hidden = true;
  el("session-limits").textContent = "";
  el("session-long").checked = false;
  el("session-long-box").hidden = true;
  el("session-idle").value = el("session-lifetime").value = "";
  el("session-total").value = el("session-posts").value = "";
  el("factor-secret").hidden = el("factor-finish").hidden = el("factor-code-wrap").hidden = true;
  el("access-name").value = el("cert-host").value = el("api-token-name").value = "";
  el("access-role").value="viewer";
  el("panel-network").open=el("password-panel").open=false;
  el("panel-allow").value=el("panel-hosts").value=el("panel-source").textContent="";
  delete el("panel-network").dataset.expected;
  el("cert-status").textContent = "";
  endPortTrial();
  el("panel-port").value = "";
  el("api-token-list").replaceChildren();
  resetTokenOptions();
  el("user-controls").hidden = true;
  for (const id of ["session-list", "user-list", "factor-key", "access-result", "account-status",
                     "limited-state", "operator-profile", "operator-result"]) el(id).replaceChildren();
}
async function showLimited(state, n) {
  const view = await api("profiles");
  if (!view || n !== sequence) return;
  showOtherProfiles(view.profiles);
  operatorEntries = {primary:{rail:state.rail, kill_switch:state.kill_switch, temporary_priority:state.temporary_priority, emergency_wan:state.emergency_wan, enabled:!!state.rail, roles:primaryChoices(state), active:roleByDevice(state.active)},
                     ...view.profiles};
  const rows = Object.entries(operatorEntries).filter(([,item]) => item.enabled);
  el("limited-state").textContent = rows.map(([,item]) => item.rail + " · " +
    (item.emergency_wan ? "WAN без туннеля" : names[item.active] || "нет канала") + " · " + protectionText(item) +
    (item.temporary_priority?.until_failure ? " · ручной выбор до отказа" : "")).join("\n");
  const select = el("operator-profile"), old = select.value;
  select.replaceChildren(...rows.map(([slot,item]) => new Option(readableProfile(slot,item.rail), slot)));
  if (operatorEntries[old]?.enabled) select.value = old;
  select.onchange = () => {
    const roles = operatorEntries[select.value]?.roles || ["main","backup"];
    channelOptions(el("operator-role"), roles, true, select.value);
    el("operator-role").disabled = el("operator-submit").disabled = roles.length === 1;
    el("operator-role").onchange = () => {
      el("operator-seconds").disabled = roles.length === 1 || el("operator-role").value === "auto";
    };
    el("operator-role").onchange();
  };
  select.onchange();
}
el("operator-submit").onclick = async () => {
  const id = el("operator-profile").value, role = el("operator-role").value;
  if (!operatorEntries[id] || !confirm("Изменить временный приоритет " + operatorEntries[id].rail + "?")) return;
  el("operator-submit").disabled = true;
  try {
    if (await api("profiles/priority", {id, rail:operatorEntries[id].rail, ...priorityChoice(role, el("operator-seconds").value)}))
      el("operator-result").textContent = "Команда принята.";
  } catch (error) { el("operator-result").textContent = error.message; }
  finally { el("operator-submit").disabled = false; }
};
function accountLine(text, label, action) {
  const line = document.createElement("div");
  line.className = "row";
  const status = document.createElement("span");
  status.textContent = text; line.append(status);
  if (action) {
    const button = document.createElement("button");
    button.type = "button"; button.className = "quiet"; button.textContent = label;
    button.onclick = action; line.append(button);
  }
  return line;
}
function showAccounts(data) {
  el("account-status").textContent = data.user + " · " + roleNames[data.role] + (data.totp ? " · TOTP включён" : " · TOTP выключен");
  el("user-controls").hidden = data.role !== "admin";
  const owner=data.user==="admin" && data.role==="admin";
  el("access-role").querySelector('[value="admin"]').disabled=!owner;
  if (!owner && el("access-role").value==="admin") el("access-role").value="viewer";
  el("panel-network").hidden=!data.network;
  if (data.network) {
    const net=data.network;
    el("panel-network").dataset.expected=net.expected;
    el("panel-source").textContent="Основной адрес" + " · "+net.canonical+" · "+"Ваш адрес"+" · "+net.peer;
    el("panel-allow").value=net.allow.join("\n");
    el("panel-hosts").value=net.hosts.join("\n");
  }
  el("api-token-list").replaceChildren(...(data.tokens || []).map(row =>
    accountLine([row.name, row.scope, row.extended ? "REST v1 + compat + extended" : row.compat ? "REST v1 + compat" : "REST v1",
      row.expires === null ? "Без срока действия" : "до " + new Date(row.expires*1000).toLocaleString(locale)].join(" · "),
      "Отозвать", () => { if (confirm("Отозвать токен " + row.name + "?")) changeAccess("tokens/revoke", {name:row.name}); })));
  if (el("port-trial").hidden) el("panel-port").value = data.port || location.port;
  const cert = data.certificate_status || {};
  const selected = cert.selected || data.certificate;
  const details = {
    local:"Используется локальный сертификат.",
    active:"Сертификат UniFi проверяется каждые 5 минут. После обновления войдите заново.",
    fallback:"Временно используется локальный сертификат. Когда UniFi станет доступен, панель вернётся к выбранному имени.",
    retry:"Новый сертификат UniFi не прошёл проверку. Сохранена текущая пара. Повтор через 5 минут.",
    invalid:"Не удалось прочитать выбор сертификата. Проверьте настройки по SSH."
  };
  el("cert-status").textContent = (details[cert.state] || "") +
    (cert.expires ? " · действует до " + new Date(cert.expires * 1000).toLocaleString(locale) : "");
  el("cert-mode").value = selected?.mode || "local";
  el("cert-host").value = selected?.hostname || "";
  el("cert-host-wrap").hidden = el("cert-mode").value === "local";
  el("factor-begin").hidden = data.totp;
  el("factor-disable").hidden = !data.totp;
  endEnrollment();
  el("factor-code-wrap").hidden = !data.totp;
  el("user-list").replaceChildren(...data.users.filter(row => row.name !== "admin").map(row => {
    const allowed=row.name!==data.user && (row.role!=="admin" || owner);
    const line=accountLine([row.name,roleNames[row.role],row.totp ? "TOTP" : ""].filter(Boolean).join(" · "), "Удалить", !allowed ? null : () => {
      if (confirm("Удалить пользователя " + row.name + "?")) changeAccess("users/remove", {name:row.name});
    });
    if (allowed) {
      const edit=document.createElement("button");
      edit.type="button";edit.className="quiet";edit.textContent="Пароль и роль";
      edit.onclick=()=>{
        el("access-name").value=row.name;el("access-role").value=row.role;
        el("access-new").value=el("access-repeat").value="";el("access-new").focus();
      };
      line.append(edit);
    }
    return line;
  }));
  const limits = data.policy || {idle_minutes:15, lifetime_minutes:30};
  el("session-limits").textContent = "Без действий до " + limits.idle_minutes +
    " мин, всего до " + limits.lifetime_minutes + " мин. Обновление статуса не продлевает сеанс.";
  el("session-settings").hidden = data.role !== "admin" || !data.policy;
  el("session-idle").value = limits.idle_minutes;
  el("session-lifetime").value = limits.lifetime_minutes;
  el("session-total").value = data.limits?.requests_per_minute ?? 1200;
  el("session-posts").value = data.limits?.posts_per_minute ?? 240;
  updateSessionConsent();
  el("session-list").replaceChildren(...data.sessions.map(row =>
    accountLine([row.user, row.ip, new Date(row.started*1000).toLocaleString(locale), row.current ? "этот сеанс" : ""].filter(Boolean).join(" · "),
      "Завершить", row.current ? null : () => changeAccess("session/revoke", {id:row.id}))));
}
async function changeAccess(action = "", data = {}) {
  if (accessBusy) {
    if (!action) refreshAccess = true;
    return;
  }
  accessBusy = true;
  const generation = accessGeneration, started = performance.now();
  const visible = () => generation === accessGeneration && token && el("access-panel").open;
  if (action && action !== "totp/finish") endEnrollment();
  const result = el("access-result");
  result.textContent = "";
  if (action && !["totp/finish","session/revoke","port/confirm","port/cancel"].includes(action)) data.password = el("access-password").value;
  clearApiToken();
  if (action) clearAccessInputs();
  try {
    if (action) {
      const updated = await api(action, data);
      if (!updated) return;
      if (action === "tokens/issue" && updated.token && visible()) {
        el("api-token-secret").textContent = updated.token;
        el("api-token-output").hidden = false;
        resetTokenOptions();
        el("api-token-name").value = "";
      }
      if (action === "port/check" && visible()) {
        startPortTrial(updated);
        return;
      }
      if (action === "port/cancel") endPortTrial();
      if (action === "port/confirm") {
        signedOut();
        message("Порт изменён. Войдите по адресу https://" + updated.host + (language === "en" ? "/en" : "/"));
        return;
      }
      if (action === "certificate") {
        signedOut(); message("Сертификат заменён. Войдите по адресу https://" + updated.host + (language === "en" ? "/en" : "/")); return;
      }
      if (updated.reauth) {
        signedOut();
        message(action==="password" ? "Пароль изменён. Войдите заново." :
          action.startsWith("session/") || action==="panel/network" ? "Все сеансы завершены. Войдите заново." :
          "Настройки TOTP изменены. Войдите заново со следующим кодом, если он включён.");
        return;
      }
      if (!visible()) return;
      if (action === "totp/begin" && updated.secret) {
        beginEnrollment(updated, started);
        return;
      }
      result.textContent = "Сохранено.";
    }
    const view = await api("access");
    if (view && visible()) showAccounts(view);
  } catch (error) { if (visible()) result.textContent = error.message; }
  finally {
    accessBusy = false;
    if (refreshAccess) {
      refreshAccess = false;
      if (el("access-panel").open && token) changeAccess();
    }
  }
}
function clearAccessSecrets() {
  accessGeneration++;
  endPortTrial();
  clearAccessInputs();
  resetTokenOptions();
  endEnrollment();
}
el("factor-hide").onclick = hideEnrollment;
el("access-panel").ontoggle = () => {
  if (el("access-panel").open) changeAccess();
  else clearAccessSecrets();
};
window.addEventListener("pagehide", clearAccessSecrets);
el("api-token-hide").onclick = clearApiToken;
function resetTokenOptions() {
  el("api-token-scope").value = "read";
  el("api-token-days").value = 90;
  el("api-token-days").disabled = el("api-token-compat").checked = el("api-token-forever").checked = false;
  el("api-token-extended").checked = false;
  el("api-token-extended-wrap").hidden = true;
  el("api-token-ack-wrap").hidden = true;
  el("api-token-ack").value = "";
}
el("api-token-compat").onchange = () => {
  el("api-token-extended-wrap").hidden = !el("api-token-compat").checked;
  el("api-token-extended").checked = false;
};
el("api-token-forever").onchange = () => {
  el("api-token-days").disabled = el("api-token-forever").checked;
  el("api-token-ack-wrap").hidden = !el("api-token-forever").checked;
  el("api-token-ack").value = "";
};
el("api-token-issue").onclick = () => {
  const scope = el("api-token-scope").value, permanent = el("api-token-forever").checked;
  const data = {name:el("api-token-name").value.trim(), scope, days:permanent ? null : Number(el("api-token-days").value)};
  if (el("api-token-compat").checked) data.compat = true;
  if (data.compat && el("api-token-extended").checked) data.extended = true;
  if (permanent) {
    data.confirm_permanent = el("api-token-ack").value;
    if (data.confirm_permanent !== "PERMANENT") {
      el("access-result").textContent = "Для бессрочного токена введите PERMANENT.";
      return;
    }
  }
  if (scope === "control" && !confirm(data.extended ?
    "Разрешить выбор, перезапуск, проверку и переименование каналов, а также перезапуск фоновых модулей?" :
    "Разрешить приоритет и перезапуск каналов по этому токену?")) {
    clearAccessInputs();
    resetTokenOptions();
    return;
  }
  changeAccess("tokens/issue", data);
};
el("cert-mode").onchange = () => { el("cert-host-wrap").hidden = el("cert-mode").value === "local"; };
el("port-check").onclick = () => {
  const port = el("panel-port");
  if (port.reportValidity()) changeAccess("port/check", {port:Number(port.value)});
};
el("port-confirm").onclick = () => {
  const pin = el("port-pin");
  if (!pin.reportValidity()) return;
  const code = pin.value;
  pin.value = "";
  changeAccess("port/confirm", {code});
};
el("port-cancel").onclick = () => changeAccess("port/cancel");
el("cert-apply").onclick = () => {
  const mode = el("cert-mode").value;
  const hostname = mode === "local" ? "" : el("cert-host").value.trim();
  if (confirm("Сменить сертификат и завершить все сеансы панели?")) changeAccess("certificate", {mode,hostname});
};
el("access-refresh").onclick = () => changeAccess();
function updateSessionConsent() {
  el("session-long-box").hidden = Number(el("session-lifetime").value) <= 1440;
  el("session-long").checked = false;
}
el("session-lifetime").oninput = el("session-idle").oninput = updateSessionConsent;
el("session-save").onclick = () => {
  const idle = el("session-idle"), life = el("session-lifetime");
  const total = el("session-total"), posts = el("session-posts");
  if (![idle,life,total,posts].every(field=>field.reportValidity())) return;
  if (Number(idle.value) > Number(life.value)) {
    el("access-result").textContent = "Простой не может превышать срок сеанса."; return;
  }
  if (Number(posts.value) > Number(total.value)) {
    el("access-result").textContent = "Лимит POST не может превышать общее число запросов."; return;
  }
  const extended = Number(life.value) > 1440;
  if (extended && !el("session-long").checked) {
    el("access-result").textContent = "Для сеансов дольше суток требуется отдельное подтверждение."; return;
  }
  if (confirm("Изменить лимиты и завершить все сеансы?"))
    changeAccess("session/policy", {idle_minutes:Number(idle.value), lifetime_minutes:Number(life.value),
      requests_per_minute:Number(total.value), posts_per_minute:Number(posts.value), extended});
};
el("session-revoke-all").onclick = () => {
  if (confirm("Завершить вход для всех пользователей на всех устройствах?")) changeAccess("session/revoke-all");
};
el("factor-begin").onclick = () => changeAccess("totp/begin");
el("factor-finish").onclick = () => changeAccess("totp/finish", {code:el("factor-code").value});
el("factor-disable").onclick = () => {
  if (confirm("Отключить двухфакторную защиту?")) changeAccess("totp/disable", {code:el("factor-code").value});
};
el("panel-network-save").onclick=()=>{
  const list=id=>el(id).value.split(/\s+/).filter(Boolean);
  const expected=el("panel-network").dataset.expected;
  if (!expected || !confirm("Изменить доступ к панели и завершить все сеансы?")) return;
  changeAccess("panel/network",{allow:list("panel-allow"),hosts:list("panel-hosts"),expected,confirm:true});
};
el("password-panel").ontoggle=()=>{
  if (!el("password-panel").open) el("own-password").value=el("own-repeat").value="";
};
el("own-save").onclick=()=>{
  const password=el("own-password").value;
  if (password!==el("own-repeat").value) { el("access-result").textContent = "Пароли не совпадают."; return; }
  if (!confirm(latest?.user==="admin" ? "Сменить пароль admin и завершить все сеансы панели?" :
      "Сменить пароль и завершить свои сеансы?")) return;
  changeAccess("password",{new_password:password});
};
el("access-save").onclick = () => {
  if (el("access-new").value !== el("access-repeat").value) { el("access-result").textContent = "Пароли не совпадают."; return; }
  const request = {name:el("access-name").value, role:el("access-role").value, new_password:el("access-new").value};
  if (request.role==="admin") {
    if (!confirm("Администратор сможет менять маршруты, управлять сервисами и экспортировать настройки. Выдать эти права пользователю " + request.name + "?")) return;
    request.grant=true;
  }
  changeAccess("users/set", request);
};
for (const event of ["keydown", "pointerdown"]) document.addEventListener(event, e => {
  if (!token || !e.isTrusted || Date.now() - touchTime < 15000) return;
  touchTime = Date.now();
  api("session/touch", {}).catch(() => {});
});

el("login").onsubmit = async event => {
  event.preventDefault();
  const submit = el("login").querySelector("button");
  submit.disabled = true;
  try {
    await api("login", {user:el("user").value, password:el("password").value, code:el("login-code").value});
    await refresh();
  } catch (e) {
    message(e.message);
  } finally {
    el("password").value = ""; el("login-code").value = "";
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

el("profile-single").onchange = () => {
  if (el("profile-single").checked) el("profile-backup").value = "";
  profileButtons();
};
el("config").oninput = event => {
  if (event.target === el("single-mode")) connectionHint();
  if (event.target === el("single-mode") && event.target.checked) {
    sources.backup.link.value = sources.backup.fields.password.value = "";
    sources.backup.reset();
  }
  if (event.target !== el("confirm") && event.target !== el("install-password")) el("confirm").checked = false;
  if (Object.values(sources).every(s => !s.dirty())) reviewAfterSwap.delete("config");
  result("");
  buttons();
};
el("config").onsubmit = async event => {
  event.preventDefault();
  buttons();
  if (el("apply").disabled || !checkDraftTarget("config")) return;
  reviewAfterSwap.delete("config");
  const single = el("single-mode").checked;
  const install = sources.main.isVps() || (!single && sources.backup.isVps());
  const request = {main:sources.main.payload(), backup:single ? "" : sources.backup.payload(), ...(single ? {single:true} : {})};
  if (sources.main.isSaved() || (!single && sources.backup.isSaved())) {
    if (install) return result("Сначала завершите настройку VPS отдельно.", false);
    const choices = {};
    for (const role of ["main","backup"]) {
      const value = request[role];
      if (value) choices[role] = value.protocol === "saved" ? value.id : {native:value};
    }
    return window.UDRTunnels?.review(choices);
  }
  if (!single && !install && el("same-ip").checked) request.same_ip = true;
  if (install) request.password = el("install-password").value;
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
      window.UDRTunnels?.refresh();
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
  if (tuningValue(key) === tuningSaved[key]) tuningDirty.delete(key); else tuningDirty.add(key);
  if (!["preferred","mtu_main","mtu_backup"].some(k => tuningDirty.has(k))) reviewAfterSwap.delete("tuning");
  tuningResult(""); tuningButtons();
};
el("tuning-swap").onclick = () => swapChannels("primary");
el("tuning").onsubmit = async event => {
  event.preventDefault(); tuningButtons();
  if (el("tuning-apply").disabled || !checkDraftTarget("tuning")) return;
  reviewAfterSwap.delete("tuning");
  const request = Object.fromEntries([...tuningDirty].filter(k => tuningValue(k) !== tuningSaved[k]).map(k => [k,tuningValue(k)]));
  sequence++; clearTimeout(timer); busy = el("logout").disabled = true; buttons();
  tuningResult("Проверяю и сохраняю параметры. Проверка нового MTU может занять до 40 с…");
  try { const data = await api("tuning", request); if (data) {tuningDirty.clear(); tuningResult(data.message || "Настройки сохранены.",true);} }
  catch(e) {tuningDirty.clear(); tuningResult(e.message,false);}
  finally {busy = el("logout").disabled = false; buttons(); if(token) refresh();}
};
function saveError(error, prefix, report) {
  const reason = {
    409: "Выполняется другая операция. Повторите сохранение позже.",
    412: "Настройки изменились на роутере. Нажмите «Перечитать», чтобы загрузить их.",
    428: "Не получена версия настроек. Нажмите «Перечитать»."
  }[error.status];
  if (!reason) return report(error.message, false);
  el(prefix+"-reload").hidden = false;
  report(reason + " Ваши правки остались в форме.", false);
}

async function reloadSection(section) {
  const dns = section === "dns", report = dns ? dnsResult : rtResult;
  const label = dns ? "DNS" : "маршрутизации";
  if (!confirm("Перечитать настройки " + label + " с роутера? Несохранённые изменения в этой форме будут удалены.")) return;
  sequence++; clearTimeout(timer); busy = el("logout").disabled = true; buttons();
  try {
    const data = await api("status");
    if (!data) return;
    if (!data.etag || !data[section] || !data.rail || !data.main?.host || (!data.single && !data.backup?.host))
      throw new Error("Не удалось получить актуальные настройки.");
    if (dns) dnsDirty = false; else rtDirty = false;
    display(data);
    report("Загружены текущие настройки роутера.", true);
  } catch (e) {
    report(e.message + " Ваши правки остались в форме.", false);
  } finally {
    busy = el("logout").disabled = false; buttons(); if (token) refresh();
  }
}
el("rt-reload").onclick = () => reloadSection("routing");
el("dns-reload").onclick = () => reloadSection("dns");
el("routing-fields").oninput = e => {
  if (e.target.closest("#lan-picker,#exit-editor") || ["rt-country-search","rt-vpn-subnet"].includes(e.target.id)) return;
  editRouting();
};
el("routing-config").onsubmit=async event=>{
  event.preventDefault();rtButtons();if(el("rt-apply").disabled)return;
  const request=rtValue();
  if(request.native_scope==="full"&&rtSaved?.native_scope!=="full"&&!confirm("Подтверждаете, что выделенный PBR UniFi направляет весь интернет? Явные назначения отдельных доменов/IP из UniFi не будут защищены от сужения GeoIP."))return;
  if(!confirm("Сохранить политику? Явные исключения и GeoIP могут отправлять выбранный трафик напрямую. Не используйте для устройств, где прямой интернет запрещён."))return;
  sequence++;clearTimeout(timer);busy=el("logout").disabled=true;buttons();rtResult("Сохраняю…");
  try{const data=await api("routing",request,rtTag);if(data){rtDirty=false;rtResult("Сохранено. Проверьте активный режим и загрузку списков.",true);}}
  catch(e){saveError(e,"rt",rtResult);}
  finally{busy=el("logout").disabled=false;buttons();if(token)refresh();}
};
el("rt-refresh").onclick=async()=>{
  if(el("rt-refresh").disabled)return;
  rtBusy=true;buttons();rtResult("Запрашиваю обновление…");
  try{const d=await api("routing/refresh",{});if(d)rtResult(d.message,true);}
  catch(e){rtResult(e.message,false);}
  finally{rtBusy=false;buttons();if(token)refresh();}
};
let devicesLAN = [];
function filterDevices() {
  const pattern = el("rt-device-search").value.toLocaleLowerCase().trim();
  let visible = 0, selected = 0;
  for (const item of devicesLAN) {
    item.label.hidden = !item.search.includes(pattern);
    if (!item.label.hidden) visible++;
    if (item.input.checked) selected++;
  }
  el("rt-device-count").textContent = devicesLAN.length ?
    "Найдено " + visible + " из " + devicesLAN.length + " · выбрано " + selected : "Список пуст";
  el("rt-select-devices").disabled = !visible;
  el("rt-add-device").disabled = !selected;
  const device = selected === 1 ? devicesLAN.find(item => item.input.checked).row : null;
  const editor = el("device-editor");
  editor.hidden = !device;
  if (editor.dataset.mac !== (device?.mac || "")) {
    editor.dataset.mac = el("label-mac").textContent = device?.mac || "";
    el("label-value").value = device?.source === "manual" ? device.name : "";
    el("label-clear").disabled = device?.source !== "manual";
  }
  el("rt-select-devices").textContent = visible && devicesLAN.every(item => item.label.hidden || item.input.checked)
    ? "Снять выбор найденных" : "Выбрать найденные";
}
function showDevices(rows, selected = new Set()) {
  el("device-editor").dataset.mac = "-";
  const list = el("rt-device");
  list.replaceChildren(); list.hidden = !rows.length;
  devicesLAN = rows.map(row => {
    const label = document.createElement("label"), input = document.createElement("input");
    const text = document.createElement("span");
    input.type = "checkbox"; input.value = row.mac; input.checked = selected.has(row.mac);
    const mode = {vpn:"Туннель",direct:"напрямую",auto:"общая политика"}[row.mode] || "общая политика";
    const source = {manual:"подпись",unifi:"UniFi"}[row.source];
    text.textContent = [row.name || row.ip || "Сохранённое правило", source, mode].filter(Boolean).join(" · ") +
      "\n" + [row.name && row.ip, row.mac, row.interface].filter(Boolean).join(" · ");
    label.append(input, text); list.append(label);
    input.onchange = filterDevices;
    return {input, label, row, search:[text.textContent, row.unifi, row.local].join(" ").toLocaleLowerCase()};
  });
  filterDevices();
}
el("rt-device-search").oninput = filterDevices;
el("rt-select-devices").onclick = () => {
  const visible = devicesLAN.filter(item => !item.label.hidden);
  const select = visible.some(item => !item.input.checked);
  for (const {input} of visible) input.checked = select;
  filterDevices();
};
function showController(view) {
  if (!view) return;
  el("controller-status").textContent = view.error || (!view.enabled ? "Доступ отключён" :
    "Площадка " + view.site + (view.count == null ? "" : " · имён в UniFi " + view.count));
  el("controller-off").disabled = el("controller-refresh").disabled = !view.enabled;
}
async function loadDevices() {
  const d = await api("routing/devices");
  if (!d) return;
  const checked = new Set(devicesLAN.filter(item => item.input.checked).map(item => item.row.mac));
  showDevices(d.devices, checked);
  showController(d.controller);
  if (d.controller?.error) el("label-result").textContent = d.controller.error;
}
el("rt-discover").onclick=async()=>{
  if(occupied()||rtBusy)return;
  rtBusy=true;buttons();
  el("label-result").textContent="";
  try{await loadDevices();}
  catch(e){rtResult(e.message,false);}
  finally{rtBusy=false;buttons();}
};
for (const action of ["save","clear"]) el("label-"+action).onclick = async () => {
  const mac = el("device-editor").dataset.mac, out = el("label-result"), session = token;
  if (!mac || occupied() || rtBusy) return;
  const name = action === "clear" ? "" : el("label-value").value.trim();
  if (action === "save" && !name) {out.textContent = "Введите подпись.";return;}
  rtBusy = true; buttons();
  try {
    if (await api("routing/label",{mac,name})) {
      out.textContent = name ? "Подпись сохранена." : "Подпись снята.";
      await loadDevices();
    }
  } catch(e) {if (token === session) out.textContent = e.message;}
  finally {rtBusy = false; buttons();}
};
el("lan-picker").onkeydown = event => {
  if (event.key === "Enter" && event.target.tagName === "INPUT") {
    event.preventDefault();
    if (event.target.id === "label-value") el("label-save").click();
  }
};
let controllerSeq = 0;
el("controller-panel").ontoggle = async () => {
  const seq = ++controllerSeq;
  if (!el("controller-panel").open) {
    el("controller-password").value = el("controller-key").value = "";
    return;
  }
  try {
    const data = await api("routing/controller");
    if (seq === controllerSeq) showController(data);
  } catch(e) {if (seq === controllerSeq) el("controller-status").textContent = e.message;}
};
for (const operation of ["enable","refresh","off"]) el("controller-"+operation).onclick = async () => {
  if (occupied() || rtBusy) return;
  const payload = {operation}, session = token, out = el("controller-status");
  if (operation === "enable") Object.assign(payload, {key:el("controller-key").value, site:el("controller-site").value.trim()});
  if (operation !== "refresh") payload.password = el("controller-password").value;
  el("controller-password").value = el("controller-key").value = "";
  controllerSeq++; rtBusy = true; buttons(); out.textContent = "Проверяю…";
  el("label-result").textContent = "";
  try {
    const data = await api("routing/controller",payload);
    if (data) {
      showController(data);
      el("controller-site").value = "";
      await loadDevices();
    }
  } catch(e) {if (token === session) out.textContent = e.message;}
  finally {rtBusy = false; buttons();}
};
el("rt-router-preview").onclick=async()=>{
  const output=el("rt-router-report"), button=el("rt-router-preview"), session=token;
  button.disabled=true;
  output.textContent="Проверяем назначения…";
  try{
    const view=await api("routing/router-preview");
    if(!view||session!==token)return;
    const items=Object.values(view.profiles).map(p=>p.rail+" · "+p.destinations);
    output.textContent="Явные назначения по профилям · "+items.join(" / ")+
      (Object.values(view.profiles).some(p=>p.destinations)?"":" · Трафик роутера не изменится.");
  }catch(error){if(session===token)output.textContent=error.message;}
  finally{button.disabled=false;}
};
el("rt-vpn-subnet").onchange=rtButtons;
el("rt-find-vpn").onclick=async()=>{
  if(el("rt-find-vpn").disabled)return;
  rtBusy=true;buttons();
  try{
    const data=await api("routing/vpn-subnets");
    if(!data)return;
    exitEditor.foundVpn(data.subnets);
    const select=el("rt-vpn-subnet");
    select.replaceChildren(new Option(data.subnets.length?"Выберите подсеть":"VPN-подсети не найдены",""));
    for(const subnet of data.subnets){
      const kind=vpnTypes[subnet.kind] || "VPN";
      select.add(new Option(subnet.cidr+" · "+kind+" · "+subnet.interface,subnet.cidr+"@"+subnet.interface));
    }
  }catch(e){rtResult(e.message,false);}
  finally{rtBusy=false;buttons();}
};
el("rt-add-vpn").onclick=()=>{
  if(el("rt-add-vpn").disabled)return;
  const field=el("rt-extra_subnets"), entry=el("rt-vpn-subnet").value;
  const cidr=entry.split("@")[0];
  const entries=new Set(field.value.split(/[\s,]+/).filter(Boolean));
  if(entries.has(entry)){rtResult("Подсеть уже добавлена.",true);return;}
  if(Array.from(entries).some(rule=>rule.startsWith(cidr+"@"))){
    rtResult("Эта подсеть уже привязана к другому интерфейсу. Проверьте запись перед заменой.",false);
    return;
  }
  entries.delete(cidr);
  if(entries.size>=32){rtResult("Можно добавить до 32 подсетей.",false);return;}
  field.value=Array.from(entries.add(entry)).join("\n");
  editRouting();
  rtResult("Привязка добавлена в форму. Сохраните изменения для применения.",true);
};
el("rt-add-device").onclick = () => {
  const selected = new Set(devicesLAN.filter(item => item.input.checked).map(item => item.input.value));
  if (!selected.size) return;
  const mode = el("rt-device-mode").value, field = el("rt-devices");
  const lines = field.value.split("\n").filter(l => l.trim() && !selected.has(l.trim().split(/[\s,]+/)[0].toLowerCase()));
  if (mode !== "auto") for (const mac of selected) lines.push(mac + " " + mode);
  if (lines.length > 64) {rtResult("Допускается до 64 правил по MAC.", false); return;}
  field.value = lines.join("\n");
  editRouting();
  for (const {input} of devicesLAN) input.checked = false;
  filterDevices();
  el("rt-device-count").textContent = "Обновлено в черновике · " + selected.size + ". Сохраните политику.";
};
el("rt-compare").onclick=async()=>{
  const domain=el("rt-check-domain").value.trim();
  if(occupied()||rtBusy||el("rt-compare").disabled||!domain||
    !confirm("Открыть сайт через туннель и напрямую через WAN?" + "\n" + domain))return;
  rtBusy=true; buttons();
  const out=el("rt-check-result"), session=token;
  out.textContent="Проверяю оба пути…";
  try{
    const data=await api("routing/compare",{domain,direct:true});
    if(!data || token!==session)return;
    const line=(title,row)=>title+" · "+(row.status ? "HTTP "+row.status :
      "Ошибка"+" · "+(row.error||"—"))+" · "+row.ms+" мс";
    out.textContent=[data.domain+" · "+data.ip,line(interfaceLabel(data.active)+" ("+data.active+")",data.tunnel),line("WAN",data.wan)].join("\n");
  }catch(e){if(token===session)out.textContent=e.message;}finally{rtBusy=false;buttons();}
};
el("rt-check").onclick=async()=>{
  if(occupied()||rtBusy)return;
  rtBusy=true;buttons();const out=el("rt-check-result");out.textContent="Проверяю DNS и таблицу маршрутов…";
  try{const d=await api("routing/check",{domain:el("rt-check-domain").value.trim(),mac:el("rt-check-mac").value.trim(),source:el("rt-check-source").value.trim()});if(!d)return;
    const rows=d.rows.map(r=>{
      const path={vpn:interfaceLabel(r.interface),direct:"напрямую",blocked:"блок",unknown:"нет данных"}[r.effective];
      return r.ip+" → "+(path||r.effective)+" ("+(r.interface||"нет маршрута")+") · "+r.reason;
    });
    out.textContent=d.domain+" · "+(d.active||"нет активного канала")+"\n"+(rows.join("\n")||"DNS не вернул IPv4")+"\n"+d.note;
  }catch(e){out.textContent=e.message;}finally{rtBusy=false;buttons();}
};
function dohProblem(code) {
  const messages = {timeout:"истекло время", tls:"TLS", network:"сбой сети", response:"ошибка ответа DNS",
    doh_http:"ошибка HTTP", doh_limited:"HTTP 429", doh_unsupported:"нет поддержки HTTP/2",
    servfail:"SERVFAIL", refused:"REFUSED", truncated:"неполный ответ DNS"};
  return Object.hasOwn(messages, code) ? messages[code] : "ошибка ответа DNS";
}

function dohGroup(label, rounds) {
  const group = document.createElement("div");
  const heading = document.createElement("strong"), grid = document.createElement("div");
  grid.className = "doh-grid";
  const ms = value => Number.isFinite(value) ? value + " мс" : "—";
  const kinds = ["A", "AAAA", "HTTPS"];
  const total = rounds.length * kinds.length;
  const count = rounds.reduce((n, r) => n + kinds.filter(k => Number.isFinite(r.samples[k])).length, 0);
  const h2 = rounds.reduce((n, r) => n + (r.http2 || 0), 0);
  const protocol = !count ? "" : h2 === total ? " · HTTP/2" : h2 ? " · HTTP/2 × " + h2 : " · HTTP/1.1";
  heading.textContent = label + " · " + count + " / " + total + protocol;
  heading.dataset.ok = String(count === total);
  group.append(heading, grid);
  rounds.forEach((row, i) => {
    const card = document.createElement("div");
    const title = document.createElement("b"), detail = document.createElement("span");
    const used = document.createElement("span");
    if (row.max_ms == null) card.dataset.ok = "false";
    title.textContent = "Серия " + (i + 1) + " · " + ms(row.max_ms);
    detail.textContent = kinds.map(k => k + " " + (row.errors?.[k] ? dohProblem(row.errors[k]) : ms(row.samples[k]))).join(" · ");
    used.textContent = "Готовые соединения · " + row.reused + " / 3";
    card.append(title, detail, used);
    grid.append(card);
  });
  return group;
}

function clearDoHTest() {
  el("doh-rounds").replaceChildren();
  el("doh-message").textContent = "";
  el("doh-message").dataset.ok = "";
}

function dohChannels(catalog) {
  const selector = el("doh-channel"), previous = selector.value;
  const options = [["", "Активный канал DNS"]];
  for (const slot of ["primary", ...Object.keys(catalog).filter(key => key !== "primary")]) {
    const row = catalog[slot];
    if (!row) continue;
    for (const role of Object.keys(row.channels)) {
      options.push([slot + "/" + role, [readableProfile(slot), row.rail, channelName(slot, role)].join(" · ")]);
    }
  }
  const signature = JSON.stringify(options);
  if (selector.dataset.optionsKey !== signature) {
    selector.dataset.optionsKey = signature;
    selector.replaceChildren(...options.map(([value, name]) => new Option(name, value)));
    if (previous && !options.some(([value]) => value === previous)) {
      const missing = new Option("Выберите канал заново", "missing");
      missing.disabled = true;
      selector.prepend(missing);
      selector.value = "missing";
    } else selector.value = previous;
  }
  return selector.value;
}

function showDoHTest(data) {
  const box = el("doh-test");
  const ready = data?.running && data.kill_switch === true && !data.dns_status?.error &&
    data?.dns_status?.active && data.dns_status.active === data.active;
  const d = data.dns;
  box.hidden = !d || d.mode !== "doh" || !(d.router || d.intercept && d.intercept_target === "proxy");
  const catalog = data.channel_catalog || {};
  const choice = dohChannels(catalog);
  const channelTag = choice && catalog[choice.split("/")[0]]?.current;
  const binding = ready && !box.hidden && (!choice || channelTag) ?
    [data.active, data.etag, choice, channelTag].join("/") : "";
  if (binding !== box.dataset.binding) clearDoHTest();
  box.dataset.binding = binding;
}

el("doh-channel").onchange = () => {
  if (latest) showDoHTest(latest);
  dnsButtons();
};

el("doh-run").onclick = async () => {
  dnsButtons();
  if (el("doh-run").disabled) return;
  const session = token, binding = el("doh-test").dataset.binding;
  const output = el("doh-message");
  sequence++; clearTimeout(timer); busy = el("logout").disabled = true; buttons();
  clearDoHTest();
  output.textContent = "Проверяю DoH…";
  try {
    const [profile, role] = el("doh-channel").value.split("/");
    const data = await api("dns/test", profile ? {profile, role} : {});
    if (!data || !session || session !== token || binding !== el("doh-test").dataset.binding) return;
    const groups = [dohGroup("Основной DoH", data.rounds)];
    if (data.secondary) groups.push(dohGroup("Резервный DoH", data.secondary.rounds));
    el("doh-rounds").replaceChildren(...groups);
    output.dataset.ok = String(data.ok);
    const path = data.tested ? ["Тест доступности", readableProfile(data.profile),
      channelName(data.profile, data.role), data.tested, "Маршрут DNS", data.active].join(" · ") : data.active;
    output.textContent = path + " · " + new Date(data.time*1000).toLocaleTimeString(locale) + " · " +
      (data.ok ? "Получены все ответы." : "Часть запросов завершилась ошибкой.");
  } catch (e) {
    if (session === token) {output.dataset.ok = "false"; output.textContent = e.message;}
  } finally {busy = el("logout").disabled = false; buttons(); if (token) refresh();}
};

el("rd-flush").onclick = el("dns-flush").onclick = async event => {
  dnsButtons();
  if (event.currentTarget.disabled ||
      !confirm("Очистить кэш DNS роутера для всех устройств? Настройки и туннели сохранятся. Кэш браузера и устройства останется на месте.")) return;
  const session=token;
  sequence++; clearTimeout(timer);
  busy=el("logout").disabled=true;
  buttons();
  flushResult("Отправляю команду очистки кэша DNS…");
  try {
    const data=await api("dns/flush",{});
    if (session!==token || !data) return;
    if (data.signalled!==true) throw new Error("Не удалось подтвердить очистку кэша DNS.");
    flushResult("Роутер принял команду очистки кэша DNS. Откройте сайт заново. Устройство или браузер могут ещё хранить старый адрес.",true);
  } catch (e) {
    if (session===token) flushResult(e.message,false);
  } finally {
    if (session===token) {
      busy=el("logout").disabled=false;
      buttons();
      refresh();
    }
  }
};
el("dns-config").oninput = event => {
  if (event.target === el("doh-channel")) return;
  clearDoHTest();
  if (!dnsSaved) return;
  const value = dnsValue();
  dnsDirty = [...dnsBools,...dnsStrings].some(k => value[k] !== dnsSaved[k]);
  dnsResult(""); dnsButtons();
};
el("dns-config").onsubmit = async event => {
  event.preventDefault(); dnsButtons();
  if (el("dns-apply").disabled) return;
  const request = dnsValue();
  if ((request.cloud && !request.router || dnsSaved.cloud && !dnsSaved.router) &&
      !confirm("Изменить правило доменов UniFi в dnsmasq? Для применения нужен перезапуск dnsmasq. На время перезапуска возможен перерыв DNS и DHCP.")) return;
  if ((request.router || request.intercept || request.cloud || request.block_dot) &&
      !confirm("Изменить DNS? При отказе всех туннелей управляемый DNS будет недоступен. Настройки DNS роутера влияют на все его внешние запросы.")) return;
  sequence++; clearTimeout(timer); busy=el("logout").disabled=true; buttons();
  dnsResult("Сохраняю DNS…");
  try {
    const data=await api("dns", request, dnsTag);
    if (data) {dnsDirty=false; dnsResult("Сохранено. Проверьте состояние DNS после применения.",true);}
  } catch(e) {saveError(e,"dns",dnsResult);}
  finally {busy=el("logout").disabled=false; buttons(); if(token) refresh();}
};
el("tools").oninput = toolButtons;
el("tools").onsubmit = async event => {
  event.preventDefault(); toolButtons(); if (el("tool-start").disabled) return;
  const kind = el("tool-kind").value, role = el("tool-role").value;
  if (kind.startsWith("path-")) {
    const direct = role==="wan" || (role==="all" && el("tool-wan").checked);
    const fields = {kind, role, profile:el("tool-profile").value, direct};
    if (kind==="path-ping" || kind==="path-trace") fields.target=el("tool-target").value.trim();
    if (kind==="path-ping") Object.assign(fields,{method:el("tool-method").value,count:Number(el("tool-tries").value)});
    if (kind==="path-trace") fields.hops=Number(el("tool-hops").value);
    if (kind==="path-speed") Object.assign(fields,{streams:Number(el("tool-streams").value),mib:Number(el("tool-mib").value)});
    if (direct && !confirm("Выполнить проверку напрямую через WAN? Внешний сервис увидит IP провайдера.")) return;
    el("tool-wan").checked=false;
    return startTool(fields);
  }
  if (kind === "translate-compare") {
    if (!el("tool-other").value || el("tool-other").value === role) return;
    return startTool({kind, role, other:el("tool-other").value, profile:el("tool-profile").value});
  }
  const request = kind === "switch-check" ? {kind, profile:el("tool-profile").value} :
    ["bulk", "selftest", ...localChecks].includes(kind) ? {kind} : ["trace", "translate", "ping"].includes(kind) ? {kind, role, profile:el("tool-profile").value} :
    {kind,role,profile:el("tool-profile").value,streams:Number(el("tool-streams").value),mib:Number(el("tool-mib").value),mode:el("tool-mode").value};
  if (kind === "mtu") {if (!confirm("Тест временно перезапустит неактивный туннель. При отказе активного канала возможен перерыв. Продолжить?")) return; request.confirm=true;}
  await startTool(request);
};
el("switch-password").oninput = toolButtons;
el("switch-apply").onclick = async () => {
  toolButtons();
  if (el("switch-apply").disabled) return;
  const {profile, confirmation} = switchPreview;
  const password = el("switch-password").value;
  el("switch-password").value = "";
  toolButtons();
  if (!confirm(el("switch-route").textContent + "\n" + "Перевести трафик на резерв сейчас? Соединения могут прерваться.")) return;
  await startTool({kind:"switch-test", profile, confirmation, confirm:true, password});
};
async function startTool(request) {
  switchPreview = null;
  sequence++; clearTimeout(timer); busy=el("logout").disabled=true; buttons();
  el("tool-result").textContent="Запускаю…";
  try {if(await api("tools/start",request)) toolRunning=true;}
  catch(e){el("tool-result").textContent=e.message;}
  finally {busy=el("logout").disabled=false; buttons(); if(token) refresh();}
}
refresh();
