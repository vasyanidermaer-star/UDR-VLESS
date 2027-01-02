/* The tunnel catalog is flat. Joining a group and opening a proxy port are separate operations. */
(() => {
  "use strict";
  let page;
  const types = {
    vless:"VLESS", nexus:"Nexus · QUIC / HTTP/3", hysteria2:"Hysteria 2", wireguard:"WireGuard",
    amneziawg:"AmneziaWG", socks5:"SOCKS5", http:"HTTP CONNECT", https:"HTTPS CONNECT"
  };
  function element(tag, cls, ...children) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    node.append(...children.filter(c => c != null));
    return node;
  }
  const div = (cls,...args) => element("div",cls,...args);
  const note = (...args) => element("p","tn-note",...args);
  const warning = msg => element("p","tn-warning",msg);
  const field = (name,control) => element("label","",name,control);
  const heading = title => element("h3","",title);
  const input = (type="text", attrs={}) => Object.assign(element("input"), {
    type, autocomplete:"off", spellcheck:false, autocapitalize:"off", ...attrs
  });
  const button = (text,click,cls="tn-minor") => Object.assign(element("button",cls,text),{type:"button",onclick:click});
  const chip = (text,cls="") => element("span","tn-chip "+cls,text);
  const endpoint = item => item.server && item.port ? item.server+":"+item.port : "—";
  const scroll = node => node.scrollIntoView({block:"start",behavior:"instant"});
  const section = cls => element("fieldset",cls);
  const clearPrivate = area => {
    for (const el of area.querySelectorAll("input,textarea")) if (el.type !== "checkbox") el.value="";
  };
  function encoded(bytes) {
    let binary="";
    for (let i=0;i<bytes.length;i+=16384) binary += String.fromCharCode(...bytes.subarray(i,i+16384));
    bytes.fill(0);
    return btoa(binary);
  }

  function open(root, api, language, sync, applied) {
    if (page) return;
    const t = (ru,en) => language==="en" ? en : ru;
    const title = kind => types[kind] || t("Недоступен","Unavailable");
    const roleName = role => ({main:t("Основной","Primary"), backup:t("Резервный","Backup")})[role] ||
      t("Доп. резерв ","Standby ")+(role || "").replace(/\D/g,"");
    const ms = value => String(value)+t(" мс"," ms");
    const text = {
      key_in_use:t("Убедитесь, что ключ не используется на другом устройстве.","Make sure this key is unused on other devices."),
      key_reuse:t("Несколько туннелей используют один ключ. Одновременно можно запустить только один из них.",
        "Several tunnels share this key. Only one can run at a time."),
      conflict:t("Для этого адреса есть разные настройки. Проверьте выбранное подключение.",
        "This endpoint has several configurations. Check which one you selected."),
      experimental:t("Экспериментальный протокол Nexus v1. Нужен доступ по UDP.","Experimental Nexus v1 requires UDP connectivity."),
      vless_option:t("Часть параметров VLESS несовместима с Xray.","Some VLESS parameters are incompatible with Xray."),
      native_vless:t("Сохранена исходная ссылка VLESS. Используется тот же режим Xray, что и при настройке канала.",
        "The original VLESS link uses the Xray settings of the previously configured channel."),
      leaf_pin:t("Сертификат сверяется по отпечатку SHA-256.","The certificate is checked against its SHA-256 fingerprint."),
      mux_incompatible:t("Для этого транспорта недоступен multiplex.","This transport does not support multiplexing."),
      nexus_version:t("Версия Nexus не поддерживается.","Unsupported Nexus version."),
      nexus_extension:t("Неподдерживаемые параметры Nexus.","Unsupported Nexus options."),
      packet_encoding:t("Неизвестный формат пакетов.","Unsupported packet encoding."),
      passive_peer:t("Укажите Endpoint для каждого узла.","Set an endpoint for each peer."),
      missing:t("Исходная запись отсутствует или изменилась.","The original record is missing or changed."),
      same_ip:t("Один IPv4 и разные порты. При отказе сервера оба туннеля могут оказаться недоступны.",
        "Two ports on the same IPv4 address. A server outage could affect both tunnels."),
      swap:t("Туннели поменяются ролями. Их интерфейсы сохранятся.","Tunnels will exchange roles and keep their interfaces."),
      follow:t("Автозамена из подписки для заменённого туннеля отключится.",
        "Automatic subscription updates will stop for the replaced tunnel."),
      auto:t("Будет включён автоматический выбор канала.","Automatic channel selection will be enabled."),
      key:t("Проверьте, что этот ключ WG свободен на других устройствах.","Check that this WG key is unused on other devices."),
      tcp:t("Только TCP. Запросы UDP через этот туннель не пройдут.","TCP only. This tunnel cannot carry UDP."),
      nexus:t("Панель проверит подключение Nexus перед сменой роли.","Nexus connectivity will be checked before assignment."),
      plain:t("Соединение с прокси без TLS. Используйте доверенную сеть.","The proxy connection has no TLS. Use a trusted network.")
    };
    const explain = code => text[code] || t("Параметр требует проверки · ","Review this setting · ")+code;
    const cancelText = t("Отмена","Cancel");
    const addText = t("Добавить туннель","Add tunnel");
    const passLabel = t("Пароль администратора панели","Panel administrator password");
    const password = () => input("password",{autocomplete:"current-password",maxLength:256,required:true});
    const options = first => {
      const node=element("select");
      node.add(new Option(first,""));
      for (const [k,v] of Object.entries(types)) node.add(new Option(v,k));
      return node;
    };

    let alive=true, loading=false, data=null, mode="", timer=0, draft="", target="", latestTrial="";
    const header=section("tn-head");
    const count=element("span","tn-total");
    const area=section("tn-area");
    const banner=div("tn-banner");
    const message=div("tn-status");
    message.setAttribute("role","status");
    const list=section("tn-results");
    const filter=options(t("Все типы","All types"));
    filter.setAttribute("aria-label",t("Фильтр по типу","Filter by type"));
    const search=input("search",{placeholder:t("Имя, адрес или страна","Name, address or country"),maxLength:100});
    search.setAttribute("aria-label",t("Найти туннель","Find tunnel"));
    const rows=div("tn-items");
    const reload=button(t("Обновить","Refresh"),()=>run(refresh),"quiet");
    const add=button(addText,()=>start(),"tn-primary");
    const editor=button(t("Настроить пару","Edit pair"),()=>scroll(document.getElementById("config")),"quiet");
    header.append(div("tn-headline",element("h2","",t("Мои туннели","My tunnels"),count),
      div("tn-actions",editor,reload,add)),
      note(t("Добавьте туннели, проверьте связь и выберите основной и резервный. Сохранение не меняет маршруты.",
        "Add tunnels, test connectivity and choose a primary and a backup. Saving leaves routes unchanged.")));
    list.append(div("tn-search",search,filter),rows);
    root.replaceChildren(header,banner,area,message,list);
    area.hidden=list.hidden=banner.hidden=true;
    root.hidden=false;
    const announce=(msg="",ok=null)=>{
      message.textContent=msg;
      message.dataset.ok=ok==null?"":String(ok);
    };
    const show = (name,...body) => {
      clearPrivate(area);
      area.replaceChildren(...body);
      area.hidden=!name;
      mode=name;
      list.hidden=!data || Boolean(name);
      header.hidden=Boolean(name);
      if (name) scroll(root);
    };
    function enable() {
      const pending=Boolean(data?.trial);
      header.disabled=area.disabled=list.disabled=loading;
      add.disabled=editor.disabled=pending || !data;
      banner.querySelectorAll("fieldset").forEach(box=>box.disabled=loading);
      root.setAttribute("aria-busy",String(loading));
    }
    function later() {
      clearTimeout(timer);
      if (alive && data?.trial) timer=setTimeout(()=>run(refresh,true),2500);
    }
    async function run(fn, quiet=false) {
      if (!alive || loading) return;
      clearTimeout(timer);
      if (!quiet) announce();
      loading=true;
      enable();
      try {
        await fn();
      } catch (error) {
        if (!alive) return;
        announce(error.message || t("Операция не выполнена.","Operation failed."),false);
        if (!quiet) message.scrollIntoView({block:"nearest"});
        if (error.status===409 && mode!=="add") {
          if (mode) { draft=""; target=""; show(""); }
          await refresh().catch(()=>{});
        }
      } finally {
        if (alive) { loading=false; enable(); later(); }
      }
    }
    async function refresh() {
      const state=await api("tunnels");
      if (!alive || !state) return;
      data=state;
      const trial=state.trial;
      const ended=latestTrial && !trial;
      if (trial && mode) { show(""); draft=""; }
      latestTrial=trial?.id || "";
      sync(state.items.map(i=>({id:i.id,available:i.available,
        label:[i.name,title(i.type),endpoint(i),i.role && roleName(i.role)].filter(Boolean).join(" · ")})),Boolean(trial));
      banner.replaceChildren();
      if (trial) trialBox(trial);
      else if (state.attached) {
        banner.append(warning(t("Трафик сейчас передаёт группа. Для смены ролей отключите её привязку к TUN в «Подключениях».",
          "A group currently handles traffic. Detach it from the TUN in Connections before assigning roles.")));
      } else if (state.same_ip) banner.append(note(text.same_ip));
      if (!state.wan || !state.rail) banner.append(warning(t("Для проверки и назначения укажите WAN и маршрут UniFi.",
        "Select a WAN and a UniFi route before testing or assigning tunnels.")));
      banner.hidden=!banner.childNodes.length;
      draw();
      if (ended) {
        applied();
        announce(t("Пробный период завершён. Проверьте текущие назначения.","The trial ended. Check current assignments."));
      }
    }
    function updateLive(state) {
      // The panel already receives monitor samples. Keep form input, focus,
      // filtering, expanded warnings and the scroll position untouched.
      if (!alive || !data || mode || loading || data.trial || state.role!=="admin") return;
      const changed=["main","backup"].some(key=>{
        const current=data.items.find(i=>i.role===key);
        const remote=state[key];
        return (current?.server||"")!==(remote?.host||"") ||
          (current?.port||0)!==(remote?.port||0) || (current && state.tun_devices?.[key] && state.tun_devices[key]!==current.device);
      });
      if (changed || (state.running && Boolean(state.connection_group)!==data.attached)) return run(refresh,true);
      for (const item of data.items) {
        if (!item.assigned) continue;
        const actual=state.running && !data.attached;
        item.active=Boolean(actual && state.active===item.device);
        item.ms=actual ? state[item.role]?.ms : null;
        const node=Array.from(rows.children).find(row=>row.dataset.uid===item.id);
        if (!node) continue;
        const old=node.querySelector(".tn-live");
        if (item.active && !old) node.querySelector(".tn-identity").append(chip(t("В работе","Active"),"tn-live"));
        if (!item.active) old?.remove();
        node.querySelector(".tn-check").replaceWith(checkLine(item));
      }
    }
    function draw() {
      if (!data) return;
      list.hidden=Boolean(mode);
      const query=search.value.trim().toLocaleLowerCase();
      const items=data.items.filter(i=>(!filter.value || i.type===filter.value) &&
        [i.name,i.direction,i.country,endpoint(i),title(i.type),i.role && roleName(i.role)].join(" ").toLocaleLowerCase().includes(query));
      count.textContent=items.length===data.items.length ? String(items.length) : items.length+" / "+data.items.length;
      rows.replaceChildren(...items.map(row));
      if (!items.length) rows.append(note(data.items.length ? t("Совпадений нет.","No matching tunnels.") :
        t("Добавьте первый туннель по ссылке, файлу или вручную.","Add your first tunnel using a link, a file or manual settings.")));
    }
    search.oninput=filter.onchange=()=>{draw(); rows.scrollTop=0;};
    function checkLine(item) {
      const result=item.check || {};
      const content=div("tn-check");
      if (item.assigned && item.ms!=null) content.append(element("span","tn-good",t("На линии · ","Online · ")+ms(item.ms)));
      if (result.time) {
        const stamp=new Date(result.time*1000).toLocaleTimeString(language,{hour:"2-digit",minute:"2-digit",second:"2-digit"});
        const title=result.ok ? t("Доступен","Reachable") : t("Нет связи","Unreachable");
        const line=[title,result.ms!=null?ms(result.ms):"",result.exit,stamp].filter(Boolean).join(" · ");
        content.append(element("span",result.ok?"tn-good":"tn-bad",line));
      }
      if (!content.childNodes.length) content.textContent=item.available ? t("Нет замера","Untested") : t("Запуск недоступен","Unavailable");
      return content;
    }
    function row(item) {
      const isBusy=Boolean(data.trial), disabled=!item.available || isBusy || !data.wan;
      const identity=div("tn-identity",element("strong","",item.name),item.role ? chip(roleName(item.role),"tn-role") : null,
        item.active ? chip(t("В работе","Active"),"tn-live") : null);
      const details=div("tn-column",identity,div("tn-details",title(item.type),
        ...[item.country,item.direction,item.pinned?"SHA-256":"",!item.udp?"TCP only":""].filter(Boolean).map(val=>chip(val))),
        element("code","tn-endpoint",endpoint(item)));
      const flags=[...new Set([...item.blocked,...item.warnings].filter(code=>code!=="leaf_pin"))];
      if (item.retained) details.append(note(t("Сохранён для маршрута или отката.","Retained for routing or rollback.")));
      if (!item.available && !flags.length) details.append(warning(t("Проверьте наличие модуля.","Check the transport module.")));
      if (flags.length) details.append(element("details","tn-notes",
        element("summary","",item.blocked.length ? t("Запуск заблокирован","Cannot start") : t("Особенности","Details")),
        ...flags.map(code=>note(explain(code)))));
      const check=button(t("Проверить","Test"),()=>run(async()=>{
        check.textContent=t("Проверяю…","Testing…");
        announce(t("Проверяем без смены маршрута · ","Testing without changing the route · ")+item.name);
        try {
          const result=await api("tunnels/probe",{id:item.id,rev:data.rev});
          if (!alive || !result) return;
          await refresh();
          announce(item.name+" · "+(result.ok?t("Связь есть","Reachable"):t("Нет связи","Unreachable"))+
            (result.ms==null?"":" · "+ms(result.ms)),result.ok);
        } finally { check.textContent=t("Проверить","Test"); }
      }),"tn-test");
      check.disabled=disabled || Boolean(data.attached && item.role);
      const actions=div("tn-actions",check);
      for (const role of ["main","backup"]) {
        if (item.role===role) continue;
        const label=role==="main"?t("Сделать основным","Make primary"):t("Сделать резервным","Make backup");
        const assign=button(label,()=>review({[role]:item.id}),role==="main"?"tn-minor tn-main":"tn-minor tn-backup");
        assign.disabled=disabled || data.attached || !data.rail ||
          (role==="backup" && (!data.roles.main || (!data.roles.backup && item.role==="main")));
        if (role==="backup" && assign.disabled && !disabled && !data.roles.backup)
          assign.title=t("Сначала выберите другой основной туннель.","Choose a different primary first.");
        actions.append(assign);
      }
      if (!isBusy && item.type!=="unavailable") {
        actions.append(button(t("Переименовать","Rename"),()=>edit(item,false),"quiet tn-rename"));
        if (item.removable) actions.append(button(t("Удалить","Remove"),()=>edit(item,true),"quiet tn-remove"));
      }
      const node=element("article","tn-row",details,checkLine(item),actions);
      node.dataset.uid=item.id;
      node.dataset.type=item.type;
      if (item.role) node.dataset.role=item.role;
      return node;
    }
    function back() {
      if (loading) return;
      announce();
      target="";
      show("");
      scroll(root);
    }
    const cancel=()=>button(cancelText,back,"quiet");
    function edit(item,remove) {
      const label=remove? t("Удалить туннель","Remove tunnel") : t("Переименовать туннель","Rename tunnel");
      const entry=remove ? password() : input("text",{maxLength:70,value:item.name,required:true});
      const save=button(remove?t("Удалить","Remove"):t("Сохранить","Save"),()=>run(async()=>{
        if (!entry.value.trim()) throw Error(remove?passLabel:t("Введите название туннеля.","Enter a tunnel name."));
        const params={id:item.id,rev:data.rev};
        if (remove) params.password=entry.value;
        else params.label=entry.value.trim();
        if (remove) entry.value="";
        const result=await api(remove?"tunnels/remove":"tunnels/rename",params);
        if (!alive || !result) return;
        if (search.value && !remove) search.value="";
        show("");
        await refresh();
        announce(remove?t("Туннель удалён.","Tunnel removed."):t("Название сохранено.","Name saved."),true);
      }),remove?"tn-danger":"tn-primary");
      announce();
      show("edit",heading(label),note(item.name+" · "+title(item.type)+" · "+endpoint(item)),
        field(remove?passLabel:t("Новое имя","New name"),entry),div("tn-actions",save,cancel()));
      entry.focus();
    }

    // Only the server parses or validates transport settings. Manual entry uses the
    // same input formats as files and pasted links and never writes to web storage.
    function manual(kind, box) {
      const isWG=["wireguard","amneziawg"].includes(kind);
      const isHY=kind==="hysteria2", h3=kind==="nexus";
      const server=input("text",{required:true,maxLength:253,placeholder:"vpn.example.org"});
      const port=input("number",{required:true,min:1,max:65535,value:isWG?"51820":kind==="socks5"?"1080":kind==="http"?"8080":"443"});
      box.append(div("pair",field(t("Сервер","Server"),server),field(t("Порт","Port"),port)));
      const user=input("text",{maxLength:255});
      const secret=input("password",{required:isWG || isHY || h3,maxLength:isHY?2048:255});
      const sni=input("text",{maxLength:253});
      const pin=input("text",{maxLength:96});
      const self=input("checkbox");
      const ca=element("textarea");
      ca.spellcheck=false; ca.rows=3; ca.autocomplete="off"; ca.maxLength=4096;
      const addr=input("text",{required:true,placeholder:"10.0.0.2/32"});
      const peer=input("text",{required:true,maxLength:44});
      const psk=input("password",{maxLength:44});
      const allowed=input("text",{required:true,value:"0.0.0.0/0, ::/0"});
      const extra=element("textarea");
      extra.rows=4; extra.spellcheck=false; extra.autocomplete="off";
      extra.placeholder="Jc = …\nJmin = …\nJmax = …\nS1 = …";
      if (isWG) {
        box.append(field("Address",addr),field("PrivateKey",secret),field("PublicKey · Peer",peer),
          field("PresharedKey · "+t("необязательно","optional"),psk),field("AllowedIPs",allowed));
        if (kind==="amneziawg") {
          extra.required=true;
          box.append(field(t("Параметры AmneziaWG из [Interface]","AmneziaWG options from [Interface]"),extra));
        }
      } else if (isHY || h3) {
        box.append(field(h3?t("Токен устройства","Device token"):"Auth",secret),field("SNI",sni));
        if (isHY) box.append(field("pinSHA256",pin),element("label","tn-ack",self,
          t("Самоподписанный сертификат с обязательным pinSHA256","Self-signed certificate with mandatory pinSHA256")));
        else box.append(field(t("Сертификат CA в PEM, если нужен","CA certificate in PEM, if needed"),ca),
          field(t("SHA-256 сертификата CA, если нужен","CA certificate SHA-256, if needed"),pin));
      } else box.append(field(t("Пользователь, если нужен","Username, if needed"),user),
        field(t("Пароль, если нужен","Password, if needed"),secret));
      return ()=>{
        for (const control of box.querySelectorAll("input,textarea")) if ((control.required && !control.value.trim()) ||
            (control.type==="number" && (!Number.isInteger(control.valueAsNumber) || control.valueAsNumber<1 || control.valueAsNumber>65535)))
          throw Error(t("Заполните обязательные поля и проверьте порт.","Complete the required fields and check the port."));
        const host=server.value.trim(), addrPort=host+":"+port.valueAsNumber;
        if (!/^[\p{Letter}\p{Number}.-]+$/u.test(host))
          throw Error(t("Укажите IPv4 или имя сервера без порта.","Enter an IPv4 address or host name without a port."));
        if (isWG) {
          const opts=extra.value.trim();
          if (opts && opts.split(/\r?\n/).some(line=>line.trim() && !/^\s*(?:Jc|Jmin|Jmax|[SHI]\d+)\s*=/i.test(line)))
            throw Error(t("Вставьте параметры J, S, H и I или загрузите полный файл.","Paste J, S, H and I settings or use the complete file."));
          return ["[Interface]","PrivateKey = "+secret.value.trim(),"Address = "+addr.value.trim(),opts,
            "[Peer]","PublicKey = "+peer.value.trim(),psk.value.trim() && "PresharedKey = "+psk.value.trim(),
            "Endpoint = "+addrPort,"AllowedIPs = "+allowed.value.trim()].filter(Boolean).join("\n");
        }
        if (isHY) return JSON.stringify({server:addrPort,auth:secret.value,tls:{
          sni:sni.value.trim(),insecure:self.checked,pinSHA256:pin.value.trim()}});
        if (h3) return JSON.stringify({protocol:"nexus",host,port:port.valueAsNumber,sni:sni.value.trim(),
          token:secret.value.trim(),ca:ca.value.trim(),pin:pin.value.trim()});
        if (Boolean(user.value)!==Boolean(secret.value))
          throw Error(t("Укажите логин и пароль вместе.","Enter both username and password."));
        const auth=user.value ? encodeURIComponent(user.value)+":"+encodeURIComponent(secret.value)+"@" : "";
        return kind+"://"+auth+addrPort;
      };
    }
    function start(role="") {
      if (loading || !data || data.trial) return;
      announce();
      target=role;
      const kind=options(t("Распознать автоматически","Auto-detect"));
      kind.className="tn-kind";
      const label=input("text",{maxLength:70,placeholder:t("Например, Берлин 1","For example, Berlin 1")});
      label.className="tn-name";
      const files=input("file",{multiple:true,accept:".zip,.txt,.conf,.json,.yaml,.yml,.ini,.bundle,.crt,.pem,.b64"});
      const folder=input("file",{multiple:true});
      folder.setAttribute("webkitdirectory","");
      const raw=element("textarea","tn-raw");
      raw.rows=5; raw.maxLength=262144; raw.spellcheck=false; raw.autocomplete="off";
      const hint=note("");
      const paste=section("tn-paste"), fields=section("tn-manual");
      const switcher=div("switch");
      const quick=button(t("Ссылка или файл","Link or file"),()=>toggle(false));
      const enter=button(t("Ввести вручную","Enter manually"),()=>toggle(true));
      switcher.append(quick,enter);
      let build;
      function toggle(useFields) {
        fields.disabled=fields.hidden=!useFields;
        paste.disabled=paste.hidden=useFields;
        quick.setAttribute("aria-pressed",String(!useFields));
        enter.setAttribute("aria-pressed",String(useFields));
        if (useFields && !build) build=manual(kind.value,fields);
      }
      function change() {
        clearPrivate(fields);
        fields.replaceChildren();
        build=null;
        switcher.hidden=!kind.value || kind.value==="vless";
        toggle(false);
        const sample={vless:"vless://…  ·  Xray JSON",nexus:"Nexus v1 · JSON", amneziawg:"[Interface]\n…\n[Peer]\n…",
          wireguard:"[Interface]\n…\n[Peer]\n…",hysteria2:"hysteria2://…  ·  hy2://…  ·  JSON / YAML",
          socks5:"socks5://…",http:"http://…",https:"https://…"};
        raw.placeholder=sample[kind.value] || t("Вставьте ссылку, конфигурацию или несколько ссылок по одной в строке",
          "Paste a configuration, a link or multiple links, one per line");
        const detail={wireguard:text.key_in_use,amneziawg:text.key_in_use,nexus:text.experimental,
          http:text.tcp+" "+text.plain,https:text.tcp,socks5:text.plain};
        hint.textContent=detail[kind.value] || "";
        hint.hidden=!hint.textContent;
      }
      kind.onchange=change;
      change();
      paste.append(field(t("Ссылка или конфигурация","Link or configuration"),raw),
        div("tn-duo",field(t("Файлы или ZIP","Files or ZIP"),files),field(t("Папка","Folder"),folder)),
        note(t("До 128 файлов и 2 МиБ суммарно. Можно загрузить несколько туннелей сразу.",
          "Up to 128 files, 2 MiB total. You can add several tunnels at once.")));
      const preview=button(t("Проверить данные","Review settings"),()=>run(async()=>{
        const sources=fields.hidden?[...files.files,...folder.files]:[];
        const bytes=new TextEncoder().encode(fields.hidden?raw.value.trim():build());
        if (!sources.length && !bytes.length) throw Error(t("Вставьте конфигурацию или выберите файл.","Paste settings or choose a file."));
        if (sources.length+(bytes.length?1:0)>128 || sources.reduce((n,f)=>n+f.size,bytes.length)>2097152)
          throw Error(t("Допускается до 128 файлов и 2 МиБ.","Use up to 128 files and 2 MiB total."));
        const items=[];
        for (const file of sources) {
          const content=new Uint8Array(await file.arrayBuffer());
          if (!alive) return;
          items.push({name:file.webkitRelativePath||file.name,data:encoded(content)});
        }
        if (bytes.length) items.push({name:"tunnel.txt",data:encoded(bytes)});
        const result=await api("tunnels/preview",{kind:kind.value,label:label.value.trim(),files:items});
        if (!result) return;
        if (!alive) {api("tunnels/cancel",{token:result.token}).catch(()=>{});return;}
        draft=result.token;
        previewItems(result);
      }),"tn-primary tn-preview");
      show("add",heading(addText),div("tn-duo",field(t("Тип туннеля","Tunnel type"),kind),
        field(t("Название (необязательно)","Name (optional)"),label)),
        hint,switcher,paste,fields,div("tn-actions",preview,cancel()));
      kind.focus({preventScroll:true});
    }
    function previewItems(info) {
      const preview=div("tn-preview-items");
      for (const i of info.items) {
        const flags=[...new Set([...i.warnings,...i.blocked])];
        preview.append(div("tn-preview-item",element("strong","",i.name),note(title(i.type)+" · "+endpoint(i)),
          ...flags.map(code=>note(explain(code))), i.blocked.length?warning(t("Сохранится без возможности запуска.","Will be saved with startup blocked.")):null));
      }
      const close=button(cancelText,()=>run(async()=>{
        await api("tunnels/cancel",{token:draft});
        draft=""; target=""; show("");
      }),"quiet");
      const save=button(t("Сохранить","Save"),()=>run(async()=>{
        const result=await api("tunnels/save",{token:draft});
        if (!result || !alive) return;
        draft="";
        show("");
        search.value=filter.value="";
        await refresh();
        const item=info.items.length===1 && data.items.find(s=>s.id===info.items[0].id);
        const role=target;
        target="";
        if (item?.available && role) {
          const select=document.querySelector("#"+role+"-editor .saved-list");
          select.value=item.id;
          select.dispatchEvent(new Event("change",{bubbles:true}));
          scroll(document.getElementById("config"));
        } else {
          const added=item && Array.from(rows.children).find(row=>row.dataset.uid===item.id);
          if (added) {
            added.classList.add("tn-added");
            rows.scrollTop+=added.getBoundingClientRect().top-rows.getBoundingClientRect().top-10;
          } else rows.scrollTop=0;
          scroll(root);
        }
        announce(t("Добавлено туннелей · ","Tunnels added · ")+result.added+
          (result.added?"":t(" · Уже в списке"," · Already saved")),true);
      }),"tn-primary tn-save");
      show("preview",heading(t("Проверьте туннели","Review tunnels")),
        note(t("Новых · ","New · ")+info.added+t("  /  Найдено · ","  /  Found · ")+info.items.length),
        note(t("Локальные порты останутся закрыты. Для запуска назначьте роль после сохранения.",
          "Local ports stay closed. Assign a role after saving to activate a tunnel.")),
        preview,div("tn-actions",save,close));
    }
    function review(choices) {
      if (!data || mode || data.trial || loading) {
        scroll(root);
        return;
      }
      return run(async()=>{
        const params={rev:data.rev,choices};
        scroll(root);
        announce(t("Проверяем назначения…","Checking assignments…"));
        const info=await api("tunnels/plan",params);
        if (!alive || !info) return;
        announce();
        const comparison=div("tn-plan");
        const describe=(server,uid)=>{
          if (!server) return "—";
          const source=data.items.find(i=>i.id===uid);
          return [source?.name,source?title(source.type):server.type,server.host+":"+server.port].filter(Boolean).join(" · ");
        };
        for (const role of ["main","backup"]) {
          const before=data.roles[role];
          const other=role==="main"?"backup":"main";
          const next=choices[role] || (info.warnings.includes("swap") && choices[other]===before ? data.roles[other] : before);
          comparison.append(div("tn-comparison",element("strong","",roleName(role)),
            note(t("Сейчас · ","Current · ")+describe(info.before[role],before)),
            div("tn-next",t("Будет · ","Proposed · ")+describe(info.after[role],next))));
        }
        const secret=password(), ack=input("checkbox");
        const apply=button(t("Применить на пробу","Start trial"),()=>run(async()=>{
          if (!secret.value || !ack.checked) return;
          const body={...params,ack:true,password:secret.value,stamp:info.stamp,review:info.review};
          secret.value="";
          ack.checked=false;
          ready();
          const response=await api("tunnels/apply",body);
          if (!response || !alive) return;
          latestTrial=response.trial.id;
          show("");
          search.value=filter.value="";
          applied();
          trialBox(response.trial);
          banner.hidden=false;
          await refresh();
          scroll(root);
        }),"tn-primary tn-apply");
        function ready() {apply.disabled=!secret.value || !ack.checked;}
        secret.oninput=ack.onchange=ready;
        ready();
        const notes=[...info.warnings];
        if (info.required.some(r=>["socks5","http"].includes(data.items.find(i=>i.id===choices[r])?.type))) notes.push("plain");
        show("review",heading(t("Назначения туннелей","Tunnel assignments")),comparison,
          note(info.wan+" · "+info.ips.join(" / ")),...notes.map(k=>warning(explain(k))),
          note(t("Соединения могут прерваться. После запуска подтвердите результат за "+info.timeout+" с. Без подтверждения вернутся прежние настройки.",
            "Connections may be interrupted. Confirm within "+info.timeout+" s of applying or the previous settings will be restored.")),
          field(passLabel,secret),element("label","tn-ack",ack,t("Я проверил назначения и разрешаю смену маршрута.",
            "I reviewed the assignments and allow the route change.")),div("tn-actions",apply,cancel()));
      });
    }
    function trialBox(trial) {
      const finish=action=>run(async()=>{
        const result=await api("tunnels/"+action,{id:trial.id});
        if (!result || !alive) return;
        latestTrial="";
        await refresh();
        applied();
        announce(result.confirmed?t("Назначения подтверждены.","Assignments confirmed."):
          t("Возвращены прежние назначения.","Previous assignments restored."),true);
      });
      const keep=button(t("Подтвердить","Confirm"),()=>finish("confirm"),"tn-primary tn-confirm");
      keep.disabled=!trial.ready || !trial.remaining;
      const undo=button(t("Вернуть как было","Revert"),()=>finish("revert"),"tn-minor tn-revert");
      const reason={
        refresh:t("Служба применяет новые настройки. Проверка начнётся автоматически.","Applying new settings. Checks will start automatically."),
        changed:t("Настройки изменились. Верните прежние роли и повторите выбор.","Settings changed. Revert and select the tunnels again."),
        route:t("Роутер не подтвердил маршрут. Проверьте правило UniFi и диагностику в разделе «Маршрутизация».","Route not verified. Check your UniFi policy and Routing diagnostics."),
        guard:t("Защита от выхода в обход VPN ещё не подтверждена. Проверьте Kill Switch и состояние маршрута.","Leak protection is not verified. Check the kill switch and route status."),
        busy:t("Сейчас действует другой режим трафика или проверка. Дождитесь их завершения.","Another traffic mode or test is active. Wait for it to finish."),
        inactive:t("Активный туннель ещё не выбран. Дождитесь проверки связи.","No active tunnel yet. Waiting for the connectivity check."),
        start_main:t("Запускается основной туннель.","Starting the primary tunnel."),
        start_backup:t("Запускается резервный туннель.","Starting the backup tunnel."),
        probe_main:t("Основной туннель пока не ответил на проверку HTTPS. Если связь не появится, выберите другой основной.","No HTTPS response from the primary tunnel yet. If this continues, choose another primary."),
        probe_backup:t("Резервный туннель пока не ответил на проверку HTTPS. Если связь не появится, выберите другой резервный.","No HTTPS response from the backup tunnel yet. If this continues, choose another backup."),
        expired:t("Время вышло. Восстанавливаются прежние роли.","Time expired. Restoring the previous roles.")
      };
      const box=section("tn-trial");
      box.append(heading(t("До автоматического отката · ","Automatic rollback in ")+trial.remaining+t(" с"," s")),
        note(trial.ready ? t("Связь и защита маршрута проверены. Подтвердите результат.","Connectivity and route protection verified. Confirm to keep changes.") :
          (reason[trial.waiting] || t("Ждём связи через выбранные туннели и проверки защиты маршрута.","Waiting for tunnel connectivity and route protection."))),
        div("tn-actions",keep,undo));
      banner.replaceChildren(box);
    }
    function close() {
      alive=false;
      clearTimeout(timer);
      clearPrivate(root);
      if (draft && !loading) api("tunnels/cancel",{token:draft}).catch(()=>{});
      draft="";
      data=null;
      root.hidden=true;
      root.replaceChildren();
      document.getElementById("config").removeAttribute("data-trial");
    }
    page={close,start,review,updateLive,refresh:()=>run(refresh)};
    announce(t("Загружаем туннели…","Loading tunnels…"));
    root.classList.add("tn-loading");
    run(async()=>{
      try { await refresh(); announce(); }
      finally { if (alive) root.classList.remove("tn-loading"); }
    },true);
  }
  window.UDRTunnels={
    open,
    add:role=>page?.start(role),
    review:choices=>page?.review(choices),
    updateLive:data=>page?.updateLive(data),
    refresh:()=>page?.refresh(),
    close:()=>{page?.close(); page=null;}
  };
})();
