// Optional administrator page. The only persisted state lives on the appliance.
window.UDRConnections = (() => {
  "use strict";
  let release;
  function close() {
    if (release) release();
    release = null;
  }
  function open(root, api, language) {
    close();
    const t = (ru, en) => language === "en" ? en : ru;
    let valid = true, busy = false, snapshot, mode = "list", timer, query = "", kind = "", logID = "";
    let requestID = 0, filter, protocol, previewToken, fileCount = 0;
    const node = (tag, cls, ...children) => {
      const n = document.createElement(tag);
      if (cls) n.className = cls;
      n.append(...children.filter(x => x !== null && x !== undefined));
      return n;
    };
    const div = (cls,...args) => node("div",cls,...args);
    const heading = s => node("h2","",s);
    const note = s => node("p","cx-note",s);
    const strong = s => node("strong","",s);
    const pill = (text,cls="") => node("span","cx-pill "+cls,text);
    const field = (label,control) => node("label","cx-field",label,control);
    const line = (...nodes) => div("cx-line",...nodes);
    const cols = (...nodes) => div("cx-cols",...nodes);
    const actions = (...nodes) => div("cx-actions",...nodes);
    const code = s => node("code","cx-code",s);
    const row = (label, value) => div("cx-pair",node("span","",label),strong(value));
    const input = (value="",type="text") => {
      const n = node("input");
      n.type = type; n.value = value;
      n.autocomplete = type === "password" ? "new-password" : "off";
      n.spellcheck = false;
      return n;
    };
    const check = (text,on) => {
      const n = input("","checkbox");
      n.checked = Boolean(on);
      return [n,node("label","cx-check",n,text)];
    };
    const select = (options,value) => {
      const s = node("select");
      for (const [k,v] of options) s.add(new Option(v,k));
      s.value = String(value);
      if (s.selectedIndex < 0 && options.length) s.selectedIndex = 0;
      return s;
    };
    const bytes = n => {
      if (!Number.isFinite(n)) return "—";
      const i = Math.min(4,Math.floor(Math.log(Math.max(n,1))/Math.log(1024)));
      return (n/1024**i).toFixed(i ? 1 : 0)+" "+["B","KiB","MiB","GiB","TiB"][i];
    };
    const when = ts => ts ? new Date(ts*1000).toLocaleString(language === "en" ? "en-GB" : "ru-RU") : "—";
    const age = ts => {
      if (!ts) return "—";
      const n = Math.max(0,Math.floor(Date.now()/1000-ts));
      return [Math.floor(n/3600), Math.floor(n%3600/60),n%60].map(k=>String(k).padStart(2,"0")).join(":");
    };
    const names = {direct:"Direct WAN",amneziawg:"AmneziaWG",wireguard:"WireGuard",vless:"VLESS",
      hysteria2:"Hysteria 2",socks5:"SOCKS5",http:"HTTP",https:"HTTPS",nexus:"Nexus QUIC / HTTP/3"};
    const messages = {
      key_in_use:t("Проверьте, что этот ключ WG не используется на другом устройстве.","Check that no other device is using this WG key."),
      key_reuse:t("Этот ключ есть в нескольких профилях. Их нельзя использовать одновременно.","This key is in multiple profiles. Only one can run at a time."),
      conflict:t("Разные учётные данные или параметры безопасности. Профили оставлены отдельно.","Credentials or security settings differ. Profiles remain separate."),
      experimental:t("Экспериментальный Nexus v1. Подключается вручную в разделе «Туннели».","Experimental Nexus v1. Connect manually under Tunnels."),
      nexus_auto:t("Разрешено автоматическое переключение на проверенный Nexus.","Automatic switching to a verified Nexus connection is enabled."),
      vless_option:t("Часть настроек VLESS несовместима с этим Xray. Оригинал сохранён.","This Xray cannot use every option in the saved VLESS profile."),
      leaf_pin:t("Проверяется SHA-256 сертификата.","SHA-256 certificate pin required."),
      nexus_version:t("Версия Nexus не поддерживается.","Unsupported Nexus version."),
      nexus_extension:t("Ожидается совместимый модуль Nexus.","Waiting for a compatible Nexus module."),
      unknown_field:t("Неизвестные параметры сохранены. Запуск заблокирован.","Unknown fields retained. Launch blocked."),
      packet_encoding:t("Этот тип упаковки пакетов не поддерживается.","Unsupported packet encoding."),
      mux_incompatible:t("Режим multiplex несовместим с транспортом.","Multiplex is incompatible with this transport."),
      passive_peer:t("Укажите Endpoint для каждого узла.","Each peer needs an endpoint."),
      disconnect:t("Текущие сеансы этой группы могут прерваться.","Current sessions in this group may disconnect."),
      unauthenticated:t("Любое устройство в разрешённой подсети сможет использовать порт без пароля.","Any device on the allowed subnet can use this port without a password."),
      direct:t("Трафик пойдёт напрямую через WAN роутера.","Traffic will leave directly on the router WAN."),
      pbr:t("Существующий одиночный TUN начнёт использовать эту группу.","The existing single-channel TUN will use this group."),
      ingress:t("Правила выбранной VLAN действуют в обоих семействах IP. При недоступном туннеле совпавший трафик блокируется.",
        "VLAN rules apply to both IP families. Matching traffic is blocked when the tunnel is unavailable."),
      unavailable:t("Нет рабочего выхода","No working exit"),
      engine:t("Ошибка запуска рабочего процесса","Worker unavailable"),
      network:t("Проверьте LAN и WAN","Check LAN and WAN"),
      nexus:t("Сначала подключите Nexus в разделе «Туннели».","Connect Nexus under Tunnels first."),
      three_failures:t("Три неудачные проверки","Three failed checks"),
      recovered:t("Основной выход стабилен 120 с","Preferred exit stable for 120 s"),
      reachable:t("Связь восстановлена","Connectivity restored"),
      latency:t("Меньше задержка","Lower latency"),
      stable:t("Стабильнее соединение","Better stability"),
      started:t("Клиент запущен","Client started"),
      disabled:t("Клиент остановлен","Client stopped"),
      stopped:t("Потерян процесс","Worker exited"),
      engine_failed:t("Не удалось запустить клиент","Worker failed to start")
    };
    const describe = key => messages[key] || t("Требуется проверка параметра ","Review option ")+key;
    const info = node("div","cx-flash");
    info.setAttribute("role","status"); info.hidden = true;
    const stage = div("cx-stage"), pending = div("cx-trial");
    pending.hidden = true;
    root.replaceChildren(pending,info,stage);
    function announce(text="",error=false) {
      info.textContent = text; info.hidden = !text;
      info.classList.toggle("cx-error",error);
      if (error) info.scrollIntoView({block:"nearest"});
    }
    const button = (label, fn, cls="cx-sub") => {
      const b = node("button", cls,label); b.type="button";
      b.addEventListener("click",async () => {
        if (!valid || busy) return;
        busy = true;
        b.disabled = true;
        announce();
        try { await fn(); }
        catch(e) { if (valid) announce(e.message || t("Операция не выполнена","Operation failed"), true); }
        finally {
          busy = false;
          if (b.isConnected) {
            b.disabled = false;
            b.validate?.();
          }
        }
      });
      return b;
    };
    const main = (label, fn) => button(label, fn,"cx-primary");
    const endpoint = item => item?.server ? (item.server.includes(":")?"["+item.server+"]":item.server)+":"+item.port : "—";
    const profile = id => id==="direct" ? snapshot.direct : snapshot.items.find(p=>p.id===id);
    const label = item => item ? names[item.type]+(item.variant?" · "+item.variant.toUpperCase():"") : "—";
    function section(kind,...els) {
      mode = kind; stage.replaceChildren(...els);
      if (kind!=="list") stage.scrollIntoView({block:"start"});
    }
    async function refresh(back=false) {
      const seq = ++requestID;
      const view = await api("connections");
      if (!valid || !view || seq!==requestID) return;
      const changed = snapshot?.rev!==view.rev;
      snapshot=view;
      showTrial();
      if (back || mode==="list" && (changed || !filter)) list();
      else if (mode==="list" && !stage.querySelector(".cx-list")?.contains(document.activeElement)) renderGroups();
      if (mode==="log") logs(logID);
    }
    const cancel = () => button(t("Назад","Back"),()=>refresh(true),"quiet");
    function showTrial() {
      const trial = snapshot.trial;
      pending.hidden=!trial;
      if (!trial) { pending.replaceChildren(); return; }
      const finish = async accept => {
        const res=await api("connections/"+(accept?"confirm":"revert"),{id:trial.id});
        if (!res || !valid) return;
        await refresh(true);
        announce(res.confirmed?t("Изменения сохранены","Settings confirmed"):t("Прежние настройки восстановлены","Previous settings restored"));
      };
      pending.replaceChildren(div("",strong(t("Проверка настроек","Testing settings")),
        note(t("Автоматический возврат через ","Automatic rollback in ")+trial.seconds+t(" с"," s"))),
        actions(main(t("Подтвердить","Confirm"),()=>finish(true)),button(t("Вернуть","Revert"),()=>finish(false))));
    }
    function table(headers,rows) {
      const body=node("tbody");
      for (const cells of rows) body.append(node("tr","",...cells.map(value=>node("td","",value))));
      const wrapper=div("cx-table",node("table","",node("thead","",node("tr","",...headers.map(h=>node("th","",h)))),body));
      wrapper.tabIndex=0;
      return wrapper;
    }
    function list() {
      const enabled=snapshot.groups.filter(g=>g.enabled);
      const n=snapshot.items.length;
      const total=snapshot.groups.filter(g=>g.id!=="direct-wan").length;
      const summary=div("box cx-summary",line(div("",heading(t("Группы и выходы","Groups and exits")),
        note(t("Профили выбираются независимо для каждого направления.","Select a transport independently for each destination."))),
        main(t("Импортировать","Import"),importer)),
        div("cx-stats",row(t("Группы","Groups"),total),row(t("Профили","Profiles"),n),
          row(t("Включено","Enabled"),enabled.length),row(t("Порты LAN","LAN ports"),enabled.reduce((v,g)=>v+g.ports.length,0))));
      const options=[[0,t("Все протоколы","All transports")],...Object.entries(names)];
      protocol=select(options,kind||0);filter=input(query,"search");
      filter.placeholder=t("Поиск по группе, стране или адресу","Group, country or address");
      filter.setAttribute("aria-label",t("Поиск","Search"));
      protocol.setAttribute("aria-label",t("Протокол","Transport"));
      filter.oninput=()=>{query=filter.value;renderGroups();};
      protocol.onchange=()=>{kind=protocol.value==="0"?"":protocol.value;renderGroups();};
      const undo=button(t("Откатить изменение","Undo change"),()=>plan("",{},true));
      undo.disabled=!snapshot.undo||!!snapshot.trial;
      const tools=div("cx-tools",filter,protocol,button(t("Сравнить","Compare"),compare),undo);
      const caps=node("details","box cx-caps",node("summary","",t("Модули и версии","Engines and versions")));
      caps.append(table([t("Протокол","Transport"),t("Движок","Engine"),t("Состояние","State")],
        Object.entries(snapshot.engines).map(([k,v])=>[names[k],v.name+(v.version?" · "+v.version:""),
            v.available?(v.experimental?t("Экспериментальный","Experimental"):t("Установлен","Installed")):
              t("Ожидается модуль","Waiting for module")])));
      section("list",summary,tools,div("cx-list"),caps);
      renderGroups();
    }
    function renderGroups() {
      const list=stage.querySelector(".cx-list"); if (!list) return;
      const cards=[];
      for (const g of snapshot.groups) {
        const members=[...snapshot.items,snapshot.direct].filter(i=>i.group===g.id);
        const live=snapshot.status[g.id]||{};
        const chosen=profile(live.active||g.selected);
        if (kind && !members.some(v=>v.type===kind)) continue;
        if (![g.title,g.country,g.device,g.direction,...members.flatMap(v=>[v.name,v.server,v.port,names[v.type]])]
              .join(" ").toLowerCase().includes(query.trim().toLowerCase())) continue;
        const test=live.probe||{};
        const state=!g.enabled?t("Выключено","Disabled"):live.error?describe(live.error):
          !live.running?t("Запуск","Starting"):live.checking?t("Проверка","Checking"):
          test.ok===true?t("Доступно","Reachable"):test.ok===false?t("Сбой проверки","Check failed"):t("Запущено","Running");
        const title=div("cx-name",heading(g.title),node("span","",[
           g.device?t("Устройство ","Device ")+g.device:"",g.country,g.title===g.direction?"":g.direction
        ].filter(Boolean).join(" · ")));
        const hdr=line(title,pill(state,!g.enabled?"":live.error||test.ok===false?"bad":test.ok===true?"good":""));
        const detail=div("cx-profile",strong(label(chosen)),code(endpoint(chosen)));
        const metrics=div("cx-stats",
          row(t("Выходной IP","Exit IP"),test.exit||"—"),row(t("Задержка","Latency"),test.ms?test.ms+t(" мс"," ms"):"—"),
          row(t("Порты LAN","LAN ports"),g.ports.map(p=>p.port).join(", ")||"—"),
          row(t("Приём / передача","Down / up"),live.speed?bytes(live.speed.rx)+" / "+bytes(live.speed.tx)+t("/с","/s"):"—"));
        const choices=div("cx-pills",...members.map(item=>pill(names[item.type],item.id===chosen?.id?"selected":"")));
        const meta=div("cx-meta",t("Проверено ","Checked ")+when(test.time),
          " · ",t("Трафик ","Traffic ")+bytes(live.tx===undefined?undefined:live.tx+live.rx),
          " · ",t("В работе ","Uptime ")+age(live.started));
        const edit=button(t("Настроить","Configure"),()=>editor(g));
        const toggle=main(g.enabled?t("Остановить","Stop"):t("Подключить","Connect"),
          ()=>g.enabled?plan(g.id,{enabled:false}):editor(g,true));
        const run=button(t("Проверить","Check"),()=>probe(g.id,true));
        run.disabled=!g.enabled || !live.running || Boolean(live.checking);
        const log=button(t("Журнал","Log"),()=>logs(g.id),"quiet");
        const footer=actions(toggle,edit,run,log);
        if (snapshot.trial) {toggle.disabled=true;edit.disabled=true;}
        const card=div("box cx-card",hdr,detail,metrics,choices,meta);
        if (g.tun) card.append(pill("TUN · "+g.tun,"selected"));
        if (g.expected) card.append(note(t("Ожидаемый IP ","Expected IP ")+g.expected+(test.exit&&test.exit!==g.expected?t(" · отличается"," · mismatch"):"")));
        if (live.error || test.ok===false) card.append(node("p","cx-warning",live.error?describe(live.error):test.stages?.ip||"—"));
        card.append(footer);cards.push(card);
      }
      if (!cards.length) cards.push(div("box",heading(snapshot.items.length?t("Совпадений нет","No matches"):
        t("Добавьте профили","Add profiles")),note(t("Выберите архив, папку или вставьте ссылки. До подтверждения импорта данные не попадут в каталог.",
          "Select an archive, folder or paste links. Review profiles before adding them to the catalog."))));
      list.replaceChildren(...cards);
    }
    function compare() {
      const rows=[];
      for (const g of snapshot.groups) {
        const live=snapshot.status[g.id]||{};
        for (const uid of g.order) {
          const item=profile(uid), sample=live.samples?.[uid];
          rows.push([g.title,label(item),endpoint(item),g.expected||"—",sample?.exit||"—",sample?.ms?sample.ms+" ms":"—",
            sample ? (sample.ok?"✓":sample.stages?.ip||"×") : "—",when(sample?.time)]);
        }
      }
      section("compare",div("box",line(heading(t("Сравнение выходов","Exit comparison")),cancel()),
        note(t("Показаны только результаты выполненных проверок. Геолокация не запрашивается.",
          "Only measured results are shown. Geolocation is not requested.")),
        table([t("Группа","Group"),t("Протокол","Transport"),t("Сервер","Server"),t("Ожидаемый IP","Expected IP"),
          t("Выходной IP","Exit IP"),t("Задержка","Latency"),t("Тест","Check"),t("Время","Time")],rows)));
    }
    function logs(gid) {
      const first=mode!=="log"; logID=gid;
      const live=snapshot.status[gid]||{};
      const g=snapshot.groups.find(g=>g.id===gid);
      if (!g) {list();return;}
      const events=snapshot.events.filter(e=>e.group===gid).reverse();
      const last=live.probe||{};
      const body=div("box",line(heading(g.title+" · "+t("Диагностика","Diagnostics")),cancel()),
          note(t("Последняя проверка ","Last check ")+when(last.time)),
          div("cx-stats",row(t("Страна в настройках","Country label"),g.country||"—"),
            row(t("Ожидаемый IP","Expected IP"),g.expected||"—"),
            row(t("Выходной IP","Exit IP"),last.exit||"—"),
            row(t("Фактическая страна","Observed country"),t("Не проверялась","Not checked"))),
        div("cx-stats",row("WAN",live.wan||"—"),row(t("Входящие","Requests"),live.requests??"—"),
          row(t("Открыто","Open"),live.connections??"—"),row(t("Ошибки","Failures"),live.failed??"—")));
      if (live.running) body.append(actions(button(t("Быстрая проверка","Quick check"),()=>probe(gid,false)),
           main(t("Полная проверка","Full check"),()=>probe(gid,true))));
      const stepLabel=k=>{
        const [prefix,...parts]=k.replace(/^socks_udp/,"udp5").split("_");
        const title=({socks5:"SOCKS5",socks5h:"SOCKS5h",udp5:"SOCKS5 UDP",dns:"DNS",
          name:t("По имени","Hostname"),ip:t("По IP","IP"),page:"example.org",worker:t("Модуль","Worker"),
          egress:t("Интерфейс","Interface"),interface:t("Внешний интерфейс","Outer interface"),tunnel:t("Туннель","Tunnel")})[prefix]||prefix;
        const suffix=parts.join("_");
        if (!suffix) return title;
        const step=({port:t("порт","port"),greeting:t("приветствие","greeting"),auth:t("авторизация","authentication"),
          redirects:t("перенаправления","redirects"),associate:"UDP ASSOCIATE"})[suffix]||suffix.toUpperCase();
        return title+" · "+step;
      };
      const outcome=v=>({ok:t("Успешно","Passed"),challenge:"CAPTCHA",unexpected:t("Неожиданный ответ","Unexpected response"),
        failed:t("Ошибка","Failed"),none:t("Не нужна","Not required"),connect_failed:t("Нет соединения","Connection failed"),
        tls_failed:t("Ошибка TLS","TLS failed"),http_failed:t("Ошибка HTTP","HTTP failed"),
        redirect_timeout:t("Таймаут после перенаправления","Timeout after redirect"),
        redirect_failed:t("Ошибка после перенаправления","Failed after redirect")})[v]||v;
      if (last.stages) body.append(table([t("Этап","Stage"),t("Результат","Result")],
         Object.entries(last.stages).map(([k,v])=>[stepLabel(k),outcome(v)])));
      if (live.peers) body.append(table([t("Рукопожатие WG","WG handshake"),"RX","TX"],
        live.peers.map(p=>[when(p.handshake),bytes(p.rx),bytes(p.tx)])));
      body.append(heading(t("События группы","Group events")),events.length?
        table([t("Время","Time"),t("Клиент","Client"),t("Причина","Reason")],
          events.map(e=>[when(e.time),label(profile(e.selected)),describe(e.reason)])):
        note(t("В этом сеансе событий нет.","No events in this session.")));
      if (first) section("log",body);else stage.replaceChildren(body);
    }
    async function probe(gid,full) {
      const res = await api("connections/check",{group:gid,rev:snapshot.rev,full});
      if (!valid||!res) return;
      logs(gid);
      announce(t("Проверка поставлена в очередь. Результаты обновятся автоматически.",
        "Check queued. Results will refresh automatically."));
    }
    function importer() {
      const chooser=input("","file"), folder=input("","file");
      chooser.multiple=folder.multiple=true;
      folder.setAttribute("webkitdirectory","");
      chooser.accept=".zip,.txt,.conf,.json,.yaml,.yml,.ini,.bundle,.crt,.pem,.b64";
      const text=node("textarea");
      text.spellcheck=false; text.autocomplete="off"; text.rows=5; text.maxLength=2097152;
      text.placeholder=t("Вставьте ссылки, конфигурацию или Base64","Paste links, configuration or Base64");
      const status=note("");
      function onChange() {
        fileCount=chooser.files.length+folder.files.length;
        status.textContent=t("Выбрано файлов ","Files selected ")+fileCount;
      }
      chooser.onchange=folder.onchange=onChange;
      function encode(buffer) {
        let value="";
        for (let i=0;i<buffer.length;i+=16384) value+=String.fromCharCode(...buffer.subarray(i,i+16384));
        return btoa(value);
      }
      async function review() {
        const inputs=[...chooser.files,...folder.files];
        const raw=new TextEncoder().encode(text.value.trim());
        if (!inputs.length && !raw.length) throw Error(t("Добавьте файл или текст.","Choose a file or enter text."));
        if (inputs.length>128 || inputs.reduce((n,f)=>n+f.size,raw.length)>2097152)
          throw Error(t("До 128 файлов и 2 МиБ за один импорт.","Select up to 128 files, 2 MiB total."));
        const files=[];
        for (const file of inputs) {
          const buf=new Uint8Array(await file.arrayBuffer());
          if (!valid||mode!=="import") return;
          files.push({name:file.webkitRelativePath||file.name,data:encode(buf)});
          buf.fill(0);
        }
        if (raw.length) {
          const name=/^\s*(server|auth|tls):/.test(text.value)?"clipboard.yaml":"clipboard.txt";
          files.push({name,data:encode(raw)});
          raw.fill(0);
        }
        try {
          const res=await api("connections/preview",{files});
          if (!valid||!res||mode!=="import") return;
          previewToken=res.token;
          preview(res);
        } finally {
          files.length=0; text.value=folder.value=chooser.value="";onChange();
        }
      }
      section("import",div("box cx-import",line(heading(t("Импорт подключений","Import connections")),cancel()),
        note(t("Выберите архив ZIP, отдельные файлы или папку. Поддерживаются конфигурации и списки ссылок общим размером до 2 МиБ.",
          "Choose a ZIP archive, individual files or a folder. Profiles and lists of links can total up to 2 MiB.")),
        cols(field(t("Файлы и ZIP","Files and ZIP"),chooser),field(t("Папка","Folder"),folder)),
        status,field(t("Буфер обмена","Clipboard"),text),
        note(t("Импорт не включает профили и не запускает клиентские слушатели.","Importing keeps profiles off and leaves original client listeners inactive.")),
        actions(main(t("Предпросмотр","Preview"),review))));
    }
    function preview(res) {
      const s=res.summary;
      const details=table([t("Группа","Group"),t("Протокол","Transport"),t("Сервер","Server"),t("Источник","Source"),t("Проверка","Review")],
        res.items.map(item=>[
          div("",strong(item.direction),note(item.device||"—")),
          div("",label(item),note(item.engine)),code(endpoint(item)),div("",strong(item.name),note(item.sources.join(" · "))),
          div("",...item.blocked.map(m=>node("p","cx-warning",describe(m))),...item.warnings.map(m=>note(describe(m))),
              item.local_count?note(t("Локальная настройка сохранена отдельно","Local settings kept separately")):
              !item.warnings.length&&!item.blocked.length?"✓":null)]));
      const finish=async accept=>{
        const out=await api("connections/"+(accept?"apply":"cancel"),{token:previewToken});
        if (!valid||!out) return;
        previewToken=null;query=kind="";
        await refresh(true);
        announce(accept?t("Добавлено профилей ","Profiles added ")+out.added:t("Импорт отменён.","Import cancelled."));
      };
      section("preview",div("box",heading(t("Проверка импорта","Import review")),
        div("cx-stats",row(t("Файлы","Files"),s.files),row(t("Профили","Profiles"),s.unique),
          row(t("Объединено","Merged"),s.joined),row(t("Группы","Groups"),s.groups)),
        div("cx-pills",...Object.entries(s.types).map(([k,n])=>pill(names[k]+" · "+n,"selected"))),
        note(t("Новые профили останутся выключенными. Сеанс предпросмотра действует 15 минут.",
          "New profiles stay inactive. The preview expires in 15 minutes.")+(s.skipped?t(" Пропущено файлов "," Files skipped ")+s.skipped:"")),
        details,actions(main(t("Добавить в каталог","Add to catalog")+" · "+res.added,()=>finish(true)),
          button(t("Отменить","Cancel"),()=>finish(false)))));
    }
    function portEditor(value, parent) {
      const lans=snapshot.network.lans;
      const old=value?.protected;
      const cfg=value||{};
      const host=select(lans.map(l=>[l.host,l.device+" · "+l.host]),cfg.host);
      const port=input(cfg.port??"","number");port.min=1024;port.max=65535;
      const mode=select([["socks5","SOCKS5"],["mixed","Mixed"],["http","HTTP"]],cfg.mode||"socks5");
      const allow=input((cfg.allow||[lans[0]?.network||""]).join(", "));
      host.onchange=()=>{allow.value=lans.find(x=>x.host===host.value)?.network||"";};
      const user=input(cfg.user||"");
      const pass=input("","password");
      if (old) pass.placeholder=t("Сохранить текущий пароль","Keep current password");
      const [udp,udpLabel]=check("UDP Associate",cfg.udp!==false);
      mode.onchange=()=>{udp.disabled=mode.value==="http";if (udp.disabled) udp.checked=false;};mode.onchange();
      const box=div("cx-port",line(strong(t("Вход LAN","LAN listener")),button(t("Убрать","Remove"),()=>box.remove(),"quiet")),
        cols(field(t("Интерфейс","Interface"),host),field(t("Порт","Port"),port),field(t("Режим","Mode"),mode)),
        field(t("Разрешённые IP или подсети VLAN через запятую","Allowed IPs or VLAN subnets, comma-separated"),allow),
        cols(field(t("Логин прокси","Proxy username"),user),field(t("Пароль прокси","Proxy password"),pass)),udpLabel);
      box.collect=()=>({host:host.value,port:Number(port.value),mode:mode.value,allow:allow.value.split(/[,\s]+/).filter(Boolean),
        udp:udp.checked,user:user.value,password:pass.value,keep:Boolean(old&&!pass.value&&user.value)});
      parent.append(box);
    }
    function ruleEditor(parent,r={}) {
      const lans=snapshot.network.lans.filter(l=>/^br[0-9]+$/.test(l.device));
      const dev=select(lans.map(l=>[l.device,l.device+" · "+l.network]),r.device);
      const priority=input(r.priority??(parent.children.length+1)*100,"number");
      priority.min=1;priority.max=65535;
      const source=input(r.source||lans[0]?.network||"");
      const source6=input(r.source6||"");
      const mac=input(r.mac||"");
      const proto=select([["all",t("Все","All")],["tcp","TCP"],["udp","UDP"]],r.protocol||"all");
      const port=input(r.port||"","number");port.min=1;port.max=65535;
      port.placeholder=t("Любой","Any");
      proto.onchange=()=>{port.disabled=proto.value==="all";if(port.disabled)port.value="";};proto.onchange();
      dev.onchange=()=>{source.value=lans.find(l=>l.device===dev.value)?.network||"";};
      const box=div("cx-port",line(strong(t("Правило VLAN","VLAN rule")),button(t("Убрать","Remove"),()=>box.remove(),"quiet")),
        cols(field(t("Приоритет","Priority"),priority),field(t("Вход","Ingress"),dev)),
        cols(field(t("Источник IPv4 / CIDR","IPv4 source / CIDR"),source),field(t("Источник IPv6 / CIDR","IPv6 source / CIDR"),source6)),
        cols(field(t("MAC клиента","Client MAC"),mac),field(t("Протокол","Protocol"),proto),field(t("Порт назначения","Destination port"),port)));
      box.collect=()=>({device:dev.value,priority:Number(priority.value),source:source.value.trim(),source6:source6.value.trim(),
        mac:mac.value.trim(),protocol:proto.value,port:Number(port.value)});
      parent.append(box);
    }
    function editor(g,connect=false) {
      const byID=id=>profile(id);
      const opts=[...snapshot.items,snapshot.direct].filter(i=>i.group===g.id);
      const transport=select(opts.map(i=>[i.id,label(i)+" · "+endpoint(i)]),g.selected);
      const [enabled,enableLabel]=check(t("Включить группу","Enable group"),connect||g.enabled);
      const title=input(g.title), country=input(g.country), expected=input(g.expected);
      const warning=div("cx-warnings");
      const pick=select([["manual",t("Ручной выбор","Manual")],["priority",t("Приоритет","Priority")],
            ["latency",t("Задержка","Latency")],["stable",t("Стабильность","Stability")]],g.strategy);
      const interval=select([[0,t("По запросу","On demand")],[15,"15 s"],[30,"30 s"],[60,"60 s"],[300,"5 min"]],g.interval);
      const wan=select([["auto",t("Автоматически","Automatic")+" · "+(snapshot.network.wan||"—")],
                   ...snapshot.network.wans.map(n=>[n,n])],g.wan);
      const order=div("cx-order");
      const hasNexus=opts.some(i=>i.type==="nexus");
      const [allowNexus,nexusLabel]=check(t("Разрешить автовыбор проверенного Nexus","Allow automatic selection of a verified Nexus profile"),g.nexus_auto===true);
      allowNexus.disabled=!g.nexus_verified || !snapshot.engines.nexus?.available;
      allowNexus.onchange=()=>{if (allowNexus.checked) checkedIDs.add(g.nexus_verified);rows();};
      const orderIDs=[...g.order,...opts.map(x=>x.id).filter(k=>!g.order.includes(k))];
      const checkedIDs=new Set(g.order);
      function rows() {
        const auto=pick.value!=="manual";
        order.hidden=!auto;
        const chosen=byID(transport.value);
        if (!chosen) return;
        const texts=[...chosen.blocked,...chosen.warnings].map(describe);
        if (!snapshot.engines[chosen.type]?.available) texts.unshift(t("Ожидается модуль","Waiting for module"));
        warning.replaceChildren(...texts.map(v=>note(v)));
        const entries=[];
        for (const id of orderIDs.filter(id=>id!==transport.value)) {
          const item=byID(id); if (!item) continue;
          const ok=!item.blocked.length&&!item.warnings.includes("conflict")&&item.type!=="direct"&&
            (item.type!=="nexus"||allowNexus.checked&&g.nexus_verified===item.id);
          const [flag,caption]=check(label(item)+" · "+endpoint(item),ok&&checkedIDs.has(id));
          if (!ok) checkedIDs.delete(id);
          flag.disabled=!ok;
          flag.onchange=()=>flag.checked?checkedIDs.add(id):checkedIDs.delete(id);
          const up=button("↑",()=>{
            const at=orderIDs.indexOf(id);
            if (at>0){orderIDs.splice(at,1);orderIDs.splice(at-1,0,id);rows();}
          });
          up.setAttribute("aria-label",t("Поднять в списке","Move up"));
          entries.push(line(caption,up));
        }
        order.replaceChildren(strong(t("Резервные выходы","Backup exits")), ...entries,
          note(t("После трёх ошибок выбирается проверенный резерв. Возврат возможен через 120 с стабильной работы.",
            "Three failures trigger a checked backup. Recovery requires 120 seconds of stability.")));
        if (hasNexus) {
          order.append(nexusLabel);
          if (!g.nexus_verified) order.append(note(t("Сначала подключите Nexus вручную и подтвердите успешную проверку.",
            "First connect Nexus manually and confirm a successful check.")));
        }
      }
      transport.onchange=rows;
      pick.onchange=()=>{if(pick.value!=="manual"&&interval.value==="0") interval.value="30";rows();};
      rows();
      const ports=div("cx-ports");
      g.ports.forEach(p=>portEditor(p,ports));
      const suggested=snapshot.template.find(p=>p.id===g.id);
      const suggest=suggested?button(t("Из шаблона","Use template")+" · "+suggested.port,()=>{
        if (![...ports.children].some(b=>b.collect().port===suggested.port)) portEditor(suggested,ports);
      }):null;
      const add=button(t("Добавить порт","Add port"),()=>portEditor(null,ports));
      add.disabled=!snapshot.network.lans.length;
      const slots=snapshot.slots;
      const tun=select([["",t("Не использовать","None")],...slots.map(s=>[s.slot,s.slot+" · "+s.rail])],g.tun);
      if (g.id==="direct-wan") tun.disabled=true;
      const rules=div("cx-rules");
      for (const r of g.rules||[]) ruleEditor(rules,r);
      const addRule=button(t("Добавить правило","Add rule"),()=>ruleEditor(rules));
      addRule.disabled=!snapshot.network.lans.some(l=>/^br[0-9]+$/.test(l.device));
      const ingress=node("details","box cx-ingress",node("summary","",t("VLAN и клиенты TUN","TUN clients and VLANs")),
        note(t("Правила дополняют политику UniFi. Меньший номер имеет приоритет. Для отдельного клиента укажите MAC или соответствующую подсеть IPv6.",
          "Rules extend the UniFi policy. Lower priority numbers match first. For an individual client, supply a MAC address or a corresponding IPv6 prefix.")),
        note(t("При выборе всей VLAN без MAC и подсети IPv6 правило охватывает весь её внешний трафик обоих семейств для выбранного протокола.",
          "A whole VLAN without a MAC or IPv6 prefix covers all external traffic of both IP families for the selected protocol.")),
        rules,actions(addRule));
      tun.onchange=()=>{ingress.hidden=!tun.value;};tun.onchange();
      const profiles=div("box",line(heading(t("Настройки группы","Group settings")),cancel()),
        cols(field(t("Название","Name"),title),field(t("Страна","Country label"),country),
             field(t("Ожидаемый IP","Expected IP"),expected)),
        field(t("Выбранное подключение","Selected connection"),transport),warning,
        cols(field(t("Режим выбора","Selection"),pick),field(t("Проверки","Checks"),interval),field("WAN",wan)),
        order,enableLabel);
      const network=div("box",line(heading(t("Порты LAN","LAN listeners")),actions(suggest,add)),
        note(t("Выберите отдельный вход для каждого приложения. Смена транспорта сохраняет порты группы.",
          "Set a listener for each application. Switching transports retains the group ports.")),ports,
        field(t("Передавать трафик TUN через группу","Route TUN through group"),tun),
        note(t("Доступны только действующие одиночные каналы PBR с защитой от выхода через WAN.",
          "Only existing single-channel PBR routes with WAN fallback disabled are listed.")));
      const resolvers=[["cloudflare","Cloudflare DoH · 1.1.1.1"],["google","Google DoH · 8.8.8.8"],
         ["dot","Cloudflare DoT"],["quad9","Quad9 DoT"],["udp","UDP"],["tcp","TCP"]];
      const family=select([["auto","Auto"],["v4","IPv4 only"],["prefer4","Prefer IPv4"],["prefer6","Prefer IPv6"],["v6","IPv6 only"]],g.dns.family);
      const method=select([...resolvers,["remote","SOCKS5h / Remote"],["system",t("Системный · Direct","System · Direct")]],g.dns.mode);
      const fallback=select([["",t("Без резерва","None")],...resolvers],g.dns.fallback);
      const address=input(g.dns.address);
      const cache=input(g.dns.cache,"number");cache.min=0;cache.max=600;
      const local=node("textarea");local.rows=2;local.placeholder="intranet.local system\nexample.org tcp 1.1.1.1";
      local.value=g.dns.split.map(x=>[x.zone,x.mode,x.address].join(" ").trim()).join("\n");
      const dns=node("details","box cx-dns",node("summary","",t("DNS и семейство IP","DNS and IP family")),
         cols(field(t("Основной DNS","Resolver"),method),field(t("Резерв","Fallback"),fallback)),
         cols(field(t("Адрес UDP или TCP","UDP or TCP address"),address),field(t("Кэш, с","Cache, seconds"),cache),
              field(t("Семейство","IP family"),family)),
         field(t("Отдельные зоны, по одной на строку","Split DNS, one zone per line"),local),
         note(t("Зона, способ и адрес через пробел. Системное разрешение локальной зоны не открывает доступ к управлению роутером.",
           "Enter zone, mode and address separated by spaces. Local DNS does not grant router management access.")));
      const revision=snapshot.rev;
      const save=()=>{
        const order=[transport.value,...orderIDs.filter(k=>k!==transport.value&&checkedIDs.has(k))];
        const split=local.value.trim().split("\n").filter(x=>x.trim()).map(s=>{
          const [zone,mode,address=""]=s.trim().split(/\s+/);
          return {zone,mode,address};
        });
        return plan(g.id,{title:title.value.trim(),country:country.value.trim(),expected:expected.value.trim(),
          selected:transport.value,enabled:enabled.checked,strategy:pick.value,interval:Number(interval.value),order,
          nexus_auto:pick.value!=="manual"&&allowNexus.checked&&order.includes(g.nexus_verified),
          ports:[...ports.children].map(p=>p.collect()),wan:wan.value,tun:tun.value,
          rules:tun.value?[...rules.children].map(r=>r.collect()):[],
          dns:{mode:method.value,address:address.value.trim(),fallback:fallback.value,family:family.value,
            cache:Number(cache.value),split}},false,revision);
      };
      section("edit",profiles,network,ingress,dns,actions(main(t("Проверить изменения","Review changes"),save),cancel()));
    }
    async function plan(group,updates,undo=false,rev=snapshot.rev) {
      const request={group,updates,rev,undo};
      const review=await api("connections/plan",request);
      if (!valid||!review) return;
      const desc=g=>[g.title,g.enabled?t("Включено","Enabled"):t("Выключено","Disabled"),label(profile(g.selected)),
        endpoint(profile(g.selected)),g.wan,g.tun?"TUN "+g.tun:"",g.strategy,g.interval+" s",g.dns.mode,g.dns.family,
        g.ports.map(p=>p.host+":"+p.port+" "+p.mode+" · "+p.allow.join(", ")+(p.protected?" · Auth":"")).join(" / "),
        (g.rules||[]).map(r=>[r.priority,r.device,r.source,r.source6,r.mac,r.protocol,r.port||"*"].filter(Boolean).join(" ")).join(" / ")].filter(Boolean).join(" · ");
      const admin=input("","password");
      const [accept,confirm]=check(t("Я проверил параметры и разрешённые подсети.","I reviewed the settings and allowed networks."),false);
      const apply=main(t("Применить","Apply"),async()=>{
        const password=admin.value;
        admin.value="";
        const res=await api("connections/change",{...request,review:review.review,stamp:review.stamp,password,ack:accept.checked});
        if (!valid || !res) return;
        await refresh(true);
        if (!res.trial) announce(t("Настройки сохранены.","Settings saved."));
      });
      const update=()=>{apply.disabled=!accept.checked||!admin.value;};
      apply.validate=accept.onchange=admin.oninput=update;update();
      const pane=div("box",line(heading(t("Проверка изменений","Review changes")),cancel()),
        table([t("Сейчас","Current"),t("После применения","Proposed")],
          review.after.map((v,i)=>[desc(review.before[i]),desc(v)])),
        ...review.warnings.map(k=>node("p","cx-warning",describe(k))));
      if (review.timeout) pane.append(note(t("Проверьте доступ и подтвердите изменения за 120 секунд. Иначе служба вернёт прежние настройки.",
        "Check access and confirm within 120 seconds. Otherwise the agent restores the previous settings.")));
      pane.append(field(t("Пароль администратора","Administrator password"),admin),confirm,actions(apply,cancel()));
      section("plan",pane);
    }
    release=()=>{
      valid=false;
      clearInterval(timer);
      requestID++;
      for (const el of root.querySelectorAll("input,textarea")) el.value="";
      if (previewToken) api("connections/cancel",{token:previewToken}).catch(()=>{});
      previewToken=null;
      root.replaceChildren();
      snapshot=null;
    };
    refresh(true).catch(e=>{if(valid)announce(e.message,true);});
    timer=setInterval(()=>{
      if (valid&&!busy&&!document.hidden&&["list","log"].includes(mode))
        refresh().catch(e=>{if(valid)announce(e.message,true);});
    },4000);
  }
  return {open,close};
})();
