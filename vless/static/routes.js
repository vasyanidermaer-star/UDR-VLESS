/* Guided routing editor. Keep the draft in the dialog and send the existing
   authenticated routing API one complete, revision-checked policy. */
(() => {
  "use strict";
  const make = (tag, cls, ...children) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    node.append(...children);
    return node;
  };
  function button(id, title, action, cls="quiet") {
    const node=make("button",cls,title);
    if (id) node.id=id;
    node.type="button";
    node.onclick=action;
    return node;
  }
  function link(label, page) {
    const a=make("a","",label);
    a.href="#/"+page;
    return a;
  }
  const cap=20, tokens=raw=>raw.trim().split(/[\s,]+/).filter(Boolean);
  const addresses=["direct_subnets","tunnel_subnets"];
  const hostFields=["direct_domains","tunnel_domains"];
  const explicit=["domain","country","list","vpn"];
  const pair="pair";
  const paths={
    domain:"M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M2 12h20M12 2c-6 6-6 14 0 20 6-6 6-14 0-20",
    country:"M5 22V3m0 1c5-5 9 5 15 0v11c-6 5-10-5-15 0",
    list:"M9 5h12M9 12h12M9 19h12M3 5h1M3 12h1M3 19h1",
    ip:"M8 3h8v6H8zM12 9v4M5 17v-4h14v4M2 17h6v4H2zM16 17h6v4h-6z",
    device:"M3 4h18v13H3zM12 17v4M7 21h10",
    vpn:"M12 2 3 6v5c0 5 4 9 9 11 5-2 9-6 9-11V6zM8 12l3 3 5-6",
    route:"M3 6h13a4 4 0 0 1 0 8H8a3 3 0 0 0 0 6h12M17 17l3 3-3 3",
    wan:"M3 12h17M14 6l6 6-6 6",
    tunnel:"M2 19V11a10 10 0 1 1 20 0v8M7 19V11a5 5 0 1 1 10 0v8M3 20h18"
  };
  function icon(key) {
    const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
    const path=document.createElementNS(svg.namespaceURI,"path");
    svg.setAttribute("viewBox","0 0 24 24");
    svg.setAttribute("aria-hidden","true");
    path.setAttribute("d",paths[key]);
    svg.append(path);
    return svg;
  }
  window.UDRRoutes = ({el,api,save,language,routeType,channelName,readableProfile,countryName,
    alternateNames,countries,vpnSource,sameSection,dirty,available}) => {
    const t=(ru,en)=>language==="en"?en:ru;
    const modal=el("rd-wizard"), search=el("rd-search"), filter=el("rd-filter");
    const kinds={
      domain:[t("Домен","Domain"),t("Сайт и его поддомены","Site and subdomains")],
      country:[t("Страна","Country"),t("Страна назначения по IP","Destination by GeoIP")],
      list:[t("Список","List"),t("Ссылка, файл или текст","URL, file or text")],
      ip:[t("IP или подсеть","IP or subnet"),t("Адрес или диапазон IPv4","IPv4 address or range")],
      device:[t("Устройство","Device"),t("Клиент сети по MAC","LAN client by MAC")],
      vpn:[t("Входящий VPN","Incoming VPN"),t("Клиенты удалённой сети","Remote network clients")]
    };
    const limits={domain:256,list:8,country:64,ip:128,device:64,vpn:32};
    const auto=t("Основной и резервный","Primary and backup");
    const direct=t("Напрямую через WAN","Direct via WAN");
    const noDNS=t("Если устройства используют DNS роутера, включите «Внешний обычный DNS самого роутера через туннель». Для внешних DNS на порту 53 подходит перехват в DNS-прокси.",
      "If devices use the router for DNS, enable “Send the router's external plain DNS over the tunnel”. For external DNS on port 53, use DNS proxy interception.");
    const proxyOnly=t("Перехват работает для внешних DNS. Если устройство использует DNS роутера, включите «Внешний обычный DNS самого роутера через туннель» и очистите кэш DNS.",
      "Interception covers external DNS. If the device uses the router for DNS, enable “Send the router's external plain DNS over the tunnel” and clear the DNS cache.");
    const editFirst=t("Сохраните правки в дополнительных настройках. Чтобы отменить их, нажмите «Перечитать».","Save your changes under Advanced settings, or select Reload to discard them.");
    const busy=t("Дождитесь завершения операции.","Wait for the current operation to finish.");
    const conflict=t("Настройки изменились. Обновите правило и проверьте выход ещё раз.","Settings changed. Reload the rule and recheck the exit.");
    const rolesOnly=t("По роли","By role");
    const pinLabel=t("Конкретный туннель","Specific tunnel");
    const primary="primary";
    const note=(text,cls="")=>make("p","rd-note "+cls,text);
    const group=(...children)=>make("div","rd-section",...children);
    const caption=(title,desc)=>make("span","rd-copy",make("strong","",title),make("small","",desc));
    const controlled=()=>Boolean(state.dns?.router || (state.dns?.intercept && state.dns?.intercept_target==="proxy"));
    const dnsHint=()=>state.dns?.router ? "" : controlled() ? proxyOnly : noDNS;
    let state, draft, pending=false, page=0, items=[], listKey="";
    filter.append(new Option(t("Все типы","All types"),""));
    for (const [kind,[title]] of Object.entries(kinds)) filter.append(new Option(title,kind));
    function status(text="",ok=true) {
      const area=el("rd-result");
      area.textContent=text;
      area.hidden=!text;
      area.dataset.ok=ok;
    }
    function ready() {
      if (dirty()) return editFirst;
      return !state || pending || !available() ? busy : "";
    }
    function sourceKey(row) {
      return row.kind==="vpn"?row.value.split("@")[0]:row.value;
    }
    function label(kind, value) {
      if (kind==="country") return countryName(value)+" · "+value.toUpperCase();
      if (kind==="list") {
        try {
          const u=new URL(value);
          return u.hostname+u.pathname+(u.search?"?…":"");
        } catch {return kinds.list[0];}
      }
      if (kind==="ip") return value.replace(/\/32$/,"");
      return value;
    }
    function collect(policy) {
      const out=(policy.assignments||[]).map((row,index)=>({...row,index}));
      for (const key of [...hostFields,...addresses]) {
        for (const value of tokens(policy[key]||"")) out.push({
          kind:hostFields.includes(key)?"domain":"ip",value,field:key,
          target:key.startsWith("direct")?"wan":pair
        });
      }
      for (const line of (policy.devices||"").split("\n")) {
        const [value,mode]=tokens(line);
        if (value) out.push({kind:"device",value,field:"devices",target:mode==="direct"?"wan":pair});
      }
      return out;
    }
    function targets(kind) {
      const exits=[], lookup=state.channel_catalog || {};
      const automatic=state.single?t("Основной туннель","Primary tunnel"):auto;
      const automaticNote=state.single ?
        t("Работает один туннель.","There is one configured tunnel.") :
        t("Автопереключение при отказе.","Switch automatically on failure.");
      const add=(id,name,detail,section="")=>exits.push({id,name,detail,section});
      const rail=lookup.primary?.rail;
      if (!explicit.includes(kind)) add(pair,automatic,automaticNote);
      else if (rail) add("channel:primary:"+rail,automatic,automaticNote);
      add("wan",direct,t("В обход туннеля. Сайт увидит адрес провайдера.","Bypass the tunnel. Sites see your ISP address."));
      if (!explicit.includes(kind)) return exits;
      for (const [slot,profile] of Object.entries(lookup).sort(([a],[b])=>a===primary?-1:b===primary?1:0)) {
        const path=slot+":"+profile.rail, extra=slot!==primary;
        const prefix=extra?readableProfile(slot)+" · ":"";
        if (extra) add("channel:"+path,readableProfile(slot),profile.rail+" · "+automaticNote,t("Другие профили","Other profiles"));
        if (profile.shared) continue;
        for (const [role,node] of Object.entries(profile.channels||{})) {
          if (node.reserved) continue;
          const protocol=routeType(slot,role,state);
          const title=prefix+channelName(slot,role);
          add("role:"+path+":"+role,title+" · "+protocol,
            t("Только эта роль. При отказе трафик блокируется.","Use only this role. Traffic stops on failure."),rolesOnly);
          add("vless:"+path+":"+node.id,protocol+" · "+node.host+":"+node.port,
            title+" · "+t("Останется на этом сервере при смене ролей.","Stays on this server when roles change."),pinLabel);
        }
      }
      return exits;
    }
    function summary(row, exits) {
      const via=exits.get(row.target);
      if (!via) return t("Выход недоступен","Exit unavailable");
      if (row.target.startsWith("vless:")) return pinLabel+" · "+via.name;
      if (row.target.startsWith("role:")) return t("Только","Only")+" · "+via.name;
      return via.name;
    }
    function health(row) {
      if (row.kind==="domain" && !controlled()) return [noDNS,"wait"];
      const s=state.routing_status;
      if (!s || !state.running) return [t("Ожидает проверки","Awaiting check"),""];
      if (s.error) return [t("Ошибка маршрутизации","Routing error"),"warn"];
      if (row.field) return s.ready ? [t("Правило настроено","Configured"),"ok"]:[t("Применяется","Applying"),""];
      const exit=s.exits?.rows?.[row.index];
      if (!exit) return [t("Применяется","Applying"),""];
      const failure=s.exits?.errors?.[exit.set];
      if (failure) return [t("Ошибка загрузки списка","List download failed"),"warn"];
      if (exit.state==="ready") return [t("Применено","Applied"),"ok"];
      if (exit.state==="pending") return [t("Загружается список","Loading list"),"wait"];
      if (exit.state==="dns") return [t("Ожидается DNS","Waiting for DNS"),"wait"];
      return [exit.state==="missing"?t("Нет маршрута VPN","VPN route unavailable"):t("Заблокировано","Blocked"),"warn"];
    }
    function drawRules() {
      if (!state) return;
      const exits=new Map([...targets("domain"),...targets("ip")].map(x=>[x.id,x]));
      const needle=search.value.toLowerCase().trim();
      const found=items.filter(row=>(!filter.value||row.kind===filter.value) &&
        (!needle || [label(row.kind,row.value),summary(row,exits),kinds[row.kind][0]].join(" ").toLowerCase().includes(needle)));
      const total=found.length,max=Math.max(0,Math.ceil(total/cap)-1);
      page=Math.min(max,page);
      const list=el("rd-list"),nav=el("rd-pages");
      const fragment=document.createDocumentFragment();
      if (!items.length) {
        const empty=make("div","rd-empty",make("span","rd-icon",icon("route")),
          caption(t("Пока нет отдельных правил","No custom rules yet"),
            el("route-board").hasAttribute("data-readonly") ? "" :
            t("Нажмите «Назначить», чтобы отправить сайт, страну или список через другой выход.",
              "Select Assign to route a site, country or list through a different exit.")));
        fragment.append(empty);
      } else if (!total) fragment.append(note(t("Нет совпадений. Измените поиск или тип правила.","No matches. Change the search or rule type.")));
      for (const row of found.slice(page*cap,page*cap+cap)) {
        const name=label(row.kind,row.value);
        const info=health(row);
        const destination=caption(summary(row,exits),info[0]===noDNS?t("Нужен DNS","DNS required"):info[0]);
        destination.lastChild.dataset.state=info[1];
        const change=button("",t("Изменить","Edit"),()=>open(row));
        const remove=button("",t("Удалить","Delete"),()=>open(row,true),"quiet rd-remove");
        change.setAttribute("aria-label",change.textContent+" · "+name);
        remove.setAttribute("aria-label",remove.textContent+" · "+name);
        const line=make("div","rd-rule",make("span","rd-icon",icon(row.kind)),caption(name,kinds[row.kind][0]),
          make("span","rd-arrow","→"),destination,make("div","rd-controls",change,remove));
        fragment.append(line);
      }
      list.replaceChildren(fragment);
      nav.replaceChildren();nav.hidden=max<1;
      if (max) {
        const prev=button("",t("Назад","Previous"),()=>{page--;drawRules();});
        const next=button("",t("Далее","Next"),()=>{page++;drawRules();});
        prev.disabled=!page;next.disabled=page>=max;
        nav.append(prev,(page+1)+" / "+(max+1),next);
      }
    }
    search.oninput=filter.onchange=()=>{page=0;drawRules();};
    function render(data) {
      state=data;
      const d=data.routing;
      const extended=d.mode!=="all" || d.router_pbr && d.router_pbr!=="off" ||
        d.extra_subnets || d.tunnel_clients || d.native_scope==="full";
      const autoMode=state.single ? t("Один туннель","Single tunnel"):t("Автоматически","Automatic");
      const mode=state.emergency_wan?t("Аварийный WAN","Emergency WAN"):
        extended || state.connection_group?t("Особые настройки","Custom settings"):autoMode;
      if (el("rd-mode").textContent!==mode) el("rd-mode").textContent=mode;
      const scope=state.emergency_wan?t("Аварийный выход через провайдера активен до восстановления туннеля.","Emergency direct access via the ISP is active until the tunnel recovers."):
        extended?t("Действуют дополнительные правила. Проверьте режим и исключения ниже.","Additional settings are active. Review the policy and exceptions below."):
        state.connection_group?t("Выход задаёт группа подключений.","A connection group manages this exit.") :
        t("Для клиентов, выбранных в UniFi, весь трафик без отдельных правил идёт через туннель.",
          "For clients selected in UniFi, traffic without a matching rule uses the tunnel.")+
        (state.single?"":t(" При отказе основного включается резервный."," The backup takes over if the primary fails."));
      if (el("rd-scope").textContent!==scope) el("rd-scope").textContent=scope;
      if (!dirty() && el("rd-result").textContent===editFirst) status();
      const key=JSON.stringify([d,data.rail,data.tun_devices,data.channel_catalog,data.display,
        el("route-board").hasAttribute("data-readonly"),
        data.single,data.running,data.main?.type,data.backup?.type,data.connection_group,
        data.routing_status?.exits,data.routing_status?.ready,data.routing_status?.error,dnsHint()]);
      if (key===listKey) return;
      listKey=key;
      items=collect(d);
      el("rd-count").textContent=String(items.length);
      el("rd-filters").hidden=items.length<6;
      if (el("rd-filters").hidden) {search.value=filter.value="";page=0;}
      const alert=el("rd-alert");
      alert.replaceChildren();
      if (items.some(r=>r.kind==="domain")&&dnsHint()) {
        const warning=note(dnsHint()+" ","rd-warn");
        warning.append(link(t("Настроить DNS","Set up DNS"),"dns"));
        alert.append(warning);
      }
      if (data.routing_status?.error) alert.append(note(data.routing_status.error,"rd-warn"));
      alert.hidden=!alert.childElementCount;
      drawRules();
    }
    function close() {
      draft=null;
      if (modal.open) modal.close();
      modal.replaceChildren();
    }
    function clear() {
      close(); state=null; listKey=""; page=0; items=[]; pending=false;
      search.value=filter.value="";
      status();
      for (const id of ["rd-list","rd-pages","rd-alert","rd-mode","rd-scope","rd-count",
                        "rt-active","rt-other","rt-other-role"]) el(id).replaceChildren();
    }
    function open(row=null,remove=false) {
      const problem=ready();
      if (problem) {
        status(problem,false);
        if (dirty()) el("route-options").open=true;
        return;
      }
      status();
      const original=row && {...row};
      draft={base:state.routing,original,remove,selection:new Set(),input:"",lookup:"",inputs:{},
        source:row?.kind,kind:row?.kind,target:row?.target||"",values:row?[row.value]:[]};
      if (row) {
        if (row.kind==="country") draft.selection.add(row.value);
        else draft.input=row.value;
        // An old allowlist entry is a general policy, not a pinned assignment.
        const rail=state.channel_catalog?.primary?.rail;
        if (row.kind==="domain" && row.target===pair && rail) draft.target="channel:primary:"+rail;
        draft.inputs[row.kind]=draft.input;
      }
      if (remove) showRemove();
      else if (row) showExits();
      else chooseKind();
      modal.showModal();
      el("rd-title").focus({preventScroll:true});
    }
    el("rd-add").onclick=()=>open();
    modal.addEventListener("cancel",event=>{event.preventDefault();if(!pending) close();});
    function action(id,title,fn) {
      return button(id,title,fn,"rd-primary");
    }
    function screen(step,title,back,next) {
      const header=make("div","rd-modal-head");
      const heading=make("h2","",title);
      heading.id="rd-title";heading.tabIndex=-1;
      const x=button("rd-close","×",close);
      x.setAttribute("aria-label",t("Закрыть","Close"));
      header.append(heading,x);
      const content=make("div","rd-body"),error=make("p","rd-error");
      const footer=make("div","rd-footer");
      error.id="rd-error";error.setAttribute("role","alert");error.hidden=true;
      const cancel=button("rd-back",back?t("Назад","Back"):t("Отмена","Cancel"),back||close);
      footer.append(cancel);
      if (next) footer.append(next);
      modal.replaceChildren(header);
      if (step) {
        const progress=make("ol","rd-steps");
        [t("Тип","Type"),t("Выбор","Selection"),t("Выход","Exit")].forEach((value,i)=>{
          const item=make("li","",make("span","",String(i+1)),value);
          if (step===i+1) item.setAttribute("aria-current","step");
          if (i<step) item.className="rd-reached";
          progress.append(item);
        });
        modal.append(progress);
      }
      modal.append(content,error,footer);
      modal.scrollTop=0;
      if (modal.open) heading.focus({preventScroll:true});
      return content;
    }
    function problem(message) {
      const out=el("rd-error");
      if (!out) return;
      out.textContent=message;
      out.hidden=!message;
      if (message) out.scrollIntoView({block:"nearest"});
    }
    function chooseKind() {
      const body=screen(1,t("Что направить?","What do you want to route?"));
      const cards=make("div","rd-kinds");
      for (const [kind,[title,hint]] of Object.entries(kinds)) {
        const card=button("rd-kind-"+kind,make("span","rd-icon",icon(kind)),()=>{
          if (draft.kind!==kind) {
            draft.kind=kind;
            draft.source=kind;
            draft.input=draft.inputs[kind]||"";
            draft.selection.clear();
            draft.lookup="";
            draft.values=[];
            draft.target="";
          }
          enter();
        },"rd-kind");
        card.append(caption(title,hint));cards.append(card);
      }
      body.append(cards);
    }
    function network(value) {
      const m=/^([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:\/([1-9]|[12][0-9]|3[012]))?$/.exec(value);
      if (!m) throw Error();
      const octets=m[1].split(".").map(Number),bits=Number(m[2]||32);
      if (octets.some(x=>x>255) || octets.join(".")!==m[1]) throw Error();
      return octets.map((x,i)=>x & (255<<Math.max(0,Math.min(8,8*(i+1)-bits)))).join(".")+"/"+bits;
    }
    function domain(value) {
      const raw=value.toLowerCase().replace(/^\.+|\.+$/g,"");
      if (!raw || /[\/@:#?\\%*]/.test(raw)) throw Error();
      const host=new URL("https://"+raw).hostname;
      if (host.length>253 || !host.includes(".") || /^[0-9.]+$/.test(host) ||
        !host.split(".").every(part=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) throw Error();
      return host;
    }
    function listSource(text) {
      const url=new URL(text);
      if (!/^https:\/\//i.test(text) || text.length>1024 || /[^\x21-\x7e]|\\/.test(text) ||
          url.username || url.password || url.hash || url.port || !url.hostname.includes(".")) throw Error();
      return text;
    }
    function parseInput(kind,value) {
      if (kind==="ip") return network(value);
      if (kind==="domain") return domain(value);
      if (kind==="list") return listSource(value);
      if (kind==="vpn") return vpnSource(value);
      if (kind==="device") {
        if (!/^(?:[a-f0-9]{2}:){5}[a-f0-9]{2}$/i.test(value)) throw Error();
        return value.toLowerCase();
      }
      throw Error();
    }
    function acceptSelection() {
      const {source,selection,input}=draft;
      const selected=new Set(selection);
      const raw=input.trim();
      const entries=source==="country"?[]:source==="list"?raw.split(/\s+/).filter(Boolean):tokens(raw);
      if (input.length>8192) return problem(t("Сократите ввод до 8192 символов.","Use at most 8192 characters."));
      for (const [i,value] of entries.entries()) {
        try {selected.add(parseInput(source,value));}
        catch {
          const hint={
            domain:t("Нужно имя домена без https://, пути или маски.","Enter a domain without https://, a path or a wildcard."),
            ip:t("Укажите IPv4 или CIDR с маской от 1 до 32.","Enter an IPv4 address or a CIDR prefix from 1 to 32."),
            list:t("Укажите публичную ссылку HTTPS без логина, пароля и фрагмента.","Enter a public HTTPS URL with no credentials or fragment."),
            device:t("Проверьте MAC-адрес. Пример aa:bb:cc:dd:ee:ff.","Check the MAC address. Example aa:bb:cc:dd:ee:ff."),
            vpn:t("Укажите сеть IPv4 и при необходимости входящий интерфейс после @.","Enter an IPv4 network and an optional incoming interface after @.")
          };
          return problem(t("Элемент ","Item ")+(i+1)+". "+hint[source]);
        }
      }
      if (!selected.size) return problem(t("Сначала введите или выберите хотя бы один элемент.","Enter or select at least one item first."));
      if (selected.size>limits[source]) return problem(t("Допустимое количество","Maximum")+" · "+limits[source]);
      if (source==="vpn" && new Set([...selected].map(v=>v.split("@")[0])).size!==selected.size)
        return problem(t("Выберите один входящий интерфейс для каждой сети.","Select one incoming interface per network."));
      draft.values=[...selected];
      showExits();
    }
    function picker(place, entries, ref) {
      const finder=make("input");
      finder.id="rd-find";finder.type="search";finder.autocomplete="off";
      finder.placeholder=ref.source==="country"?t("Найти страну","Find country"):t("Найти в списке","Search list");
      finder.setAttribute("aria-label",finder.placeholder);
      finder.value=ref.lookup;
      const list=make("div","rd-picker");
      const counter=note(""),empty=note(t("Совпадений нет.","No matches."));
      const refresh=()=>{
        let matches=0;
        ref.lookup=finder.value;
        const value=finder.value.toLocaleLowerCase().trim();
        for (const row of list.children) {
          row.hidden=!row.dataset.filter.includes(value);
          if (!row.hidden) matches++;
        }
        empty.hidden=matches>0;
        counter.textContent=t("Выбрано","Selected")+" · "+ref.selection.size;
      };
      for (const {id,text,sub="",extra=""} of entries) {
        const field=make("input");
        field.type="checkbox";field.value=id;field.checked=ref.selection.has(id);
        field.onchange=()=>{
          if (field.checked) ref.selection.add(id);
          else ref.selection.delete(id);
          problem("");refresh();
        };
        const item=make("label","",field,sub?caption(text,sub):text);
        item.dataset.filter=[id,text,sub,extra].join(" ").toLocaleLowerCase();
        list.append(item);
      }
      finder.oninput=refresh;
      finder.onkeydown=e=>{
        if(e.key==="Enter") {
          e.preventDefault();
          const found=list.querySelectorAll("label:not([hidden]) input");
          if(found.length===1)found[0].click();
        }
      };
      place.replaceChildren(finder,list,empty,counter);refresh();
    }
    async function discover(place,ref) {
      const devices=ref.source==="device";
      place.append(note(t("Загружаю список…","Loading…")));
      try {
        const result=await api(devices?"routing/devices":"routing/vpn-subnets");
        if (!result || draft!==ref || !place.isConnected) return;
        const entries=devices ? result.devices.map(r=>({id:r.mac.toLowerCase(),text:r.name||r.ip||r.mac,
            sub:[r.ip,r.mac].filter(Boolean).join(" · ")})) :
          result.subnets.map(r=>({id:r.cidr+"@"+r.interface,text:r.cidr,sub:r.interface}));
        if (entries.length) picker(place,entries,ref);
        else place.replaceChildren(note(t("Список пуст. Можно ввести вручную.","No entries found. Enter a value below.")));
      } catch {
        if (draft===ref && place.isConnected) place.replaceChildren(note(t("Список недоступен. Введите вручную.","List unavailable. Enter a value below.")));
      }
    }
    function textEntry(body,ref) {
      const kind=ref.source;
      const values={
        domain:[t("Домены","Domains"),"example.org\nvideo.example.net",t("По одному имени на строку, без https:// и пути. Поддомены включены.","One name per line without https:// or a path. Includes subdomains.")],
        ip:[t("IP или подсети","IP addresses or subnets"),"192.0.2.1\n198.51.100.0/24",t("Один IPv4 или диапазон CIDR на строку. Локальные сети остаются в LAN.","One IPv4 address or CIDR range per line. Local networks stay on the LAN.")],
        list:[t("Ссылки на списки IPv4","IPv4 list URLs"),"https://example.org/ipv4.txt",t("По одной ссылке HTTPS на строку. Выход применяется к адресам из списка. Список обновляет роутер.","One HTTPS URL per line. The selected exit applies to addresses in the list. The router refreshes it.")],
        device:[t("Ввести MAC вручную","Enter MAC manually"),"aa:bb:cc:dd:ee:ff",t("Каждый MAC с новой строки.","One MAC address per line.")],
        vpn:[t("Ввести подсеть вручную","Enter subnet manually"),"10.8.0.0/24@wgsrv1",t("IPv4 или подсеть с входящим интерфейсом после @. Интерфейс можно не указывать.","IPv4 or subnet with an optional incoming interface after @.")]
      };
      const [title,sample,desc]=values[kind];
      const input=make("textarea");
      input.id="rd-values";input.rows=["vpn","device"].includes(kind)?2:5;input.placeholder=sample;
      input.value=ref.input;input.autocomplete="off";input.spellcheck=false;input.setAttribute("autocapitalize","off");
      input.oninput=()=>{ref.input=ref.inputs[kind]=input.value;problem("");};
      const hint=note(desc);hint.id="rd-input-hint";input.setAttribute("aria-describedby",hint.id);
      body.append(make("label","rd-field",title,input),hint);
      if (["domain","ip","list"].includes(kind)) {
        const file=make("input");
        file.type="file";file.accept=".txt,.lst,.list,text/plain";file.hidden=true;file.id="rd-file";
        const pick=button("rd-read",t("Загрузить из файла","Load from file"),()=>file.click());
        file.onchange=async()=>{
          const f=file.files[0];file.value="";
          if(!f)return;
          if(f.size>32768)return problem(t("Выберите текстовый файл до 32 КиБ.","Choose a text file up to 32 KiB."));
          try {
            const start=input.value;
            const raw=await f.text();
            if(draft!==ref || !file.isConnected)return;
            const joined=[start.trim(),raw.replace(/^\uFEFF/,"").split(/\r?\n/).map(x=>x.trim()).filter(x=>x && !x.startsWith("#")).join("\n")].filter(Boolean).join("\n");
            if(input.value!==start || /[\u0000\uFFFD]/.test(joined) || !joined || joined.length>8192) throw Error();
            input.value=joined;input.oninput();input.focus();
          } catch {
            if(draft===ref && file.isConnected)problem(t("Проверьте текст в UTF-8 и лимит 8192 символов. Повторите загрузку.","Check UTF-8 text and the 8192-character limit, then retry."));
          }
        };
        body.append(pick,file);
      }
    }
    function enter() {
      const ref=draft;
      const body=screen(2,kinds[ref.kind][0],ref.original?()=>{ref.values=[ref.original.value];showExits();}:chooseKind,
        action("rd-next",t("Выбрать выход","Choose exit"),acceptSelection));
      if (ref.kind==="list" && !ref.original) {
        const tabs=make("div","rd-tabs");
        for (const [mode,title] of [["list",t("Ссылка","URL")],["domain",t("Домены","Domains")],["ip",t("IP и сети","IP and CIDR")]]) {
          const tab=button("rd-tab-"+mode,title,()=>{
            ref.source=mode;ref.input=ref.inputs[mode]||"";
            ref.selection.clear();ref.target="";enter();
          });
          tab.setAttribute("aria-pressed",String(ref.source===mode));tabs.append(tab);
        }
        body.append(tabs);
      }
      if (ref.source==="country") {
        body.append(note(t("Страна определяется по IP-адресу сервера. Для конкретного сайта, в том числе в зоне .ru, можно назначить правило «Домен».",
          "The server’s IP address determines the country. For a specific site, including a .ru site, you can assign a domain rule.")));
        picker(body,countries.map(id=>({id,text:countryName(id)+" · "+id.toUpperCase(),extra:alternateNames?.of(id.toUpperCase())})),ref);
      } else {
        if (["device","vpn"].includes(ref.source)) {
          const place=group();body.append(place);discover(place,ref);
        }
        textEntry(body,ref);
      }
      if (ref.source==="domain" && dnsHint()) body.append(note(dnsHint(),"rd-warn"));
      el("rd-values")?.focus({preventScroll:true});
    }
    function plan(ref) {
      const d={...ref.base},source=ref.source;
      const keys=new Set(ref.values.map(value=>sourceKey({kind:source,value})));
      const original=ref.original;
      const assignment=explicit.includes(source);
      if (keys.size!==ref.values.length) throw Error(t("Проверьте повторяющиеся записи.","Check duplicate entries."));
      // The form sends canonical MAC rows and CIDRs. Keep separate policy
      // layers intact: removing an override reveals the underlying rule.
      const keep=collect(d).filter(row=>{
        if (row.kind!==source) return true;
        if (original && row.index===original.index && row.field===original.field && row.value===original.value) return false;
        if (ref.remove) return true;
        if (assignment && row.field) return true;
        return !keys.has(sourceKey(row));
      });
      if (assignment) {
        const rows=keep.filter(r=>!r.field).map(({kind,value,target})=>({kind,value,target}));
        if (!ref.remove) for (const value of ref.values) rows.push({kind:source,value,target:ref.target});
        if (rows.length>360 || rows.filter(r=>r.kind===source).length>limits[source] ||
            rows.reduce((n,r)=>n+r.value.length,0)>32768) throw Error(t("Слишком много правил. Сократите список.","There are too many rules. Shorten the list."));
        if (rows.length) d.assignments=rows;
        else delete d.assignments;
        if (original?.field) d[original.field]=keep.filter(r=>r.field===original.field).map(r=>r.value).join("\n");
      } else if (source==="device") {
        const lines=keep.filter(r=>r.kind==="device").map(r=>r.value+" "+(r.target==="wan"?"direct":"vpn"));
        if (!ref.remove) for (const value of ref.values) lines.push(value+" "+(ref.target==="wan"?"direct":"vpn"));
        if (lines.length>64) throw Error(t("Разрешено до 64 устройств.","Up to 64 devices are allowed."));
        d.devices=lines.sort().join("\n");
      } else {
        for (const [i,key] of addresses.entries()) {
          const lines=keep.filter(r=>r.field===key).map(r=>r.value);
          if (!ref.remove && (i===0)===(ref.target==="wan")) lines.push(...ref.values);
          if (lines.length>128) throw Error(t("Разрешено до 128 подсетей на выход.","Up to 128 subnets per exit are allowed."));
          d[key]=lines.join("\n");
        }
      }
      return d;
    }
    function overview(ref) {
      const title=ref.values.slice(0,3).map(v=>label(ref.source,v)).join(", ")+(ref.values.length>3?" +"+(ref.values.length-3):"");
      const summary=make("div","rd-summary",make("span","rd-icon",icon(ref.source)),
        caption(title,kinds[ref.source][0]+(ref.values.length>1?" · "+ref.values.length:"")));
      if (ref.values.length>3) {
        const full=make("details","",make("summary","",t("Весь список","Full list")));
        for(const v of ref.values) full.append(make("div","",label(ref.source,v)));
        return group(summary,full);
      }
      return summary;
    }
    function showRemove() {
      const ref=draft;
      const body=screen(0,t("Удалить правило?","Remove this rule?"),null,
        button("rd-remove",t("Удалить правило","Delete rule"),commit,"rd-destructive"));
      const options=new Map([...targets(ref.source),...targets("ip")].map(x=>[x.id,x]));
      body.append(overview(ref),note(t("Выход","Exit")+" → "+summary(ref.original,options)),
        note(t("Для этого назначения снова будут действовать остальные правила и маршрут по умолчанию.",
        "The remaining rules and default route will apply to this selection again.")));
    }
    function reviewKey(ref,options) {
      return JSON.stringify([options,ref.source==="domain" && dnsHint()]);
    }
    function showExits() {
      const ref=draft;
      const options=targets(ref.source);
      // A deliberately explicit choice is required, especially for direct WAN.
      ref.review=reviewKey(ref,options);
      if (!options.some(x=>x.id===ref.target)) ref.target="";
      const final=action("rd-save",t("Сохранить правило","Save rule"),commit);
      const body=screen(3,t("Через что направить?","Choose an exit"),enter,final);
      const summary=overview(ref);
      body.append(summary);
      const cards=group(),more=make("details","rd-extra",make("summary","",t("Выбрать роль или конкретный туннель","Choose a role or specific tunnel")));
      const selected=note(""),explain=note("","rd-warn");
      selected.id="rd-preview";explain.id="rd-caution";
      const update=()=>{
        const found=options.find(x=>x.id===ref.target);
        selected.textContent=found?t("Выход","Exit")+" → "+found.name:t("Выберите один из выходов.","Select an exit to continue.");
        const messages=[];
        if (ref.target==="wan") messages.push(t("Трафик пойдёт напрямую через провайдера. Сайты увидят его IP-адрес.",
          "Traffic will go directly through the ISP. Sites will see its IP address."));
        else if (found && /^(role|vless):/.test(ref.target))
          messages.push(t("Если этот выход недоступен, трафик блокируется. Резерв автоматически не включится.",
            "If this exit is unavailable, traffic is blocked. There is no automatic failover."));
        if (ref.source==="domain" && !controlled())
          messages.push(t("Правило сохранится, но заработает после настройки DNS.","The rule will be saved and will take effect once DNS is set up."));
        else if (ref.source==="domain" && dnsHint()) messages.push(dnsHint());
        if (ref.source==="vpn") messages.push(t("Правило работает для IPv4. Внешний IPv6 на выбранном входе VPN блокируется.",
          "This rule applies to IPv4. External IPv6 is blocked on the selected VPN ingress."));
        if (ref.source==="ip" && ref.target===pair && ref.base.tunnel_clients)
          messages.push(t("В дополнительных настройках задано ограничение по адресам клиентов.","The advanced configuration restricts this rule to selected clients."));
        const keys=new Set(ref.values.map(value=>sourceKey({kind:ref.source,value})));
        const conflicts=items.filter(r=>r.kind===ref.source && keys.has(sourceKey(r)) &&
          !(r.kind==="domain" && r.field) && !(ref.original && r.value===ref.original.value));
        if (conflicts.length) messages.push(t("Будут заменены совпадающие правила","Matching rules will be replaced")+" · "+conflicts.length);
        explain.textContent=messages.join(" ");
        explain.hidden=!messages.length;
        final.disabled=!found;
        for (const row of body.querySelectorAll(".rd-choice")) row.classList.toggle("rd-selected",row.querySelector("input").checked);
      };
      const extraGroups=new Map();
      for (const item of options) {
        const input=make("input");
        input.type="radio";input.name="rd-target";input.value=item.id;
        input.checked=ref.target===item.id;
        input.onchange=()=>{ref.target=item.id;problem("");update();};
        const choice=make("label","rd-choice",make("span","rd-icon",icon(item.id==="wan"?"wan":"tunnel")),
          caption(item.name,item.detail),input);
        if (item.section) {
          if (!extraGroups.has(item.section)) extraGroups.set(item.section,group(make("h3","",item.section)));
          extraGroups.get(item.section).append(choice);
          if (input.checked) more.open=true;
        } else cards.append(choice);
      }
      body.append(cards);
      if (extraGroups.size) {
        more.append(...extraGroups.values());body.append(more);
      } else if (["device","ip"].includes(ref.source)) {
        body.append(note(t("Для этого типа доступны автоматический маршрут через туннели и прямой WAN.",
          "This rule type supports the automatic tunnel route and direct WAN.")));
      }
      body.append(selected,explain);update();
    }
    function stale(ref) {
      problem(conflict);
      const reload=button("rd-reload",t("Обновить выбор","Refresh selection"),()=>{
        if (dirty()) return problem(editFirst);
        if (ref.original) {
          const fresh=items.find(r=>r.kind===ref.original.kind && r.field===ref.original.field &&
            sourceKey(r)===sourceKey(ref.original));
          if (!fresh) {close();status(t("Правило уже удалено.","The rule has been removed."));return;}
          if (ref.remove || ref.values.length===1 && ref.values[0]===ref.original.value) {
            ref.values=[fresh.value];
            if (ref.source!=="country") ref.input=ref.inputs[ref.source]=fresh.value;
          }
          ref.original=fresh;
        }
        ref.base=state.routing;ref.target="";
        if(ref.remove)showRemove();else showExits();
      });
      el("rd-error").append(" ",reload);
    }
    async function commit() {
      const ref=draft;
      if (!ref || pending) return;
      const issue=ready();
      if (issue) return problem(issue);
      if (!sameSection(ref.base,state.routing) || (!ref.remove && ref.review!==reviewKey(ref,targets(ref.source)))) return stale(ref);
      if (!ref.remove && !targets(ref.source).some(x=>x.id===ref.target)) return problem(t("Выберите выход.","Choose an exit."));
      let next;
      try {next=plan(ref);} catch (err) {return problem(err.message);}
      // Reassigning an unchanged rule must not rewrite the configuration
      // merely because the same entry moved to the end of an array.
      const sameRules=policy=>collect(policy).map(r=>JSON.stringify([r.kind,r.value,r.field,r.target])).sort();
      if (sameSection(next,ref.base) || JSON.stringify(sameRules(next))===JSON.stringify(sameRules(ref.base))) {
        close();status(t("Такое правило уже есть.","This rule already exists."));return;
      }
      pending=true;
      const controls=[...modal.querySelectorAll("button,input")].filter(node=>!node.disabled);
      for(const node of controls) node.disabled=true;
      modal.setAttribute("aria-busy","true");
      problem("");
      try {
        const ok=await save(next,ref.base);
        if (draft!==ref) return;
        if (!ok) return stale(ref);
        search.value=filter.value="";page=0;drawRules();
        close();
        status(ref.remove?t("Правило удалено.","Rule removed."):
          t("Сохранено","Saved")+" · "+ref.values.length+" → "+summary({target:ref.target},new Map(targets(ref.source).map(x=>[x.id,x]))));
      } catch(err) {
        if (draft!==ref) return;
        if (err.status===412) stale(ref);
        else problem(err.message);
      } finally {
        pending=false;modal.removeAttribute("aria-busy");
        for (const node of controls) node.disabled=false;
      }
    }
    return {render,close,clear};
  };
})();
