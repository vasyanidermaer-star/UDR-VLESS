/* Synthetic panel fixtures. No request goes outside the isolated test server. */
import assert from "node:assert/strict";
const kinds=["vless","nexus","hysteria2","wireguard","amneziawg","socks5","http","https"];
const samples=kinds.map((type,n)=>({
  id:String(n+1).padStart(20,"0"),type,server:"gateway.example.test",port:4400+n,
  name:n===4?"<img src=x onerror=bad()>":"Example "+n,role:n===0?"main":n===1?"backup":null,
  active:!n,assigned:n<2,available:true,saved:true,removable:n>1,direction:n===2?"WG1":"",
  country:n===2?"DE":"",pinned:n===2,ms:n===0?36:null,check:{},warnings:n===3?["key_in_use"]:[],blocked:[],udp:n<6
}));
const key="fake-panel-secret", credential="fixture-hy2", host="test.example.net";
const newItem={...samples[2],id:"a".repeat(20),name:"Berlin test",server:host,port:443};
const empty=()=>({items:structuredClone(samples),rev:"a".repeat(32),rail:"wgclt1",wan:"eth3",trial:null,
  roles:{main:samples[0].id,backup:samples[1].id},engines:Object.fromEntries(kinds.map(k=>[k,true]))});
let state=empty(),lastPlan,seen=[];
export function largeInventory(size,assigned) {
  state=empty();
  if (!size) return;
  const first=assigned?2:0;
  if (!assigned) state.roles={};
  state.items=Array.from({length:size},(_,n)=>({
    ...samples[n%samples.length], id:String(n+1).padStart(20,"0"),
    name:"Tunnel "+(n+1)+" / "+"example".repeat(6), assigned:n<first, active:assigned && !n,
    role:n<first?samples[n].role:null, removable:n>=first
  }));
}
export function tunnelsAPI(req,res) {
  function send(value,status=200) {
    res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store"});
    res.end(JSON.stringify(value));
  }
  const action=req.url.split("/")[3];
  if (!action) return send(state);
  assert.equal(req.method,"POST");
  assert.equal(req.headers["x-csrf"],"test-session");
  let raw="";
  req.on("data",s=>raw+=s);
  req.on("end",()=>{
    seen.push(action);
    const data=JSON.parse(raw);
    const item=state.items.find(i=>i.id===data.id);
    switch(action) {
      case "preview": {
        const input=Buffer.from(data.files[0].data,"base64").toString();
        assert.equal(data.kind,"hysteria2");
        assert.equal(data.label,newItem.name);
        if (input.startsWith("{")) {
          const opts=JSON.parse(input);
          assert.equal(opts.server,host+":443");
          assert.equal(opts.auth,credential);
        } else assert.equal(input,"hy2://"+credential+"@"+host+":443");
        return send({items:[newItem],added:1,token:"tenant-preview"});
      }
      case "cancel": return send({cancelled:true});
      case "save":
        assert.equal(data.token,"tenant-preview");
        state.items.push(structuredClone(newItem));
        return send({added:1});
      case "probe":
        assert.deepEqual(Object.keys(data).sort(),["id","rev"]);
        item.check={ms:56,exit:"192.0.2.3",ok:true,time:Math.floor(Date.now()/1000)};
        return send(item.check);
      case "rename":
        item.name=data.label;
        return send({ok:true});
      case "remove":
        assert.ok(item.removable);
        assert.equal(data.password,key);
        state.items=state.items.filter(i=>i.id!==data.id);
        return send({ok:true});
      case "plan": {
        lastPlan=data.choices;
        const row=uid=>state.items.find(i=>i.id===uid);
        const info=i=>({type:i.type,host:i.server,port:i.port});
        return send({review:"b".repeat(64),stamp:55,warnings:["same_ip"],timeout:120,ips:["192.0.2.7","192.0.2.7"],
          wan:state.wan,required:Object.keys(data.choices),before:{main:info(samples[0]),backup:info(samples[1])},
          after:{main:info(row(data.choices.main || state.roles.main)),backup:info(row(data.choices.backup || state.roles.backup))}});
      }
      case "apply":
        assert.equal(data.review,"b".repeat(64));
        assert.deepEqual(data.choices,lastPlan);
        assert.ok(data.ack);
        if (data.password!==key) return send({error:"Check password"},403);
        state.trial={id:"trial",remaining:67,ready:false,roles:Object.keys(data.choices),
          waiting:data.choices.main?"route":"probe_backup"};
        return send({trial:state.trial});
      case "confirm": case "revert":
        assert.equal(state.trial.id,data.id);
        if(action==="confirm") assert.ok(state.trial.ready);
        state.trial=null;
        return send({confirmed:action==="confirm"});
      default: assert.fail(action);
    }
  });
}

export async function checkTunnels({lang,ev,click,viewport,wait,loaded}) {
  seen=[];
  const base="#page-tunnels ";
  const get=sel=>"document.querySelector("+JSON.stringify(base+sel)+")";
  const until=sel=>wait(()=>ev("!!"+get(sel)+" && !"+get(sel)+".matches(':disabled') && !!"+get(sel)+".offsetWidth"),sel);
  const press=async sel=>{await until(sel);await click(base+sel);};
  const fill=(sel,val,event="input")=>ev("(()=>{const e="+get(sel)+";e.value="+JSON.stringify(val)+
    ";e.dispatchEvent(new Event('"+event+"',{bubbles:true}));})()");
  async function fit(stage) {
    for(const width of [320,375,721,928,1250]) {
      await viewport(width);
      const sizes=await ev("[document.documentElement.scrollWidth,innerWidth,...['#tunnel-library','.tn-items','.tn-area','.tn-row'].map(k=>document.querySelector(k)).filter(n=>n?.offsetWidth).map(n=>n.scrollWidth-n.clientWidth)]");
      assert.ok(sizes[0]<=width && sizes.slice(2).every(n=>n<=1),lang+" "+stage+" "+sizes);
    }
  }
  await until(".tn-row .tn-test");
  const add=".tn-head .tn-primary";
  assert.equal(await ev(get(add)+".textContent"),lang==="ru"?"Добавить туннель":"Add tunnel");
  assert.equal(await ev(get("#main-editor .saved-mode")+".textContent"),lang==="ru"?"Мои туннели":"My tunnels");
  assert.equal(await ev("document.querySelectorAll('.tn-row').length"),8);
  assert.equal(await ev("document.querySelectorAll('.tn-row img').length"),0);
  await fit("list");
  await fill(".tn-search input","WG1");
  assert.equal(await ev("document.querySelectorAll('.tn-row').length"),1);
  await fill(".tn-search input","");
  await fill(".tn-search select","hysteria2","change");
  await press(".tn-test");
  await until(".tn-check .tn-good");
  assert.ok(await ev(get(".tn-check")+".textContent.includes('56')"));
  await fill(".tn-search select","","change");
  for (const manual of [true,false]) {
    await press(add);
    await until(".tn-kind");
    assert.equal(await ev(get(".tn-kind")+".options.length"),9);
    for(const kind of kinds) {
      await fill(".tn-kind",kind,"change");
      if(kind!=="vless") {
        await press(".tn-area .switch button:last-child");
        await until(".tn-manual input");
        if(manual && ["wireguard","amneziawg","https","nexus"].includes(kind)) await fit(kind);
      }
    }
    await fill(".tn-kind","hysteria2","change");
    await fill(".tn-name",newItem.name);
    if(manual) {
      await press(".tn-area .switch button:last-child");
      await fill(".tn-manual input",host);
      await fill(".tn-manual input[type=password]",credential);
    } else await fill(".tn-raw","hy2://"+credential+"@"+host+":443");
    await fit("import");
    await press(".tn-preview");
    await until(".tn-save");
    await fit("preview");
    assert.ok(await ev("!el('tunnel-library').innerHTML.includes('"+credential+"')"));
    await press(manual?".tn-area button.quiet":".tn-save");
    await until(add);
  }
  assert.equal(await ev("document.querySelectorAll('.tn-row').length"),9);
  assert.equal(await ev(get(".tn-row.tn-added strong")+".textContent"),newItem.name);
  await fill(".tn-search input",newItem.name);
  await press(".tn-rename");
  await fill(".tn-area input","Frankfurt");
  await press(".tn-area .tn-primary");
  await until(add);
  await fill(".tn-search input","Frankfurt");
  await press(".tn-remove");
  await fill(".tn-area input",key);
  await press(".tn-danger");
  await until(add);
  await fill(".tn-search input","");
  assert.equal(await ev("document.querySelectorAll('.tn-row').length"),8);

  for(const [role,id] of [["main",samples[2].id],["backup",samples[4].id]]) {
    await press("#"+role+"-editor .saved-mode");
    await fill("#"+role+"-editor .saved-list",id,"change");
  }
  await press("#apply");
  await until(".tn-plan");
  assert.deepEqual(lastPlan,{main:samples[2].id,backup:samples[4].id});
  await fit("combined");
  await press(".tn-area button.quiet");
  for (const role of ["backup","main"]) {
    await press(".tn-row[data-type=hysteria2] .tn-"+role);
    await until(".tn-plan");
    assert.deepEqual(lastPlan,{[role]:samples[2].id});
    assert.ok(await ev(get(".tn-apply")+".disabled"));
    await fit("role");
    await fill(".tn-area input[type=password]",key);
    await press(".tn-area input[type=checkbox]");
    await press(".tn-apply");
    await until(".tn-revert");
    assert.ok(await ev(get(".tn-confirm")+".disabled"));
    const trialMessage=await ev(get(".tn-trial")+".innerText");
    assert.ok(trialMessage.includes("67"));
    assert.match(trialMessage,role==="main"?/не подтвердил маршрут|Route not verified/:/Резервный туннель|backup tunnel/);
    assert.ok(await ev("el('editors').disabled"));
    await fit("trial");
    if (role==="main") {
      state.trial.ready=true;
      await ev("window.UDRTunnels.refresh()");
      await press(".tn-confirm");
    } else await press(".tn-revert");
    await until(add);
    assert.ok(await ev("!el('editors').disabled"));
  }
  assert.deepEqual(seen,["probe","preview","cancel","preview","save","rename","remove",
    "plan","plan","apply","revert","plan","apply","confirm"]);
  await press(add);
  await fill(".tn-raw",credential);
  await click("[data-page=overview]");
  await loaded("overview");
  assert.ok(await ev("!el('tunnel-library').childElementCount"));
  state=empty();
  console.log("PASS tunnel workflows "+lang+" · 8 transports, import, probe, edit, pair, trial, confirmation, revert");
}
