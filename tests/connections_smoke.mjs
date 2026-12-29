// Synthetic responses for the full, authenticated RU/EN panel smoke test.
import assert from "node:assert/strict";

const network={lan:"192.168.10.1",wan:"eth3",wans:["eth3","eth4"],
  lans:[{host:"192.168.10.1",device:"br0",network:"192.168.10.0/24"}]};
const item={id:"p1",type:"hysteria2",name:"<svg onload=bad()>",group:"g1",direction:"WG1",device:"7",
  sources:["test.txt"],server:"edge.example.net",port:5443,engine:"Hysteria 2",blocked:[],warnings:[]};
const group={id:"g1",title:"Example",direction:"WG1",device:"7",country:"",expected:"",
  selected:"p1",order:["p1","p2"],strategy:"manual",interval:0,wan:"auto",tun:"",ports:[],enabled:false,
  dns:{mode:"cloudflare",address:"",family:"auto",cache:60,split:[],fallback:""}};
const template=[{id:"g1",host:"192.168.10.1",allow:["192.168.10.0/24"],mode:"socks5",port:1079,udp:true}];
const items=[item,{...item,id:"p2",type:"amneziawg",warnings:["shared_key"]}];
const direct={...item,id:"direct",group:"direct-wan",server:"",type:"direct",direction:"WAN",device:""};
const base={schema:1,rev:"original",items,direct,network,template,slots:[{slot:"primary",rail:"wgclt1"}],groups:[group,
  {...group,id:direct.group,title:"Direct WAN",direction:"WAN",selected:"direct",device:"",order:["direct"]}],
  engines:{hysteria2:{available:true,name:"HY2"},nexus:{available:false,name:"Nexus",experimental:true}},
  status:{},events:[],trial:null,undo:false};
let view=structuredClone(base);
let requested=[];
export function connectionsAPI(req,res) {
  const cmd=req.url.split("/")[3];
  function send(value,status=200) {
    res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store"});
    res.end(JSON.stringify(value));
  }
  if (!cmd) return send(view);
  assert.equal(req.method,"POST");
  assert.equal(req.headers["x-csrf"],"test-session");
  let raw="";
  req.on("data",chunk=>raw+=chunk);
  req.on("end",()=>{
    const params=JSON.parse(raw);
    requested.push(cmd);
    if (cmd==="preview") {
      assert.equal(Buffer.from(params.files[0].data,"base64").toString(),"synthetic");
      return send({items:[item],token:"fixture",added:1,summary:{files:1,unique:1,joined:0,types:{hysteria2:1},groups:1}});
    }
    if (cmd==="cancel"||cmd==="apply") {
      assert.equal(params.token,"fixture");
      return send({added:1});
    }
    if (cmd==="plan"||cmd==="change") {
      assert.equal(params.updates.ports.length,1);
      assert.equal(params.updates.ports[0].port,1079);
      assert.equal(params.updates.enabled,true);
      assert.equal(params.updates.tun,"primary");
      assert.deepEqual(params.updates.rules,[{device:"br0",priority:100,mac:"",source:"192.168.10.0/24",source6:"",protocol:"all",port:0}]);
      const after={...group,...params.updates};
      if (cmd==="plan") return send({before:[group],after:[after],review:"demo",stamp:100,timeout:120,warnings:["disconnect"]});
      assert.equal(params.review,"demo");
      assert.equal(params.ack,true);
      if (params.password!=="fixture") return send({error:"reenter"},403);
      view.groups[0]=after;
      view.rev="changed";
      view.trial={id:"pending",seconds:120};
      return send({trial:view.trial});
    }
    if (cmd==="revert") {
      assert.equal(params.id,"pending");
      view=structuredClone(base);
      return send({confirmed:false});
    }
    assert.fail(cmd);
  });
}

export async function checkConnections({lang,ev,click,viewport,wait,loaded}) {
  requested=[];
  const root="#page-connections ";
  const get=selector=>"document.querySelector("+JSON.stringify(root+selector)+")";
  const until=selector=>wait(()=>ev("!!"+get(selector)),selector);
  const press=async selector=>{await until(selector); await click(root+selector);};
  const type=(selector,text)=>ev("(()=>{const e="+get(selector)+";e.value="+JSON.stringify(text)+
      ";e.dispatchEvent(new Event('input',{bubbles:true}));})()");
  async function fit(stage) {
    for (const width of [320,375,721,1250]) {
      await viewport(width);
      const sizes=await ev("[document.documentElement.scrollWidth,innerWidth]");
      assert.ok(sizes[0]<=width,lang+" "+stage+" "+sizes);
    }
  }
  await until(".cx-card");
  assert.equal(await ev(get(".cx-summary .cx-primary")+".textContent"),lang==="ru"?"Импортировать":"Import");
  await fit("cards");
  await type(".cx-tools input","unmatched");
  assert.equal(await ev(get(".cx-card")),null);
  await type(".cx-tools input","edge.example.net");
  await press(".cx-tools button");
  await until(".cx-table");
  await fit("compare");
  await press(".cx-stage button.quiet");
  await press(".cx-list .cx-card button.quiet");
  await until(".cx-stage button.quiet");
  await press(".cx-stage button.quiet");
  for (const end of [".cx-sub",".cx-primary"]) {
    await press(".cx-summary .cx-primary");
    await until(".cx-import textarea");
    await fit("import");
    await type(".cx-import textarea","synthetic");
    await press(".cx-import button.cx-primary");
    await until(".cx-table tbody tr td:nth-child(5)");
    assert.equal(await ev(get(".cx-table svg")),null);
    assert.ok(await ev(get(".cx-table")+".textContent.includes('<svg')"));
    await fit("review");
    await press(".cx-stage .cx-actions button"+end);
    await until(".cx-summary");
  }
  await press(".cx-card .cx-primary");
  await until(".cx-ports");
  await press(".cx-stage .cx-actions .cx-sub");
  await until(".cx-port");
  await ev("(()=>{const e=Array.from(el('page-connections').querySelectorAll('select')).find(n=>Array.from(n.options).some(o=>o.value==='primary'));e.value='primary'; e.dispatchEvent(new Event('change'));})()");
  await press(".cx-ingress summary");
  await press(".cx-ingress button.cx-sub");
  await until(".cx-rules .cx-port");
  await press(".cx-dns summary");
  await fit("settings");
  await press(".cx-stage button.cx-primary");
  await until(".cx-stage input[type=password]");
  await fit("plan");
  await press(".cx-stage input[type=checkbox]");
  for (const key of ["wrong","fixture"]) {
    await type(".cx-stage input[type=password]",key);
    await press(".cx-stage button.cx-primary");
    if (key==="wrong") {
      await until(".cx-error");
      assert.ok(await ev(get(".cx-stage button.cx-primary")+".disabled"));
      assert.equal(await ev(get(".cx-stage input[type=password]")+".value"),"");
    }
  }
  await until(".cx-trial .cx-sub");
  await fit("trial");
  await press(".cx-trial .cx-sub");
  await wait(()=>ev(get(".cx-trial")+".hidden"),"revert");
  assert.deepEqual(requested,["preview","cancel","preview","apply","plan","change","change","revert"]);
  await click("[data-page=overview]");
  await loaded("overview");
  assert.equal(await ev("el('page-connections').childElementCount"),0);
  console.log("Chrome connections "+lang+" OK, import, filtering, comparison, diagnostics, template, reauth, rollback, 320 to 1250 px");
}
