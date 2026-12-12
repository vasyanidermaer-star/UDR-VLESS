const assert=require("node:assert/strict"), fs=require("fs"), vm=require("vm");
const html=fs.readFileSync("vless/static/index.html","utf8");
const nodes={};
const mock=()=>({dataset:{},value:"",append(...items){items.forEach(item=>item.parentElement=this)}});
for (const [,id] of html.matchAll(/ id="([^"]+)"/g)) nodes[id]=mock();
const ctx=vm.createContext({document:{getElementById:id=>nodes[id],createElement:mock},assert});
const code=fs.readFileSync("vless/static/app.js","utf8").split("function dnsValue()")[0];
vm.runInContext(code+`
const data={running:true,rail:"wgclt1",main:{host:"a"},backup:{host:"b"},routing:{...Object.fromEntries(rtKeys.map(k=>[k,""])),mode:"geoip",countries:"cn",geoip_cn:true,geourl_cn:false}};
showRouting(data);rtButtons();assert(!el("cn-bases").hidden);assert.deepEqual(rtValue(),data.routing);
el("rt-geourl_cn").checked=true;editRouting();assert(!el("rt-apply").disabled);
assert(rtValue().geourl_cn);el("rt-geoip_cn").checked=false;editRouting();assert(!el("rt-apply").disabled);
el("rt-geourl_cn").checked=false;editRouting();assert(el("rt-apply").disabled);
countryInputs.get("cn").checked=false;countryInputs.get("hk").checked=true;editRouting();
assert(el("cn-bases").hidden);assert(!el("rt-apply").disabled);
`,ctx);
console.log("CN form OK");