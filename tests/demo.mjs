// Exercise the static demonstration logic without a browser or external libraries.
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import assert from 'node:assert/strict';
const html=readFileSync(new URL('../design/NPS.html',import.meta.url),'utf8');
const code=html.match(/<script>([\s\S]*?)<\/script>/)[1];
const nodes={page:{},stats:{},view:{},detail:{},nav:{}};
let saved;
const document={
 querySelector:k=>nodes[k],getElementById:k=>nodes[k],
 createElement:()=>({click(){}})
};
Object.assign(nodes,{q:{value:''},group:{value:''},stage:{value:''},result:{},matches:{}});
const ctx={document,innerWidth:1000,Blob,URL:{createObjectURL(blob){saved=blob;return 'blob:demo'}},setTimeout(){}};
runInNewContext(code,ctx);
assert.match(nodes.view.innerHTML,/INC-042/);
ctx.tab(1);
assert.doesNotMatch(nodes.detail.innerHTML,/192\.0\.2\.9/);
assert.match(nodes.detail.innerHTML,/CORR-01/);
ctx.confirmRead();
ctx.setFilter('new');
assert.doesNotMatch(nodes.view.innerHTML,/INC-042/);
ctx.selectCase(1);
assert.match(nodes.view.innerHTML,/HEALTH-01/);
ctx.goto(1);
assert.match(nodes.view.innerHTML,/Wstrzymany/);
ctx.goto(2);
assert.match(nodes.view.innerHTML,/TUF/);
ctx.resetDemo();
ctx.tab(2);
ctx.downloadReport();
const report=JSON.parse(await saved.text());
assert.equal(report.acknowledged,false);
assert.equal(report.remediation_confirmed,false);
assert.doesNotMatch(JSON.stringify(report),/192\.0\.2\.9/);
console.log('PASS offline demo logic & redacted report');

ctx.goto(3);
assert.match(nodes.result.textContent,/196 \/ 196/);
nodes.q.value="Wazuh";ctx.toolsFilter();
assert.match(nodes.matches.innerHTML,/wazuh/);
assert.match(nodes.result.textContent,/1 \/ 196/);
nodes.group.value="backup";ctx.toolsFilter();assert.match(nodes.result.textContent,/0 \/ 196/);
console.log('PASS catalog and filters');
