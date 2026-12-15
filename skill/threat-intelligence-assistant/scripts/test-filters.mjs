import fs from 'node:fs';
import assert from 'node:assert/strict';
import vm from 'node:vm';
const form={hidden:true,handlers:{},addEventListener(k,fn){this.handlers[k]=fn;},reset(){query.value=level.value=source.value=''; mapped.checked=kev.checked=false;}};
const query={value:'',focus(){}}, level={value:''}, source={value:''}, mapped={checked:false},kev={checked:false};
const reset={addEventListener(_,fn){this.click=fn;}}, count={}, empty={};
const details=[
  {textContent:'CVE-2099-99001 示範服務 Alpha',dataset:{level:'嚴重',sources:'nist-nvd twcert-tvn',mapped:'1',kev:'0'}},
  {textContent:'CVE-2099-99002 示範套件 Beta',dataset:{level:'高風險',sources:'cisa-kev',mapped:'0',kev:'1'}}
];
const nodes={'risk-filter':form,'risk-query':query,'risk-level':level,'risk-source':source,'risk-mapped':mapped,'risk-kev':kev,'risk-reset':reset,'risk-count':count,'risk-empty':empty};
const doc={getElementById:k=>nodes[k],querySelectorAll:s=>(assert.equal(s,'details.risk'),details)};
vm.runInNewContext(fs.readFileSync(new URL('../assets/report-filters.js',import.meta.url),'utf8'),{document:doc});
assert.equal(form.hidden,false);assert.equal(count.textContent,'顯示 2 / 2 筆');
query.value='ＡＬＰＨＡ'; level.value='嚴重'; source.value='twcert-tvn'; mapped.checked=true; form.handlers.input();
assert.equal(details[0].hidden,false); assert.equal(details[1].hidden,true);
kev.checked=true; form.handlers.change(); assert.equal(empty.hidden,false);
reset.click();assert.equal(empty.hidden,true);assert.equal(count.textContent,'顯示 2 / 2 筆');
kev.checked=true; form.handlers.change(); assert.equal(details[0].hidden,true); assert.equal(details[1].hidden,false);
console.log('PASS: 日報不限條件、正規化搜尋、等級/來源/ATT&CK/KEV 疊加、清除及無結果。');
