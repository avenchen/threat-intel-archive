"""Render verified, normalized defensive disclosures. No network or active testing."""
import os
import argparse, base64, hashlib, html, json, re
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ASSETS = Path(__file__).resolve().parents[1] / 'assets'
ROOT = Path(os.environ.get('THREAT_INTEL_WORKSPACE', str(Path.cwd() / 'threat-intel-workspace'))).resolve()
PROFILES = json.loads((ASSETS / 'profiles.json').read_text())
SOURCES = json.loads((ASSETS / 'sources.json').read_text())
IDS = {s['id'] for s in SOURCES}
T = {'T1190':'利用外部可達應用程式','T1203':'利用客戶端應用程式','T1499.004':'利用應用程式或系統漏洞造成端點拒絕服務','T1557':'中間人攻擊','T1078.001':'預設帳號'}
def attack_url(t): return 'https://attack.mitre.org/techniques/' + t.replace('.', '/') + '/'
def esc(x):return html.escape(str(x),quote=True)
def link(u):
 p=urlsplit(u)
 if p.scheme!='https' or not p.hostname or p.username or p.password or p.hostname.endswith('.onion') or any(x in u for x in ('\n','\r','<','>',' ')):raise ValueError('來源網址必須是公開 HTTPS')
 return u
def dump(path,data):
 path.parent.mkdir(parents=True,exist_ok=True)
 path.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def filter_markup(available_sources):
 options=''.join(f'<option value="{esc(s["id"])}">{esc(s["name"])}</option>' for s in available_sources)
 return '<form id="risk-filter" class="filters" role="search" aria-label="風險明細搜尋與篩選" hidden>\n<div class="filter-grid">\n  <label for="risk-query">關鍵字<input id="risk-query" type="search" autocomplete="off" placeholder="CVE 編號、產品、ATT&CK、修補關鍵字"></label>\n  <label for="risk-level">風險等級<select id="risk-level"><option value="">全部等級</option><option value="嚴重">嚴重</option><option value="高風險">高風險</option></select></label>\n  <label for="risk-source">來源<select id="risk-source"><option value="">全部來源</option>'+options+'</select></label>\n</div>\n<div class="filter-actions"><label><input id="risk-mapped" type="checkbox"> 已對照 ATT&amp;CK</label><label><input id="risk-kev" type="checkbox"> 已列入 KEV</label><button type="button" id="risk-reset">清除篩選</button><output id="risk-count" role="status" aria-live="polite"></output></div>\n</form><p id="risk-empty" class="empty" hidden>沒有符合條件的漏洞。請更換關鍵字或清除篩選。</p>\n<noscript><p>若要使用搜尋與篩選，請下載此 HTML，再以支援 JavaScript 的瀏覽器開啟。下方仍可閱讀完整明細。</p></noscript>'

def rendered(raw):
 day=date.fromisoformat(raw['day']).isoformat()
 out=ROOT/'report'/day; out.mkdir(parents=True,exist_ok=True)
 observed=defaultdict(list); merged={}
 reviewed={x['id']:x for x in raw.get('coverage',[]) if x['id'] in IDS}
 for raw_item in raw['items']:
  x=dict(raw_item); ident=x['id'].upper()
  if not re.fullmatch(r'CVE-\d{4}-\d{4,}|TVN-\d{9,}',ident):raise ValueError(ident)
  ident=x.get('canonical_id',ident).upper()
  if not re.fullmatch(r'CVE-\d{4}-\d{4,}|TVN-\d{9,}',ident):raise ValueError(ident)
  x['id']=ident
  if not ((x.get('score') or 0)>=7 or x.get('kev') or x.get('severity_reason')):continue
  if not x.get('sources'):raise ValueError(f'{ident} 缺來源')
  for s in x['sources']:
   if s['source_id'] not in IDS:raise ValueError(s['source_id'])
   link(s['url'])
  if ident not in merged:
   kind,path,detect,mit,t=PROFILES[x['profile']]
   x['kind']=kind;x.setdefault('path',path);x.setdefault('detect',detect);x.setdefault('mitigate',mit)
   x.setdefault('attack',(t if t!='T1190' or x.get('network') else ''))
   x.setdefault('attack_basis','行為推定，未證實入侵。' if x['attack'] else '目前證據不足，未強行對應。')
   x.setdefault('affected','尚待原廠確認')
   x.setdefault('fix','未核對到可引用的修補版本；先採下述緩解，再依原廠公告確認。')
   merged[ident]=x
  else:
   prev=merged[ident]; prev['sources']+=x['sources']; prev['kev']=bool(prev.get('kev') or x.get('kev'))
   if str(x.get('vendor_severity','')).casefold()=='critical':prev['vendor_severity']='critical'
   if not prev.get('severity_reason') and x.get('severity_reason'):prev['severity_reason']=x['severity_reason']
   if x.get('score') is not None and x['score']>(prev.get('score') or 0):
    for key in ['score','score_source','score_ver']:prev[key]=x.get(key)
 for x in merged.values():
  x['sources']=list({(s['source_id'],s['url']):s for s in x['sources']}.values())
  x['level']='嚴重' if (x.get('score') or 0)>=9 or str(x.get('vendor_severity','')).casefold()=='critical' else '高風險'
  for sid in {s['source_id'] for s in x['sources']}:
   obj=dict(x);obj['sources']=[s for s in x['sources'] if s['source_id']==sid];observed[sid].append(obj)
 for s in SOURCES:
  sub=ROOT/s['path'];sub.mkdir(parents=True,exist_ok=True)
  (sub/'README.md').write_text(f"# {s['name']}\n\n- 類別：{s['scope']}\n- 公開入口：<{s['url']}>\n- 模式：{s['mode']}\n",encoding='utf-8')
  dump(sub/f'{day}.json',{'source':s,'coverage':reviewed.get(s['id'],{'status':'未核對'}),'items':observed[s['id']]})
 xs=sorted(merged.values(),key=lambda x:(not x.get('kev',False),-(x.get('score') or 0),x['id']))
 cov=[{**s,**reviewed.get(s['id'],{'status':'未核對'})} for s in SOURCES]
 stats=Counter(x['level'] for x in xs)
 c=sum(c['status'].startswith('入口可達') for c in cov)
 k=sum(bool(x.get('kev')) for x in xs)
 kev_checked=reviewed.get('cisa-kev',{}).get('status','').startswith('已讀官方 KEV')
 dump(out/'coverage.json',cov)
 dump(out/'risks.json',xs)
 def refs(x):return '；'.join(f"[{s['source_id']}]({s['url']})" for s in x['sources'])
 def descr(x):
  technique=x['attack']; maptext=f"[{technique}]({attack_url(technique)}) {T.get(technique,'')}" if technique else '未映射'
  return [('受影響範圍',x['affected']),('修補版本／狀態',x['fix']),('風險來源',(f"CVSS {x.get('score_ver','')} {x['score']}（{x.get('score_source','未載')}）；" if x.get('score') else '未有可用 CVSS 評分；')+(str(x['severity_reason'])+'；' if x.get('severity_reason') else '')+('列入 KEV' if x.get('kev') else ('未見於已查 KEV 快照，不代表未遭利用' if kev_checked else 'KEV 資料未完整核對，不代表未遭利用'))),('防禦視角路徑',x['path']),('ATT&CK',maptext+'。'+x['attack_basis']),('偵測',x['detect']),('緩解',x['mitigate']),('發布／更新',x.get('published','未載')+' / '+x.get('updated','未載')),('來源',refs(x))]
 scope=raw['scope']
 heading='威脅情資分析助理｜高風險漏洞日報'
 md=[f'# {heading}',f'**{day}（Asia/Taipei）**',scope,f"**{len(xs)} 筆不重複風險｜嚴重 {stats['嚴重']}｜高風險 {stats['高風險']}｜KEV 命中 {k}**",raw.get('editorial',''), '## 閱讀方式\n\n以 CVE 或已確認的等價公告識別碼去重。分數和來源同列；CVSS 不等於本組織實際曝險。ATT&CK 對照是防守假設，未列入不等於無風險。修補後以版本／套件清冊與正常業務測試驗證。','## 風險明細']
 for x in xs:
  md.append(f"### {x['id']}｜{x['product']}｜{x['level']}\n\n**{x['kind']}**\n\n"+'\n'.join(f'- **{p}：** {v}' for p,v in descr(x)))
 md.append('## 55 個來源覆蓋\n\nHTTP 可達僅是入口檢查，不代表已讀當天公告。\n\n'+'\n'.join(f"- [{s['name']}]({s['url']})｜{s['status']}" for s in cov))
 (out/'daily.md').write_text('\n\n'.join(md)+'\n',encoding='utf-8')
 css="""body{margin:0;background:#091421;color:#e4ebf7;font:16px/1.65 system-ui,'Noto Sans TC',sans-serif}main{width:min(1100px,92%);margin:auto;padding:32px 0 70px}header{border:1px solid #24466b;border-radius:24px;padding:clamp(18px,5vw,52px);background:linear-gradient(112deg,#172851,#103848)}h1{font-size:clamp(26px,5vw,48px);line-height:1.2}a{color:#8ae5f8}h2{margin-top:35px}h3{font-size:20px;margin:4px 0 12px}p{white-space:pre-line}section,details{background:#142336;border:1px solid #263b54;border-radius:16px;margin:14px 0;padding:20px}summary{cursor:pointer}.risk{border-left:6px solid #f5ba6f}.critical{border-left-color:#ff7f8f}.pills{display:flex;gap:12px;flex-wrap:wrap}.pill{background:#20416b;padding:8px 14px;border-radius:14px;font-weight:bold}.red{background:#762e47}.amber{background:#70491f}.teal{background:#126057}dt{color:#a6d3fa;font-weight:700}dd{margin:0 0 10px 0}nav{margin-top:17px}nav a{margin-right:16px}ol,ul{padding-left:24px}small{color:#b6cadf}@media print{body{background:white;color:black}section,details,header{background:white;color:black}a,dt{color:#12427a}}"""
 css += """[hidden]{display:none!important}.filters{padding:19px;background:#102b41;border:1px solid #325673;border-radius:16px;margin:0 0 18px}.filter-grid{display:grid;gap:12px;grid-template-columns:minmax(0,2fr) minmax(120px,1fr) minmax(120px,1fr)}.filters label{display:block;color:#d7edff;font-weight:600}.filters input[type=search],.filters select{display:block;box-sizing:border-box;width:100%;margin-top:5px;background:#0a1b2c;color:#eaf3ff;border:1px solid #496482;border-radius:9px;padding:10px;font:inherit;min-height:44px}.filters input::placeholder{color:#abbed2}.filter-actions{display:flex;align-items:center;flex-wrap:wrap;gap:12px 18px;margin-top:14px}.filters button{background:#234762;color:#eff8ff;border:1px solid #6786a6;border-radius:9px;padding:8px 12px;font:inherit;cursor:pointer}.filters :focus-visible{outline:3px solid #85ecdc;outline-offset:2px}.filters output{color:#9eebdf;margin-left:auto}.empty{padding:16px;background:#142336;border:1px solid #526985;border-radius:12px}@media(max-width:670px){.filter-grid{grid-template-columns:1fr}.filters output{margin-left:0}}"""
 used_sources={s['source_id'] for x in xs for s in x['sources']}
 script=(ASSETS/'report-filters.js').read_text(encoding='utf-8').strip()
 script_hash=base64.b64encode(hashlib.sha256(script.encode('utf-8')).digest()).decode('ascii')
 body=[f'<header><small>DEFENSIVE INTELLIGENCE · {day} · ASIA/TAIPEI</small><h1>{heading}</h1><p>{esc(scope)}</p><div class="pills"><span class="pill">{len(xs)} 筆去重</span><span class="pill red">{stats["嚴重"]} 嚴重</span><span class="pill amber">{stats["高風險"]} 高風險</span><span class="pill teal">{k} KEV 命中</span></div><nav><a href="#risks">風險明細</a><a href="#coverage">來源覆蓋</a></nav></header>',f'<section><h2 style="margin-top:0">今日優先處置</h2><p>{esc(raw.get("editorial",""))}</p><small>ATT&CK 對照是防守假設。實際優先級請依資產盤點、外網暴露與利用證據調整。</small></section><h2 id="risks">風險明細</h2>',filter_markup([s for s in SOURCES if s["id"] in used_sources])]
 for x in xs:
  dd=[]
  for title,val in descr(x):
   value=esc(val)
   if title=='來源':value='；'.join(f'<a href="{esc(s["url"])}">{esc(s["source_id"])}</a>' for s in x['sources'])
   if title=='ATT&CK' and x['attack']:value=f'<a href="{esc(attack_url(x["attack"]))}">{esc(x["attack"]+" "+T.get(x["attack"],""))}</a>。{esc(x["attack_basis"])}'
   dd.append(f'<dt>{esc(title)}</dt><dd>{value}</dd>')
  source_values=' '.join(dict.fromkeys(s['source_id'] for s in x['sources']))
  body.append(f'<details data-level="{esc(x["level"])}" data-sources="{esc(source_values)}" data-mapped="{int(bool(x.get("attack")))}" data-kev="{int(bool(x.get("kev")))}" class="risk {"critical" if x["level"]=="嚴重" else ""}" id="{esc(x["id"])}"><summary>{esc(x["id"])} ｜ {esc(x["product"])} ｜ {esc(x["level"])} {esc(x.get("score",""))}</summary><p>{esc(x["kind"])}</p><dl>{"".join(dd)}</dl></details>')
 body.append('<section id="coverage"><h2 style="margin-top:0">55 個來源覆蓋</h2><p>入口可達不等於已核對當日公告；未確認不等於沒有候選項。</p><ul>'+''.join(f'<li><a href="{esc(s["url"])}">{esc(s["name"])}</a> ｜ {esc(s["status"])}</li>' for s in cov)+'</ul></section>')
 (out/'daily.html').write_text('<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; script-src \'sha256-'+script_hash+'\'"><title>'+heading+'</title><style>'+css+'</style></head><body><main>'+''.join(body)+'</main><script>'+script+'</script></body></html>',encoding='utf-8')
 print(day,len(xs),dict(stats),k)
 return out
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('input',type=Path);a=p.parse_args();rendered(json.loads(a.input.read_text(encoding='utf-8')))
