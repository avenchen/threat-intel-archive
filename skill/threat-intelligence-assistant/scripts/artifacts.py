"""Verify and package local defensive reports; this script never writes to a service."""
import argparse
import hashlib
import html
import json
import os
import re
import shutil
import zipfile
from base64 import b64encode
from collections import Counter
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

ASSETS = Path(__file__).resolve().parents[1] / 'assets'
ROOT = Path(os.environ.get('THREAT_INTEL_WORKSPACE', str(Path.cwd() / 'threat-intel-workspace'))).resolve()
SOURCES = json.loads((ASSETS / 'sources.json').read_text(encoding='utf-8'))
IDENT = r'(?:CVE-\d{4}-\d{4,}|TVN-\d{9,})'
FILTER = (ASSETS / 'report-filters.js').read_text(encoding='utf-8').strip()
def day_arg(s):
    d = date.fromisoformat(s)
    if s != d.isoformat(): raise ValueError('日期必須為 YYYY-MM-DD')
    return s
def require(ok, message):
    if not ok: raise ValueError(message)
def load(p): return json.loads(p.read_text(encoding='utf-8'))
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def files(d):
    return [ROOT / 'intake' / (d + '.json'), *[ROOT / 'report' / d / n for n in ('daily.md','daily.html','coverage.json','risks.json')], *[ROOT / s['path'] / (d + '.json') for s in SOURCES]]

class Article(HTMLParser):
    def __init__(self):
        super().__init__(); self.links=[]; self.ids=set(); self.risks=[]; self.unsafe=False
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if a.get('id'): self.ids.add(a['id'])
        if tag=='details' and 'risk' in (a.get('class') or '').split():
            self.risks.append((a.get('id'),a.get('data-level'),a.get('data-mapped'),a.get('data-kev')))
        if tag=='a': self.links.append(a.get('href') or '')
        if tag in ('iframe','object','embed','base') or any(k.startswith('on') for k in a):self.unsafe=True

def verified(d):
    f=files(d)
    require(len(f)==60 and all(p.is_file() for p in f),'輸入、日報或 55 個來源紀錄不完整')
    intake, md, page, cov, rows = f[:5]
    x = load(intake); coverage = load(cov); risks = load(rows)
    require(x.get('day')==d and d in md.read_text(encoding='utf-8') and isinstance(x.get('scope'),str),'日期不一致')
    require(Counter(s.get('group') for s in SOURCES)=={'intl':40,'tw':10,'observation':5},'來源名冊分組錯誤')
    require(Counter(s['id'] for s in coverage)==Counter(s['id'] for s in SOURCES),'覆蓋名冊不一致')
    require(all(isinstance(s.get('status'),str) and s['status'] for s in coverage),'缺來源狀態')
    ids=[r.get('id','') for r in risks]
    require(len(ids)==len(set(ids)) and all(re.fullmatch(IDENT,i) for i in ids),'識別碼錯誤或未去重')
    mdids = re.findall(r'^### ('+IDENT+r')｜', md.read_text(encoding='utf-8'), re.M)
    require(mdids==ids,'Markdown 明細與資料不一致')
    markup = page.read_text(encoding='utf-8')
    p=Article();p.feed(markup); p.close()
    require(not p.unsafe and d in markup,'日報 HTML 日期不符或含不支援的內容')
    require(p.risks==[(r['id'],r['level'],str(int(bool(r.get('attack')))),str(int(bool(r.get('kev'))))) for r in risks],'HTML 明細與資料不一致')
    require(set(('risk-query','risk-level','risk-source','risk-mapped','risk-kev','risk-count'))<=p.ids,'日報缺少篩選控制')
    scripts=re.findall(r'<script>([\s\S]*?)</script>',markup,re.I)
    h=b64encode(hashlib.sha256(FILTER.encode()).digest()).decode()
    require(scripts==[FILTER] and markup.lower().count('<script')==1 and h in markup,'HTML 腳本或內容安全政策不符')
    for u in p.links:
        if u.startswith('#'):continue
        z=urlsplit(u); host=(z.hostname or '').lower()
        require(z.scheme=='https' and host and not z.username and not z.password and not host.endswith(('.onion','.local','.internal')) and host not in ('localhost','drive.google.com','docs.google.com'),'HTML 有不允許的連結')
    known={s['id'] for s in SOURCES}
    for risk in risks:
        require(risk.get('sources') and {s['source_id'] for s in risk['sources']} <= known,'缺已登錄資料來源')
    for expected,path in zip(SOURCES,f[5:]):
        item=load(path)
        require(item.get('source',{}).get('id')==expected['id'],'逐來源紀錄路徑錯誤')
    levels=Counter(r['level'] for r in risks)
    require(set(levels)<= {'嚴重','高風險'},'來源風險等級不符')
    return {'date':d,'edition':'速報' if '速報' in x['scope'] else '日結',
            'count':len(risks),'critical':levels['嚴重'],'high':levels['高風險'],'sha256':sha(page)}

def pack(d, out):
    meta=verified(d)
    out.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_DEFLATED) as z:
        for path in files(d):z.write(path,path.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(out) as z:require(not z.testzip() and len(z.namelist())==60,'封裝錯誤')
    return {**meta,'zip_sha256':sha(out)}

HOME_JS = """const q=document.querySelector('#date-query');const rows=[...document.querySelectorAll('[data-date]')];const n=document.querySelector('#shown');function apply(){const value=q.value.trim();let count=0;for(const r of rows){r.hidden=!r.dataset.date.includes(value);if(!r.hidden)count++;}n.textContent='顯示 '+count+' / '+rows.length+' 份';}q.addEventListener('input',apply);apply();"""
def archive(days, out):
    require(not out.exists(),'輸出必須為新目錄；不要覆寫上一版網站')
    metas=[verified(d) for d in sorted(set(days),reverse=True)]
    out.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=out.parent) as tmp:
        tree=Path(tmp)/'site'; tree.mkdir()
        for m in metas:
            d=m['date']; q=tree/'report'/d; q.mkdir(parents=True)
            body=(ROOT/'report'/d/'daily.html').read_text(encoding='utf-8')
            nav='<nav aria-label="日報導覽"><a href="../../index.html">返回日報總覽</a></nav>'
            require('<main><header>' in body,'日報版型不符')
            (q/'index.html').write_text(body.replace('<main><header>', '<main>'+nav+'<header>',1),encoding='utf-8')
            m['published_sha256']=sha(q/'index.html')
        li=''.join(f"""<li data-date="{m['date']}"><a href="report/{m['date']}/index.html">{m['date']} {m['edition']}</a> <span class="crit">嚴重 {m['critical']}</span> <span class="high">高風險 {m['high']}</span></li>""" for m in metas)
        h=b64encode(hashlib.sha256(HOME_JS.encode()).digest()).decode()
        content=f"""<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{h}'; base-uri 'none'">
<title>高風險漏洞日報總覽</title><style>body{{background:#091421;color:#e4ebf7;font:16px/1.65 system-ui,sans-serif;margin:0}}main{{width:min(900px,92%);margin:2rem auto}}h1{{color:#a7ecff}}label,input{{font:inherit}}input{{border:1px solid #a7ecff;margin:0 .6rem;padding:.45rem;color:#fff;background:#122d44}}ul{{padding:0;list-style:none}}li{{padding:1rem;background:#152942;margin:.7rem 0;border-radius:12px}}a{{color:#8ae5f8}}span{{display:inline-block;border-radius:8px;padding:0 .5rem;margin-left:.45rem}}.crit{{background:#762e47}}.high{{background:#70491f}}</style>
<main><h1>高風險漏洞日報總覽</h1><label>按日期查詢 <input type="search" id="date-query" placeholder="YYYY-MM-DD"></label><output id="shown" aria-live="polite"></output><ul>{li}</ul></main><script>{HOME_JS}</script></html>"""
        (tree/'index.html').write_text(content,encoding='utf-8')
        (tree/'archive.json').write_text(json.dumps(metas,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        shutil.move(str(tree),str(out))
    return metas

def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    v=sub.add_parser('verify');v.add_argument('day',type=day_arg)
    z=sub.add_parser('pack');z.add_argument('day',type=day_arg);z.add_argument('--out',required=True,type=Path)
    a=sub.add_parser('archive');a.add_argument('--date',required=True,action='append',type=day_arg);a.add_argument('--out',required=True,type=Path)
    args=p.parse_args()
    try:
        result=verified(args.day) if args.cmd=='verify' else pack(args.day,args.out) if args.cmd=='pack' else archive(args.date,args.out)
    except (ValueError,OSError,KeyError) as exc:p.exit(2,str(exc)+'\n')
    print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':main()
