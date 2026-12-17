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

HOME_JS = """const q=document.querySelector('#date-query');const rows=[...document.querySelectorAll('[data-date]')];const n=document.querySelector('#shown');const empty=document.querySelector('#empty');function apply(){const value=q.value.trim();let count=0;for(const r of rows){const hit=r.dataset.date.includes(value);r.hidden=!hit;if(hit)count++;}n.textContent='顯示 '+count+' / '+rows.length+' 份';if(empty)empty.hidden=count>0;}q.addEventListener('input',apply);apply();"""

HOME_CSS = """:root{color-scheme:dark}*{box-sizing:border-box}
body{background:radial-gradient(1100px 560px at 50% -12%,#17293f 0%,#0a1120 58%);color:#e4ebf7;font:16px/1.6 system-ui,-apple-system,"Noto Sans TC",sans-serif;margin:0;min-height:100vh}
main{width:min(1040px,92%);margin:0 auto;padding:2.4rem 0 3rem}
.hero{text-align:center;margin-bottom:1.4rem}
.hero h1{margin:.2rem 0;font-size:clamp(1.5rem,4vw,2.2rem);background:linear-gradient(90deg,#7fe3ff,#b79cff);-webkit-background-clip:text;background-clip:text;color:transparent}
.hero .sub{color:#93a4c0;margin:.35rem 0;font-size:.95rem}
.hero .upd{color:#7fe3ff;font-size:.85rem;margin:.5rem 0 0;letter-spacing:.02em}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:.8rem;margin:1.6rem 0}
@media(max-width:640px){.kpis{grid-template-columns:repeat(2,1fr)}}
.kpi{background:#121f35;border:1px solid #22314d;border-radius:14px;padding:.95rem 1rem;text-align:center}
.kpi .kpi-n{font-size:1.9rem;font-weight:700;line-height:1}
.kpi .kpi-l{color:#93a4c0;font-size:.8rem;margin-top:.4rem}
.kpi.crit .kpi-n{color:#ff6f9c}.kpi.high .kpi-n{color:#ffb454}
.toolbar{display:flex;align-items:center;gap:.7rem;margin:1.3rem 0 .4rem}
.toolbar label{color:#93a4c0;font-size:.9rem;white-space:nowrap}
#date-query{flex:1;border:1px solid #2b3f63;border-radius:10px;padding:.58rem .85rem;color:#fff;background:#0f1b30;font:inherit}
#date-query:focus{outline:2px solid #7fe3ff55;border-color:#7fe3ff}
#shown{color:#93a4c0;font-size:.82rem;white-space:nowrap}
ul.grid{list-style:none;padding:0;margin:.5rem 0 0;display:grid;grid-template-columns:repeat(auto-fill,minmax(248px,1fr));gap:1rem}
.card{display:block;text-decoration:none;color:inherit;background:#13203a;border:1px solid #22314d;border-radius:16px;padding:1.1rem 1.15rem;transition:transform .12s,border-color .12s,box-shadow .12s}
.card:hover{transform:translateY(-3px);border-color:#7fe3ff66;box-shadow:0 12px 26px -14px #000}
.ctop{display:flex;align-items:center;justify-content:space-between;margin-bottom:.5rem}
.cdate{font-weight:600;font-size:1.05rem;color:#dbe7ff}
.edition{font-size:.72rem;padding:.14rem .55rem;border-radius:999px;font-weight:600}
.ed-daily{background:#143b4d;color:#7fe3ff;border:1px solid #1d5a73}
.ed-flash{background:#4a3410;color:#ffce7a;border:1px solid #6b4a1a}
.total{font-size:2rem;font-weight:700;color:#fff;line-height:1}
.total small{font-size:.8rem;font-weight:400;color:#93a4c0}
.bar{display:flex;height:9px;border-radius:999px;overflow:hidden;margin:.7rem 0 .55rem;background:#0f1b30}
.seg{display:block;height:100%}.seg.crit{background:#e23d6d}.seg.high{background:#e59a3c}
.legend{display:flex;gap:.7rem;font-size:.78rem}
.k{display:inline-flex;align-items:center;gap:.35rem;color:#c3d0e6}
.k::before{content:"";width:9px;height:9px;border-radius:3px;display:inline-block}
.k.crit::before{background:#e23d6d}.k.high::before{background:#e59a3c}
#empty{color:#93a4c0;text-align:center;padding:1.4rem;background:#121f35;border:1px dashed #2b3f63;border-radius:12px;margin-top:1rem}
.foot{text-align:center;color:#64748b;font-size:.75rem;margin-top:2.2rem}.foot a{color:#7fe3ff}"""

def _card(m):
    ed = 'ed-daily' if m['edition'] == '日結' else 'ed-flash'
    c, hi = m['critical'], m['high']
    return (f'<li data-date="{m["date"]}"><a class="card" href="report/{m["date"]}/index.html">'
            f'<div class="ctop"><span class="cdate">{m["date"]}</span><span class="edition {ed}">{m["edition"]}</span></div>'
            f'<div class="total">{m["count"]:,}<small> 項高風險</small></div>'
            f'<div class="bar" role="img" aria-label="嚴重 {c}，高風險 {hi}">'
            f'<i class="seg crit" style="flex:{c}"></i><i class="seg high" style="flex:{hi}"></i></div>'
            f'<div class="legend"><span class="k crit">嚴重 {c}</span><span class="k high">高風險 {hi}</span></div>'
            f'</a></li>')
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
        li=''.join(_card(m) for m in metas)
        days=len(metas); total=sum(m['count'] for m in metas); tcrit=sum(m['critical'] for m in metas); thigh=sum(m['high'] for m in metas); latest=metas[0]['date'] if metas else '—'
        h=b64encode(hashlib.sha256(HOME_JS.encode()).digest()).decode()
        content=f"""<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{h}'; base-uri 'none'">
<title>高風險漏洞日報總覽</title><style>{HOME_CSS}</style>
<main>
<header class="hero"><h1>威脅情資 · 高風險漏洞日報</h1><p class="sub">每日自動彙整 NVD · CISA KEV · CVE Program　·　純防禦通報，不含可重現利用細節</p><p class="upd">最新歸檔　{latest}</p></header>
<section class="kpis"><div class="kpi"><div class="kpi-n">{days}</div><div class="kpi-l">歸檔天數</div></div><div class="kpi"><div class="kpi-n">{total:,}</div><div class="kpi-l">累計高風險項</div></div><div class="kpi crit"><div class="kpi-n">{tcrit:,}</div><div class="kpi-l">嚴重 Critical</div></div><div class="kpi high"><div class="kpi-n">{thigh:,}</div><div class="kpi-l">高風險 High</div></div></section>
<div class="toolbar"><label for="date-query">按日期查詢</label><input type="search" id="date-query" placeholder="YYYY-MM-DD"><output id="shown" aria-live="polite"></output></div>
<ul class="grid">{li}</ul><p id="empty" hidden>查無符合的日報</p>
<p class="foot">由 GitHub Actions 每日自動產出並發佈　·　<a href="https://github.com/avenchen/threat-intel-archive">原始碼與資料歸檔</a></p>
</main><script>{HOME_JS}</script></html>"""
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
