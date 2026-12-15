"""Normalize only structured defensive CVE metadata, never raw vulnerability prose."""
import os
import argparse, collections, concurrent.futures, json, re, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from collect import request
ROOT=Path(os.environ.get('THREAT_INTEL_WORKSPACE', str(Path.cwd() / 'threat-intel-workspace'))).resolve()
TW=timezone(timedelta(hours=8))
META='https://cveawg.mitre.org/api/cve/'
PROFILE_GROUPS={
 'memory':'119 120 121 122 125 131 190 401 415 416 787 822 824 825 843 911',
 'dos':'248 252 369 400 405 406 407 617 770 833',
 'file':'22 23 36 59 73',
 'rce':'74 77 78 88 93 94 95 917',
 'auth':'287 288 290 305 306 640 798',
 'scope':'250 266 269 284 639 732 862 863',
 'local':'362 367 1188',
 'tls':'295 319 326 327',
 'exposure':'200 201 212 312 532 538 668',
 'supply':'345 346 434 494 502 829',
 'xss':'79','csrf':'352','ssrf':'918','sql':'89',
}
CWE={i:p for p,ids in PROFILE_GROUPS.items() for i in ids.split()}
ORDER={'sql':0,'ssrf':0,'xss':0,'csrf':0,'rce':1,'file':2,'auth':3,'scope':4,'memory':5,'dos':6,'exposure':7,'local':8,'supply':9,'tls':10}
def read(p): return json.loads(p.read_text(encoding='utf-8'))
def safe(s,n=120):
 if not isinstance(s,str): return ''
 s=' '.join(s.split())
 return s if 0<len(s)<=n and re.fullmatch(r'[\w .+&:(),/‐‑–-]+',s) and not any(i in s for i in ('://','..','//')) else ''
def iso(s):
 try:
  t=datetime.fromisoformat(s)
  return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(TW).isoformat(timespec='seconds')
 except (TypeError,ValueError): return '未載'
def metric(c):
 ms=[]
 for key,rows in c.get('metrics',{}).items():
  if key not in ('cvssMetricV40','cvssMetricV31','cvssMetricV30'):continue
  for m in rows:
   cv=m.get('cvssData',{}); sc=cv.get('baseScore')
   if isinstance(sc,(int,float)) and 0<=sc<=10:ms.append((sc,cv,m))
 return max(ms,key=lambda x:(x[0],x[1]['version'],x[2].get('type')=='Primary'),default=(0,{},{}))
def candidates(staging):
 run=read(staging/'run.json')
 rows=read(staging/'nvd-private-transient.json') if (staging/'nvd-private-transient.json').exists() else []
 kv=read(staging/'kev-private-transient.json') if (staging/'kev-private-transient.json').exists() else {'vulnerabilities':[]}
 kevs={v['cveID']:v for v in kv.get('vulnerabilities',[])}
 out={}
 for row in rows:
  c=row['cve']; i=c['id']; score,cv,m=metric(c)
  if re.fullmatch(r'CVE-\d{4}-\d{4,}',i) and c.get('vulnStatus')!='Rejected' and (score>=7 or i in kevs):out[i]=(c,score,cv,m)
 return run,rows,kevs,out
def get(i):
 try:
  d=request(META+i)
  if d.get('cveMetadata',{}).get('cveId')==i and d.get('cveMetadata',{}).get('state')=='PUBLISHED':return i,d
 except (RuntimeError,ValueError,KeyError):pass
 return i,{}
def get_affected(c,d,k):
 aff=d.get('containers',{}).get('cna',{}).get('affected',[])
 names=[]; affected=[]; bounds=[]
 for a in aff:
  product=safe(a.get('product')); vendor=safe(a.get('vendor'))
  if not product or product.lower() in ('n/a','unknown','unspecified','not applicable'):continue
  name=(vendor+' '+product if vendor and vendor.lower() not in ('n/a','unknown') and vendor.lower() not in product.lower() else product)
  if name not in names:names.append(name)
  for v in a.get('versions',[]):
   ver=safe(v.get('version')); lt=safe(v.get('lessThan')); le=safe(v.get('lessThanOrEqual')); status=v.get('status')
   if status=='affected' and ver and ver not in ('0','n/a','unknown'):
    span=(ver+' 以上、低於 '+lt if lt else ver+' 至 '+le if le else ver)
    if span and span not in affected:affected.append(span)
   elif status=='affected' and lt:affected.append('低於 '+lt)
   elif status=='affected' and le:affected.append('至 '+le)
   if status=='unaffected' and ver and re.match(r'^\d',ver) and ver not in bounds:bounds.append(ver)
 if not names:
  for cfg in c.get('configurations',[]):
   for n in cfg.get('nodes',[]):
    for m in n.get('cpeMatch',[]):
     if not m.get('vulnerable'):continue
     s=m.get('criteria','').split(':')
     if len(s)<6:continue
     name=safe(' '.join(s[3:5]).replace('_',' '));v=safe(s[5]);lt=safe(m.get('versionEndExcluding'));le=safe(m.get('versionEndIncluding'));start=safe(m.get('versionStartIncluding'))
     if name and name not in names:names.append(name)
     span=('自 '+start+'，' if start else '')+('低於 '+lt if lt else '至 '+le if le else v)
     if span and span not in affected:affected.append(span)
 if not names and k:
  n=safe(k.get('vendorProject','')+' '+k.get('product',''))
  if n:names=[n]
 fix='CNA 將 '+ '、'.join(bounds[:8]) +' 標為不受影響；須依公告核對對應產品及分支。' if bounds else '尚未從結構化記錄核實修補版；請以對應原廠公告為準。'
 return '／'.join(names[:6]) or '產品待原廠公告確認', '；'.join(dict.fromkeys(affected))[:420] or '版本須依原廠公告核對', fix
def main():
 p=argparse.ArgumentParser();p.add_argument('staging',type=Path);p.add_argument('--preview',action='store_true');a=p.parse_args()
 run,rows,kevs,cs=candidates(a.staging);day=run['day']
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:cna=dict(pool.map(get,cs))
 # No raw CNA cache is saved to the filesystem.
 cov=read(a.staging/'coverage.json')
 verified=sum(bool(x) for x in cna.values()); kev_ok=(a.staging/'kev-private-transient.json').exists()
 for q in cov:
  if q['id']=='nist-nvd' and (a.staging/'nvd-private-transient.json').exists():q['status']='已查 NVD API 台北公告時間窗；依 NVD published，與原廠首次公布時間可能不同'
  if q['id']=='cisa-kev' and kev_ok:q['status']='已讀官方 KEV 快照，與本期候選 CVE 比對'
  if q['id']=='cve-program' and verified:q['status']=f'已以 CVE Program 核對 {verified} 筆高／嚴重候選；非當日全站逐篇檢查'
 items=[]
 for i,(c,sc,cv,m) in cs.items():
  d=cna[i]; k=kevs.get(i,{})
  prod,affected,fix=get_affected(c,d,k)
  weak={nm for ws in c.get('weaknesses',[]) for t in ws.get('description',[]) if (nm:=re.fullmatch(r'CWE-(\d+)',t['value']))}
  w=sorted({nm[1] for nm in weak},key=int)
  prof=min((CWE[x] for x in w if x in CWE),key=lambda y:ORDER[y],default='unknown')
  net=cv.get('attackVector')=='NETWORK'
  ar='T1190' if net and prof in ('rce','auth','sql','ssrf','file') and cv.get('userInteraction')=='NONE' else ''
  if prof=='dos' and net and cv.get('userInteraction')=='NONE':ar='T1499.004'
  canonical='https://www.cve.org/CVERecord?id='+i
  ref=[{'source_id':'nist-nvd','url':'https://nvd.nist.gov/vuln/detail/'+i}]
  if d:ref.append({'source_id':'cve-program','url':canonical})
  if k:ref.append({'source_id':'cisa-kev','url':'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'})
  track=d.get('containers',{}).get('cna',{}).get('references',[])
  for reff in track:
   u=reff.get('url',''); z=urlsplit(u)
   if z.scheme!='https' or z.username or z.password or z.port or z.query or z.fragment:continue
   if z.hostname=='support.apple.com' and re.fullmatch(r'/(?:[a-z]{2}-[a-z]{2}/)?\d{6}',z.path):ref.append({'source_id':'apple','url':u})
   if z.hostname=='access.redhat.com' and z.path=='/security/cve/'+i:ref.append({'source_id':'redhat','url':u})
  md=d.get('cveMetadata',{})
  cnapub=iso(md.get('datePublished'))
  pub=iso(c.get('published'))+'（NVD）'+('；CNA '+cnapub if cnapub!='未載' else '')
  row=dict(id=i,product=prod,profile=prof,score=sc,score_ver=cv.get('version','未評分'),score_source='NVD 收錄分數（'+('主要' if m.get('type')=='Primary' else '其他')+'評分來源；完整來源見原紀錄）',kev=bool(k),network=net,published=pub,updated=iso(c.get('lastModified')),affected=affected,fix=fix,sources=ref,attack=ar,attack_basis='依 CVSS 與結構化 CWE 推定的防守對照；不代表已證實攻擊或實際外網可達。' if ar else '僅憑結構化紀錄不足以可靠對照，未強行標記。')
  items.append(row)
 by=collections.Counter(x['id'] for x in cov)
 assert len(cov)==55 and len(by)==55
 t=datetime.fromisoformat(run['end']).strftime('%H:%M')
 is_preview=a.preview or datetime.fromisoformat(run['end']).time() < datetime.strptime('23:59:59','%H:%M:%S').time()
 scope=('速報（非日結）' if is_preview else '日結')+f'｜台北時間 00:00–{t}。NVD 索引 {len(rows)} 筆紀錄，依 CVSS 3.x／4.0 的最高收錄分數 ≥7 或 KEV 命中納入；已核對 {verified}/{len(cs)} 筆 CVE Program 的結構化原始紀錄。其餘收錄入口未逐篇全量確認。修補狀態以分支及官方公告為準。'
 if run.get('failures'): scope+=' 官方索引有失敗；本次資料部分不完整，空結果不代表無漏洞。'
 priority='先盤點已確認曝險的外網服務及受影響管理平面；已列 KEV 者優先核對。對高分但修補版未確定的項目，先限制管理來源，保留調查所需日誌。確認裝置型號及套件分支後，以原廠公告為準。'
 item={'day':day,'scope':scope,'editorial':priority,'coverage':cov,'items':items}
 (ROOT/'intake').mkdir(parents=True,exist_ok=True)
 (ROOT/'intake'/f'{day}.json').write_text(json.dumps(item,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
 print(json.dumps({'date':day,'NVD':len(rows),'CNA':verified,'CVE':len(cs),'KEV':sum(x['kev'] for x in items),'coverage2xx':sum(x.get('http','').startswith('2') for x in cov),'cutoff':t},ensure_ascii=False))
if __name__=='__main__':main()
