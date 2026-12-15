"""Fetch public NVD and CISA KEV indexes and test the 55 registered endpoints.
Raw responses are transient; do not attach them, because advisory text can
contain technical exploit detail. The reporting input is edited defensive JSON.
"""
import argparse, concurrent.futures, json, subprocess
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode
ASSETS=Path(__file__).resolve().parents[1]/'assets'
TW=timezone(timedelta(hours=8))
S=json.loads((ASSETS/'sources.json').read_text())
KEV='https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'
NVD='https://services.nvd.nist.gov/rest/json/cves/2.0'
def curl(url, body=True):
 cmd=['curl','-sS','--proto','=https','--proto-redir','=https','--max-time','26','--max-redirs','0']
 if body: cmd+=['--fail','--max-filesize','32000000']
 else: cmd+=['-o','/dev/null','-w','%{http_code}']
 return subprocess.run(cmd+[url],capture_output=True,text=True)
def inventory(src):
 url={'cisa-kev':KEV,'nist-nvd':NVD+'?resultsPerPage=1'}.get(src['id'],src['url'])
 try:
  p=curl(url,False); code=p.stdout
  status='入口可達，未逐篇驗證' if p.returncode==0 and code.startswith('2') else '入口無法確認／須人工複核'
 except OSError:
  code='';status='未檢查（無 curl）'
 return {'id':src['id'],'status':status,'http':code,'url_checked':url,'checked_utc':datetime.now(timezone.utc).isoformat()}
def request(u):
 p=curl(u)
 if p.returncode:raise RuntimeError(f'未能讀取官方來源：{p.returncode}')
 return json.loads(p.stdout)
def fetch_nvd(start,end,kind):
 seen=[]; key=('pubStartDate','pubEndDate') if kind=='publish' else ('lastModStartDate','lastModEndDate')
 while True:
  q={key[0]:start,key[1]:end,'startIndex':len(seen),'resultsPerPage':2000}
  page=request(NVD+'?'+urlencode(q))
  rows=page.get('vulnerabilities',[]);seen+=rows
  if len(seen)>=page['totalResults']:return seen
  if not rows:raise RuntimeError('NVD 分頁未完成')
if __name__=='__main__':
 ap=argparse.ArgumentParser()
 ap.add_argument('day',type=date.fromisoformat)
 ap.add_argument('staging',type=Path)
 p=ap.parse_args(); start=datetime.combine(p.day,datetime.min.time(),TW)
 if start>datetime.now(TW):ap.error('不可使用未來日期')
 end=min(start+timedelta(days=1,milliseconds=-1),datetime.now(TW))
 p.staging.mkdir(parents=True,exist_ok=True)
 fmt=lambda x:x.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
 def save(n,v):(p.staging/n).write_text(json.dumps(v,ensure_ascii=False,indent=2))
 with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
  fs=pool.submit(fetch_nvd,fmt(start),fmt(end),'publish')
  fk=pool.submit(request,KEV)
  coverage=list(pool.map(inventory,S));save('coverage.json',coverage)
  failures=[]
  for name,f in [('nvd-private-transient.json',fs),('kev-private-transient.json',fk)]:
   try:save(name,f.result())
   except Exception as e:failures.append([name,str(e)])
  save('run.json',{'day':p.day.isoformat(),'start':start.isoformat(),'end':end.isoformat(),'failures':failures})
  print('入口檢查',len(coverage),'，官方索引錯誤',len(failures))
  raise SystemExit(bool(failures))
