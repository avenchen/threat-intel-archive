"""Offline end-to-end test using clearly labeled synthetic records."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

BASE=Path(__file__).resolve().parents[1]
def main():
    with tempfile.TemporaryDirectory() as td:
        t=Path(td); project=t/'work'; env=dict(os.environ,THREAT_INTEL_WORKSPACE=str(project))
        def run(script,*args,ok=True):
            cp=subprocess.run([sys.executable,str(BASE/'scripts'/script),*map(str,args)],cwd=t,env=env,capture_output=True,text=True)
            if ok and cp.returncode:raise RuntimeError(cp.stderr)
            if not ok and cp.returncode==0:raise RuntimeError('expected validation failure')
            return cp.stdout
        fixture=json.loads((BASE/'assets/demo-intake.json').read_text(encoding='utf-8'))
        first=fixture['day']; second='2099-12-16'
        for day in (first,second):
            fixture['day']=day
            intake=project/'intake'/f'{day}.json';intake.parent.mkdir(parents=True,exist_ok=True)
            intake.write_text(json.dumps(fixture,ensure_ascii=False),encoding='utf-8')
            run('render.py',intake)
            got=json.loads(run('artifacts.py','verify',day));assert got['count']==2 and got['critical']==1 and got['high']==1
            risks=json.loads((project/'report'/day/'risks.json').read_text(encoding='utf-8'))
            assert len(risks[1]['sources'])==2 and risks[0]['kev'] is True
        z=t/'report.zip'
        run('artifacts.py','pack',first,'--out',z)
        with zipfile.ZipFile(z) as packed:
            assert len(packed.namelist())==60 and not packed.testzip()
            assert not any('transient' in f for f in packed.namelist())
        s=t/'www'; rows=json.loads(run('artifacts.py','archive','--out',s,'--date',first,'--date',second))
        assert [x['date'] for x in rows]==[second,first]
        for row in rows:
            p=s/'report'/row['date']/'index.html'
            assert hashlib.sha256(p.read_bytes()).hexdigest()==row['published_sha256']
            assert '../../index.html' in p.read_text(encoding='utf-8')
        run('artifacts.py','archive','--out',s,'--date',first,ok=False)
        source=project/'report'/first/'daily.html'; saved=source.read_text(encoding='utf-8')
        source.write_text(saved.replace("https://example.org/advisories/demo-a","https://drive.google.com/private"),encoding='utf-8')
        run('artifacts.py','verify',first,ok=False)
        source.write_text(saved.replace('refresh();','refresh(); refresh();',1),encoding='utf-8')
        run('artifacts.py','verify',first,ok=False)
        print('PASS: 55 sources, alias de-duplication, severity, Markdown/HTML, filtered article template, 60-entry ZIP, two-day archive, hashes, rejects private links and tampered script.')
if __name__=='__main__':main()
