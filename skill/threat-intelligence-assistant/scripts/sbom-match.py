"""Correlate an SBOM against archived high-risk daily reports (defensive, offline).

名稱比對：把 SBOM 內的元件名稱／版本與各日高風險漏洞的「廠商 產品」字串比對，
標示「可能相關、需人工確認」。不做 CPE 範圍判定，不宣稱你一定受影響；未列出的
項目也不代表安全（命名差異可能漏判）。SBOM 與輸出屬私有資產，本工具不寫入 repo。

用法：
  python3 -I scripts/sbom-match.py --sbom <sbom.json> [--date D ...|--all] \
      --workspace <THREAT_INTEL_WORKSPACE> --out <私有輸出目錄> [--alias alias.json]
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

# 僅用於判斷「有意義的元件 token」；比對時漏洞端字串仍保留這些字。
NOISE = {
    'the', 'inc', 'corp', 'corporation', 'ltd', 'llc', 'gmbh', 'co', 'company',
    'software', 'foundation', 'project', 'community', 'server', 'client', 'service',
    'framework', 'library', 'module', 'plugin', 'app', 'application', 'for', 'and',
    'of', 'by', 'systems', 'technologies', 'technology', 'group', 'solutions', 'team',
    'open', 'source', 'edition', 'version', 'core', 'common', 'utils', 'util', 'lib',
    'api', 'sdk', 'tool', 'tools', 'manager', 'agent', 'pro', 'plus', 'free',
}
# 純廠商名：單獨出現不足以構成比對（避免同廠牌全命中造成雜訊）。
VENDOR = {
    'apache', 'google', 'microsoft', 'oracle', 'ibm', 'amazon', 'aws', 'cisco',
    'adobe', 'red', 'hat', 'redhat', 'eclipse', 'mozilla', 'dell', 'sap', 'vmware',
    'broadcom', 'fortinet', 'paloalto', 'juniper', 'huawei', 'samsung', 'intel',
}


def norm_tokens(text):
    return [t for t in re.split(r'[^a-z0-9]+', (text or '').lower()) if t]


def significant(tokens):
    out = set()
    for t in tokens:
        if len(t) < 3 or t.isdigit() or t in NOISE or t in VENDOR:
            continue
        out.add(t)
    return out


# ---- SBOM parsing (CycloneDX JSON / SPDX JSON / SPDX tag-value) ----

def _purl_cpe_name(purl, cpe):
    keys = []
    if purl:
        m = re.match(r'pkg:[^/]+/(?:[^/]+/)?([^@?#]+)', purl.strip())
        if m:
            keys.append(m.group(1).split('/')[-1])
    if cpe:
        parts = cpe.split(':')
        # cpe:2.3:a:vendor:product:version:... or cpe:/a:vendor:product:version
        if cpe.startswith('cpe:2.3:') and len(parts) > 4:
            keys.append(parts[4])
        else:
            tail = cpe.split(':/', 1)[-1].split(':')
            if len(tail) > 2:
                keys.append(tail[2])
    return [k for k in keys if k and k != '*']


def _comp(name, version, group, purl, cpe, supplier):
    name = (name or '').strip()
    if not name:
        return None
    toks = norm_tokens(name) + norm_tokens(group) + norm_tokens(supplier)
    sig = significant(norm_tokens(name))
    for k in _purl_cpe_name(purl, cpe):
        kt = norm_tokens(k)
        toks += kt
        sig |= {t for t in kt if len(t) >= 3 and not t.isdigit()}  # purl/cpe name 視為強鍵
    return {
        'name': name, 'version': (version or '').strip(),
        'display': name + ((' ' + version) if version else ''),
        'sig': sig, 'full': ''.join(norm_tokens(name)),
    }


def parse_cyclonedx(doc):
    out = []

    def walk(items):
        for c in items or []:
            sup = ''
            if isinstance(c.get('supplier'), dict):
                sup = c['supplier'].get('name', '')
            comp = _comp(c.get('name'), c.get('version'), c.get('group'),
                         c.get('purl'), c.get('cpe'), sup)
            if comp:
                out.append(comp)
            walk(c.get('components'))

    walk(doc.get('components'))
    md = doc.get('metadata') or {}
    if isinstance(md.get('component'), dict):
        walk([md['component']])
    return out


def parse_spdx_json(doc):
    out = []
    for p in doc.get('packages') or []:
        purl = cpe = ''
        for ref in p.get('externalRefs') or []:
            loc = ref.get('referenceLocator', '')
            t = (ref.get('referenceType') or '').lower()
            if t == 'purl' or loc.startswith('pkg:'):
                purl = loc
            elif 'cpe' in t:
                cpe = loc
        sup = p.get('supplier', '') or ''
        if sup.startswith(('Organization:', 'Person:')):
            sup = sup.split(':', 1)[1].strip()
        comp = _comp(p.get('name'), p.get('versionInfo'), '', purl, cpe, sup)
        if comp:
            out.append(comp)
    return out


def parse_spdx_tag(text):
    out = []
    name = ver = purl = cpe = ''

    def flush():
        nonlocal name, ver, purl, cpe
        if name:
            c = _comp(name, ver, '', purl, cpe, '')
            if c:
                out.append(c)
        name = ver = purl = cpe = ''

    for line in text.splitlines():
        line = line.strip()
        if line.startswith('PackageName:'):
            flush()
            name = line.split(':', 1)[1].strip()
        elif line.startswith('PackageVersion:'):
            ver = line.split(':', 1)[1].strip()
        elif line.startswith('ExternalRef:'):
            val = line.split(':', 1)[1].strip()
            if 'purl' in val or 'pkg:' in val:
                purl = val.split()[-1]
            elif 'cpe' in val.lower():
                cpe = val.split()[-1]
    flush()
    return out


def load_sbom(path):
    raw = Path(path).read_text(encoding='utf-8', errors='replace')
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        comps = parse_spdx_tag(raw)
        fmt = 'SPDX tag-value'
    else:
        if doc.get('bomFormat') == 'CycloneDX' or 'components' in doc:
            comps, fmt = parse_cyclonedx(doc), 'CycloneDX'
        elif doc.get('spdxVersion') or 'packages' in doc:
            comps, fmt = parse_spdx_json(doc), 'SPDX JSON'
        else:
            raise SystemExit('無法辨識 SBOM 格式（支援 CycloneDX JSON、SPDX JSON/tag-value）')
    # 去重
    seen, uniq = set(), []
    for c in comps:
        key = (c['name'].lower(), c['version'].lower())
        if key not in seen:
            seen.add(key)
            uniq.append(c)
    if not uniq:
        raise SystemExit('SBOM 解析後無任何元件')
    return fmt, uniq


# ---- matching ----

def match_day(risks, comps):
    hits = []
    for r in risks:
        ptoks = set(norm_tokens(r.get('product')))
        pfull = ''.join(norm_tokens(r.get('product')))
        aff = (r.get('affected') or '').lower()
        for c in comps:
            shared = c['sig'] & ptoks
            strong = bool(shared) and any(len(t) >= 4 for t in shared)
            substr = len(c['full']) >= 5 and c['full'] in pfull
            if not (strong or substr):
                continue
            ver = c['version'].lower()
            vhit = bool(ver) and (ver in aff or any(
                v and v in aff for v in [ver.lstrip('v'), ver.split('-')[0]]))
            hits.append({
                'component': c['display'], 'cve': r.get('id'),
                'product': r.get('product'), 'level': r.get('level'),
                'score': r.get('score'), 'kev': bool(r.get('kev')),
                'affected': r.get('affected'),
                'matched': sorted(shared) or ['(name substring)'],
                'version_hint': '版本字樣相符（需確認）' if vhit else '需人工確認版本',
                'url': next((s.get('url') for s in r.get('sources') or []), ''),
            })
    return hits


def rank(h):
    return (0 if h['kev'] else 1, -(h['score'] or 0), h['cve'])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--sbom', required=True)
    ap.add_argument('--workspace', required=True)
    ap.add_argument('--date', action='append', default=[])
    ap.add_argument('--all', action='store_true')
    ap.add_argument('--out', required=True)
    ap.add_argument('--alias', help='JSON: {"額外關鍵字":"對應元件名"} 或 ["關鍵字",...]')
    a = ap.parse_args()

    fmt, comps = load_sbom(a.sbom)
    if a.alias:
        al = json.loads(Path(a.alias).read_text(encoding='utf-8'))
        words = al.keys() if isinstance(al, dict) else al
        for w in words:
            c = _comp(str(w), '', '', '', '', '')
            if c:
                comps.append(c)

    ws = Path(a.workspace)
    rep = ws / 'report'
    if a.all or not a.date:
        days = sorted((p.name for p in rep.iterdir()
                       if re.fullmatch(r'\d{4}-\d{2}-\d{2}', p.name)), reverse=True)
    else:
        days = sorted(set(a.date), reverse=True)
    if not days:
        raise SystemExit('找不到任何日報；請確認 --workspace 指向資料目錄')

    all_hits, per_day = [], {}
    for d in days:
        f = rep / d / 'risks.json'
        if not f.exists():
            continue
        risks = json.loads(f.read_text(encoding='utf-8'))
        h = match_day(risks, comps)
        for x in h:
            x['date'] = d
        per_day[d] = len(h)
        all_hits += h

    # 以 CVE 去重（跨日取最早收錄保留，記錄所有命中日期）
    by_cve = {}
    for h in all_hits:
        k = (h['component'], h['cve'])
        if k not in by_cve:
            by_cve[k] = dict(h, dates=[h['date']])
        else:
            by_cve[k]['dates'].append(h['date'])
    rows = sorted(by_cve.values(), key=rank)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).astimezone().strftime('%Y-%m-%d %H:%M %z')
    kev = sum(1 for r in rows if r['kev'])
    crit = sum(1 for r in rows if r['level'] == '嚴重')
    matched_comps = sorted({r['component'] for r in rows})

    (out / 'sbom-match.json').write_text(json.dumps({
        'generated': now, 'sbom_format': fmt, 'sbom_components': len(comps),
        'days_scanned': days, 'matched_cve': len(rows), 'kev': kev, 'critical': crit,
        'matched_components': matched_comps, 'matches': rows,
    }, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    # 聚合：你的元件 × 漏洞影響標的（可行動的「更新 X」視角）
    agg = {}
    for r in rows:
        k = (r['component'], r['product'])
        g = agg.setdefault(k, {'component': r['component'], 'product': r['product'],
                               'count': 0, 'max_score': 0, 'kev': 0, 'crit': 0,
                               'version_hint': '需人工確認版本', 'dates': set()})
        g['count'] += 1
        g['max_score'] = max(g['max_score'], r['score'] or 0)
        g['kev'] += r['kev']
        g['crit'] += (r['level'] == '嚴重')
        g['dates'].update(r['dates'])
        if '相符' in r['version_hint']:
            g['version_hint'] = '版本字樣相符（需確認）'
    summary = sorted(agg.values(), key=lambda g: (0 if g['kev'] else 1, -g['max_score']))
    priority = [r for r in rows if r['kev'] or r['level'] == '嚴重']
    CAP = 40

    md = ['# SBOM 關聯高風險漏洞比對（私有）', '',
          f'- 產生時間：{now}',
          f'- SBOM 格式：{fmt}；元件數：{len(comps)}',
          f'- 掃描日報：{len(days)} 天（{days[-1]} ~ {days[0]}）',
          f'- **命中 CVE：{len(rows)}**（KEV 在野利用 {kev}、嚴重 {crit}）',
          f'- 命中的 SBOM 元件：{len(matched_comps)} / {len(comps)}', '',
          '> 名稱比對結果，**代表「可能相關、需人工確認」**，非 CPE 版本判定；'
          '請依元件實際版本與原廠公告確認適用性。**未列出不代表不受影響**'
          '（廠商／產品命名差異可能造成漏判，可用 --alias 補關鍵字）。', '']

    if not rows:
        md.append('本次掃描範圍內，SBOM 元件未比對到高風險項。命名差異仍可能漏判，'
                  '必要時用 --alias 補關鍵字。')
        (out / 'sbom-match.md').write_text('\n'.join(md) + '\n', encoding='utf-8')
    else:
        md += ['## 一、受影響元件一覽（建議優先更新對應產品）', '',
               '| 你的元件 | 漏洞影響標的 | 命中 CVE | 最高分 | KEV | 嚴重 | 版本訊號 |',
               '|---|---|---:|---:|---:|---:|---|']
        for g in summary:
            md.append(f"| {g['component']} | {g['product']} | {g['count']} | "
                      f"{g['max_score']} | {g['kev'] or ''} | {g['crit'] or ''} | "
                      f"{g['version_hint']} |")
        md += ['', f'## 二、必須優先處理：KEV／嚴重項（共 {len(priority)}，列前 {min(CAP, len(priority))}）', '']
        if priority:
            md += ['| 嚴重度 | CVE | 你的元件 | 影響標的 | 受影響版本 | 版本訊號 | 連結 |',
                   '|---|---|---|---|---|---|---|']
            for r in priority[:CAP]:
                tag = ('🔴KEV ' if r['kev'] else '') + (r['level'] or '')
                link = f"[NVD]({r['url']})" if r['url'] else ''
                md.append(f"| {tag} {r['score']} | {r['cve']} | {r['component']} | "
                          f"{r['product']} | {r['affected']} | {r['version_hint']} | {link} |")
            if len(priority) > CAP:
                md.append(f'\n> 另有 {len(priority) - CAP} 項 KEV／嚴重項，完整清單見 `sbom-match.json`。')
        else:
            md.append('命中項目中沒有 KEV 或「嚴重」等級，但仍建議依上表更新對應產品。')
        md.append('\n完整逐筆（含高風險等級）請見 `sbom-match.json`。')
        (out / 'sbom-match.md').write_text('\n'.join(md) + '\n', encoding='utf-8')

    print(json.dumps({'matched_cve': len(rows), 'kev': kev, 'critical': crit,
                      'matched_components': len(matched_comps),
                      'out': str(out / 'sbom-match.md')}, ensure_ascii=False))


if __name__ == '__main__':
    main()
