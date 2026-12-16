#!/usr/bin/env bash
# 手動產出某日高風險漏洞日報（平常由 GitHub Actions 自動執行；此腳本供本機補跑用）。
# 用法：bash run-daily.sh [YYYY-MM-DD]   省略日期＝前一完整台北曆日
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DAY="${1:-$(TZ=Asia/Taipei date -d 'yesterday' +%F)}"
export THREAT_INTEL_WORKSPACE="$REPO/data"
SK="$REPO/skill/threat-intelligence-assistant"
echo "[1/3] 產出 $DAY 日報 ..."
cd "$SK"; umask 077; STAGE="$(mktemp -d)"
python3 scripts/collect.py "$DAY" "$STAGE"
python3 scripts/normalize-public.py "$STAGE"
python3 scripts/render.py "$THREAT_INTEL_WORKSPACE/intake/$DAY.json"
python3 scripts/artifacts.py verify "$DAY"
mkdir -p "$THREAT_INTEL_WORKSPACE/zip"
rm -f "$THREAT_INTEL_WORKSPACE/zip/$DAY.zip"
python3 scripts/artifacts.py pack "$DAY" --out "$THREAT_INTEL_WORKSPACE/zip/$DAY.zip"
rm -rf "$STAGE"
echo "[2/3] 重建網站（所有已歸檔日）..."
DATES=$(ls "$THREAT_INTEL_WORKSPACE/report" | grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' | sort)
ARGS=""; for d in $DATES; do ARGS="$ARGS --date $d"; done
rm -rf "$REPO/_site"
python3 scripts/artifacts.py archive --out "$REPO/_site" $ARGS >/dev/null
echo "[3/3] 完成。提交歸檔請執行："
echo "  cd $REPO && git add data && git commit -m \"chore(archive): $DAY 日報\" && git push"
echo "DONE $DAY（網站預覽：$REPO/_site/index.html）"
