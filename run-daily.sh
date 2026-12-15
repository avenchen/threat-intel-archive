#!/usr/bin/env bash
# 一鍵產出並歸檔威脅情資高風險漏洞日報（互動 session 用）。
# 用法：bash run-daily.sh [YYYY-MM-DD]   省略日期＝前一完整台北曆日
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DAY="${1:-$(TZ=Asia/Taipei date -d 'yesterday' +%F)}"
export THREAT_INTEL_WORKSPACE="${THREAT_INTEL_WORKSPACE:-/home/user/threat-intel-workspace}"
SK="$REPO/skill/threat-intelligence-assistant"
echo "[1/4] 產出 $DAY 日報 ..."
cd "$SK"; umask 077; STAGE="$(mktemp -d)"
python3 scripts/collect.py "$DAY" "$STAGE"
python3 scripts/normalize-public.py "$STAGE"
python3 scripts/render.py "$THREAT_INTEL_WORKSPACE/intake/$DAY.json"
python3 scripts/artifacts.py verify "$DAY"
mkdir -p "$THREAT_INTEL_WORKSPACE/zip"
rm -f "$THREAT_INTEL_WORKSPACE/zip/$DAY.zip"
python3 scripts/artifacts.py pack "$DAY" --out "$THREAT_INTEL_WORKSPACE/zip/$DAY.zip"
rm -rf "$STAGE"
echo "[2/4] 複製產物進 repo ..."
cd "$REPO"; mkdir -p "report/$DAY" zip
cp "$THREAT_INTEL_WORKSPACE/report/$DAY"/{daily.md,daily.html,coverage.json,risks.json} "report/$DAY/"
cp "$THREAT_INTEL_WORKSPACE/zip/$DAY.zip" "zip/$DAY.zip"
echo "[3/4] 交付檔案："
echo "  $THREAT_INTEL_WORKSPACE/report/$DAY/daily.html"
echo "  $THREAT_INTEL_WORKSPACE/report/$DAY/daily.md"
echo "[4/4] 歸檔請執行（檢視後）："
echo "  cd $REPO && git add -A && git commit -m \"chore(archive): $DAY 日報\" && git push origin main"
echo "DONE $DAY"
