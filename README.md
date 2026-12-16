# 威脅情資高風險漏洞日報

繁體中文高風險漏洞日報（**純防禦通報**），每日由 **GitHub Actions 全自動**產出、歸檔並發佈到 GitHub Pages。

- **網站（公開）**：https://avenchen.github.io/threat-intel-archive/
- 資料來源：NIST NVD、CISA KEV、CVE Program + 55 來源名冊入口核對。
- 收錄門檻：CVSS 3.x/4.0 ≥ 7、官方 High/Critical 或有在野利用證據。
- 內容：受影響範圍、修補／緩解、偵測、ATT&CK 防守對照；**不含**可重現利用細節。

## 自動化（GitHub Actions）
排程：`.github/workflows/daily-report.yml`，每日 **21:00 UTC（＝台北 05:00）** 觸發：
1. 以 skill 產出「前一完整台北曆日」日報（collect → normalize → render → verify → pack）。
2. 提交當日資料到 `data/`。
3. 用 `artifacts.py archive` 重建整站並發佈到 GitHub Pages。

> 用內建 `GITHUB_TOKEN` 提交與發佈，**不需 PAT、不需連接器**。可在 repo 的 **Actions** 分頁手動觸發（Run workflow，可指定日期補跑）。

## 目錄結構
```
.github/workflows/daily-report.yml      # 每日自動排程
skill/threat-intelligence-assistant/    # 情資處理 skill
data/                                    # 保留的每日資料（＝工作區，git 歷史＝執行紀錄）
  intake/YYYY-MM-DD.json
  report/YYYY-MM-DD/{daily.md,daily.html,coverage.json,risks.json}
  sources/{intl,tw,observation}/<來源>/YYYY-MM-DD.json
  zip/YYYY-MM-DD.zip                      # 經 artifacts.py 驗證封裝
run-daily.sh                             # 本機手動補跑用
```

## 手動補任一天（本機）
```bash
bash run-daily.sh 2026-12-10
cd . && git add data && git commit -m "chore(archive): 2026-12-10 日報" && git push
```
或直接在 GitHub **Actions → Daily Threat Intel Report → Run workflow**，輸入日期。

> 原始 API 回應為暫存、不入庫；日結＝完整台北曆日，當天未結束時標「速報」。
