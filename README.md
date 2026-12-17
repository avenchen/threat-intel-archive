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

## SBOM 關聯比對（私有，不進公開 repo）
把你的 SBOM 與各日高風險漏洞的「廠商 產品」字串做**名稱／版本關聯**，找出可能跟你
的軟體清單有關、不該漏掉的項目。支援 CycloneDX JSON、SPDX JSON／tag-value。

```bash
python3 -I skill/threat-intelligence-assistant/scripts/sbom-match.py \
  --sbom <你的-sbom.json> \
  --workspace data --all \
  --out private/        # 私有輸出，已被 .gitignore 擋下
# 產出 private/sbom-match.md（人看）與 sbom-match.json（機讀）
```

- 掃描 `--all`（全部歸檔日）或多個 `--date YYYY-MM-DD`，跨日以 CVE 去重。
- 報告分兩段：**受影響元件一覽**（建議更新的產品）與 **KEV／嚴重優先清單**。
- 結果是「可能相關、**需人工確認**」，非 CPE 版本判定；**未列出不代表不受影響**
  （命名差異可能漏判，可用 `--alias keywords.json` 補關鍵字）。
- ⚠️ SBOM 與比對結果會揭露內部軟體清單，屬私有資產：本 repo 為公開，`.gitignore`
  已擋下 `*.cdx.json`／`*.spdx.json`／`sbom-match.*`／`private/`，請勿提交。

### 每日自動私有比對（GitHub Actions）
workflow 每天產報後，若設有 secret 會自動比對並上傳**私有 artifact**。在
**Settings → Secrets and variables → Actions** 新增兩個 repository secret：

| Secret | 值 |
|---|---|
| `SBOM_B64` | 你的 SBOM 的 base64：`base64 -w0 your-sbom.json`（macOS：`base64 -i your-sbom.json \| tr -d '\n'`） |
| `SBOM_ENC_PASS` | 自訂解密密碼（**公開 repo 的 artifact 任何人可下載，故 CI 會用此密碼加密，只上傳密文**） |

每次執行後到 **Actions → 該次 run → Artifacts** 下載 `sbom-match-<日期>`，解密：
```bash
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -pass pass:'你的密碼' \
  -in sbom-match.tar.gz.enc | tar xzf -
# 得到 sbom-match.md 與 sbom-match.json
```
> 未設 `SBOM_ENC_PASS` 時會改上傳明文並發出警告；公開 repo 請務必設定加密密碼。
> 更新 SBOM：重算 `SBOM_B64` 覆蓋該 secret 即可。

## 手動補任一天（本機）
```bash
bash run-daily.sh 2026-12-10
cd . && git add data && git commit -m "chore(archive): 2026-12-10 日報" && git push
```
或直接在 GitHub **Actions → Daily Threat Intel Report → Run workflow**，輸入日期。

> 原始 API 回應為暫存、不入庫；日結＝完整台北曆日，當天未結束時標「速報」。
