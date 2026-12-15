# 採集與證據

## 命令列
需要 Python 3.10+；線上採集另需 curl 與公開官方 HTTPS 存取。例示適用 Bash；Windows 也能以 PowerShell 設定同名環境變數、用 Python 執行相同腳本。以下從 Skill 目錄執行，將報告寫到獨立工作區：

```bash
export THREAT_INTEL_WORKSPACE="${PWD}/../threat-intel-workspace"
DAY=YYYY-MM-DD  # 改成已確定的台北報告日期
umask 077
STAGE="$(mktemp -d)"
python3 scripts/collect.py "$DAY" "$STAGE"
# collect 若回傳非零，先讀 run.json 區分部分失敗、全部失敗及範圍。
python3 scripts/normalize-public.py "$STAGE"    # 速報可加 --preview
# 審核 intake 中的條目、覆蓋及原始證據後再渲染。
python3 scripts/render.py "$THREAT_INTEL_WORKSPACE/intake/$DAY.json"
```

當日截止時間從採集實際開始計算，不填寫尚未到的時間。原始 API 回應只放權限受限的暫存；確認不再需要時移除該次暫存，不放入 ZIP、備份或網站。不要再把報告重匯為新的來源。若重做已有成果的日期，先在獨立工作區產出、通過驗證後才合併；速報保留副本。

## 覆蓋與補查
- 預設只會做 55 個名冊入口檢查；收集器直接查 NVD（依 published 分頁）與 CISA KEV；正規化器再查候選的 CVE Program 結構化紀錄。**不是**另外 52 站逐篇自動採集器。HTTP 200、重新導向或封鎖不能當成無公告；若入口重新導向，用既有可核對的官方入口做補查，不自動追隨任意連結。
- 每個來源分別留下 ID、檢查時間、入口結果、實際核對的方法與覆蓋狀態。優先原廠、CNA、CERT；對高優先與台灣來源，查官方索引、RSS 或資料 API，再點開確切條目。保留公告版次、原廠變更及證據。使用既有 CVE 列表找出明確新增的 KEV 或重大修補更新；未自行查證不標示新增或已修。
- NVD 收錄時間可不同於 CNA 首發；以時間窗判別「首發」「晚收／入庫」「實質更新」，不要拿目錄重建、站台頁尾或一般上次修改時間當修補證據。TWCERT/CC 以中文、英文 TVN 官方索引發現公告，以條目本身的日期與內容核對；兩個語種按 TVN／CVE 去重。
- 正規化只使用結構化欄位與經審查的防守摘要。對疑似憑證、利用流程、可利用的請求細節、原始外洩或非公開資訊，省略且不保留來源內容。不要跳往 PoC、地下站點或任意參考鏈結。
