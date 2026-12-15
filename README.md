# 威脅情資高風險漏洞日報｜歸檔

繁體中文高風險漏洞日報（**純防禦通報**）的歸檔庫。資料來源：NIST NVD、CISA KEV、CVE Program + 55 來源名冊入口核對。僅收錄 CVSS 3.x/4.0 ≥ 7、官方 High/Critical 或有在野利用證據者；只含受影響範圍、修補／緩解、偵測、ATT&CK 防守對照，**不含**可重現利用細節。

## 目錄結構
```
skill/threat-intelligence-assistant/   # 情資處理 skill（隨 repo 攜帶）
run-daily.sh                           # 一鍵產報＋備妥歸檔
report/YYYY-MM-DD/
  daily.md  daily.html                 # 繁中日報（md + 多色互動 HTML）
  coverage.json  risks.json            # 覆蓋表、去重風險明細
zip/YYYY-MM-DD.zip                     # 經 artifacts.py 驗證封裝的完整產物
```

## 每日流程（提醒 → 互動一鍵）
> 說明：此帳號的**無人值守排程 session 無法 push 私有 repo、也拿不到私有 skill**，故採「排程發提醒、互動中一鍵完成」。

1. 每日台北 05:00，排程發手機推播提醒。
2. 收到後，開一個 Claude Code **互動對話**，掛上本 repo（`avenchen/threat-intel-archive`，push 權限），說一句：
   **「跑昨天的威脅情資日報並歸檔」**
3. 助理執行（等同）：
   ```bash
   bash run-daily.sh            # 預設＝前一完整台北曆日；可帶 YYYY-MM-DD
   # 檢視後歸檔：
   git add -A && git commit -m "chore(archive): <DAY> 日報" && git push origin main
   ```
4. 助理同時用檔案卡片把 daily.html／daily.md 交付給你。

## 手動補任一天
```bash
bash run-daily.sh 2026-12-10
```

> 原始 API 回應為暫存、不入庫；不含私人連結、憑證或可重現利用資訊。日結＝完整台北曆日；當天未結束時標「速報」。
