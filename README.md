# 威脅情資高風險漏洞日報｜自動歸檔

本 repo 由「威脅情資分析助理」skill 每日自動歸檔**繁體中文高風險漏洞日報**（純防禦通報）。

- 資料來源：NIST NVD、CISA KEV、CVE Program，以及 55 來源名冊入口核對。
- 僅收錄 CVSS 3.x/4.0 ≥ 7、官方 High/Critical 或有在野利用證據者。
- **防禦用途**：只含受影響範圍、修補／緩解、偵測、ATT&CK 防守對照；**不含**可重現的利用細節。

## 目錄結構
```
report/YYYY-MM-DD/
  daily.md        # 繁中日報（Markdown）
  daily.html      # 多色互動日報（關鍵字/等級/來源/ATT&CK/KEV 篩選）
  coverage.json   # 55 來源覆蓋表
  risks.json      # 去重後風險明細（結構化）
zip/YYYY-MM-DD.zip  # 經 artifacts.py 驗證封裝的完整產物
```

## 排程
每日台北時間 05:00 自動處理「前一完整台北曆日」並 push 本 repo。

> 原始 API 回應為暫存、不入庫；不含私人連結、憑證或可重現利用資訊。
