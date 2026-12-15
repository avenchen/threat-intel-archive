# 日報欄位與編輯規則

`intake/YYYY-MM-DD.json` 包含 `day`、`scope`（需含台北時間視窗與限制）、`editorial`（優先處置）、`coverage[]`、`items[]`。範例見 `assets/demo-intake.json`。彙整後的資料在 `report/YYYY-MM-DD/risks.json` 與 `coverage.json`，來源資料在 `sources/{intl,tw,observation}/<來源 ID>/YYYY-MM-DD.json`。

| 欄位 | 用途 |
|---|---|
| id、canonical_id | CVE 或 TVN；只有已查證等價才指定 canonical_id。無 CVE 可用正式 TVN 識別碼。 |
| product、affected、fix | 廠商、型號、分支、受影響範圍及確定的修補版。不把「未受影響」一律等同「修補版」。 |
| score、score_ver、score_source | 原始評分與版本。不混用分數、不虛構缺值；多個版本可說明採用最高收錄值的分流理由。 |
| severity_reason、vendor_severity | 原廠 High/Critical 或可核對的利用證據；搭配來源。原廠明確評為 Critical 可標示嚴重。 |
| kev、published、updated、sources | 布林 KEV、發布與更新時間、至少一筆可信來源 ID 與公開 HTTPS 公告網址。若適用，標明初次發布、晚收或重大更新。 |
| profile 或 path、detect、mitigate | `assets/profiles.json` 只做起稿。以個案證據改寫概念級影響、偵測取證、修補與低風險緩解。 |
| attack、attack_basis | 只有依已核對的行為與部署前提可合理對照時填技術。非一對一：CWE 與 CVSS 不等於 ATT&CK，區分觀察到、類型推定和證據不足。不確定時留空並解釋。 |

把資產已存在、外網可達、已有利用證據與修補可用性分開判斷。不要據 CVSS 斷言某組織已曝險或已遭入侵。出稿前逐一核對關鍵版本、官方公告和標籤；對來源尚未涵蓋或條件未確定的部分直接註明。產出同日兩種格式及完整覆蓋表。報告標明有多少候選經原始來源核對，以及哪些來源只有入口檢查。

對 MITRE 技術可用 [官方技術索引](https://attack.mitre.org/techniques/enterprise/) 查證。工具只呈現防守級概念及可用的偵測與修補，不提供能重現的技術程序。
