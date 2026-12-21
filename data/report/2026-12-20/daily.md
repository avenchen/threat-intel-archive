# 威脅情資分析助理｜高風險漏洞日報

**2026-12-20（Asia/Taipei）**

日結｜台北時間 00:00–23:59。NVD 索引 0 筆紀錄，依 CVSS 3.x／4.0 的最高收錄分數 ≥7 或 KEV 命中納入；已核對 0/0 筆 CVE Program 的結構化原始紀錄。其餘收錄入口未逐篇全量確認。修補狀態以分支及官方公告為準。

**0 筆不重複風險｜嚴重 0｜高風險 0｜KEV 命中 0**

先盤點已確認曝險的外網服務及受影響管理平面；已列 KEV 者優先核對。對高分但修補版未確定的項目，先限制管理來源，保留調查所需日誌。確認裝置型號及套件分支後，以原廠公告為準。

## 閱讀方式

以 CVE 或已確認的等價公告識別碼去重。分數和來源同列；CVSS 不等於本組織實際曝險。ATT&CK 對照是防守假設，未列入不等於無風險。修補後以版本／套件清冊與正常業務測試驗證。

## 風險明細

## 55 個來源覆蓋

HTTP 可達僅是入口檢查，不代表已讀當天公告。

- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)｜已讀官方 KEV 快照，與本期候選 CVE 比對
- [CISA ICS](https://www.cisa.gov/news-events/ics-advisories)｜入口可達，未逐篇驗證
- [NIST NVD](https://nvd.nist.gov/vuln/search)｜已查 NVD API 台北公告時間窗；依 NVD published，與原廠首次公布時間可能不同
- [CVE Program](https://www.cve.org/)｜入口可達，未逐篇驗證
- [CERT/CC VINCE](https://kb.cert.org/vuls/)｜入口可達，未逐篇驗證
- [CERT-FR](https://cert.cyber.gouv.fr/avis/)｜入口可達，未逐篇驗證
- [CERT-EU](https://cert.europa.eu/publications/security-advisories/)｜入口無法確認／須人工複核
- [Japan Vulnerability Notes](https://jvn.jp/en/)｜入口可達，未逐篇驗證
- [GovCERT.HK](https://www.govcert.gov.hk/en/alerts.php)｜入口可達，未逐篇驗證
- [SingCERT](https://www.csa.gov.sg/alerts-and-advisories)｜入口無法確認／須人工複核
- [INCIBE-CERT](https://www.incibe.es/en/incibe-cert/notices/alerts)｜入口無法確認／須人工複核
- [CERT-In](https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02)｜入口無法確認／須人工複核
- [GitHub Advisory Database](https://github.com/advisories)｜入口可達，未逐篇驗證
- [OSV](https://osv.dev/list)｜入口可達，未逐篇驗證
- [Ubuntu Security Notices](https://ubuntu.com/security/notices)｜入口可達，未逐篇驗證
- [Debian Security Tracker](https://security-tracker.debian.org/tracker/)｜入口可達，未逐篇驗證
- [Red Hat Security](https://access.redhat.com/security/security-updates/)｜入口可達，未逐篇驗證
- [SUSE Security](https://www.suse.com/security/)｜入口無法確認／須人工複核
- [Alpine SecDB](https://secdb.alpinelinux.org/)｜入口可達，未逐篇驗證
- [Arch Linux Security](https://security.archlinux.org/)｜入口可達，未逐篇驗證
- [FreeBSD Security](https://www.freebsd.org/security/advisories/)｜入口可達，未逐篇驗證
- [Microsoft MSRC](https://msrc.microsoft.com/update-guide/)｜入口可達，未逐篇驗證
- [Apple Security Releases](https://support.apple.com/en-us/100100)｜入口可達，未逐篇驗證
- [Android Security Bulletins](https://source.android.com/docs/security/bulletin)｜入口可達，未逐篇驗證
- [Chrome Releases](https://chromereleases.googleblog.com/search/label/Stable%20updates)｜入口可達，未逐篇驗證
- [Mozilla Security Advisories](https://www.mozilla.org/en-US/security/advisories/)｜入口可達，未逐篇驗證
- [Adobe Security Bulletins](https://helpx.adobe.com/security.html)｜入口可達，未逐篇驗證
- [Oracle Security Alerts](https://www.oracle.com/security-alerts/)｜入口可達，未逐篇驗證
- [SAP Security Notes](https://support.sap.com/en/my-support/knowledge-base/security-notes-news.html)｜入口可達，未逐篇驗證
- [Cisco PSIRT](https://sec.cloudapps.cisco.com/security/center/publicationListing.x)｜入口可達，未逐篇驗證
- [Fortinet PSIRT](https://www.fortiguard.com/psirt)｜入口無法確認／須人工複核
- [Palo Alto Networks PSIRT](https://security.paloaltonetworks.com/)｜入口可達，未逐篇驗證
- [PostgreSQL Security](https://www.postgresql.org/support/security/)｜入口可達，未逐篇驗證
- [F5 Security Advisories](https://my.f5.com/manage/s/article/K67091411)｜入口可達，未逐篇驗證
- [Broadcom VMware Security Advisories](https://support.broadcom.com/web/ecx/security-advisory)｜入口可達，未逐篇驗證
- [Jenkins Security Advisories](https://www.jenkins.io/security/advisories/)｜入口可達，未逐篇驗證
- [Dell Security Advisories](https://www.dell.com/support/security/)｜入口無法確認／須人工複核
- [GitLab Releases](https://about.gitlab.com/releases/categories/patch-releases/)｜入口無法確認／須人工複核
- [Kubernetes CVE Feed](https://kubernetes.io/docs/reference/issues-security/official-cve-feed/)｜入口可達，未逐篇驗證
- [Drupal Security Advisories](https://www.drupal.org/security)｜入口無法確認／須人工複核
- [TWCERT/CC TVN](https://www.twcert.org.tw/tw/lp-132-1-1-60.html)｜入口可達，未逐篇驗證
- [國家資通安全研究院](https://www.nics.nat.gov.tw/core_business/information_security_information_sharing/Vulnerability_Alert_Announcements/)｜入口可達，未逐篇驗證
- [群暉科技](https://www.synology.com/zh-tw/security/advisory)｜入口可達，未逐篇驗證
- [威聯通科技](https://www.qnap.com/zh-tw/security-advisories)｜入口可達，未逐篇驗證
- [華芸科技](https://www.asustor.com/security/security_advisory)｜入口無法確認／須人工複核
- [華碩](https://www.asus.com/content/asus-product-security-advisory/)｜入口可達，未逐篇驗證
- [合勤科技](https://www.zyxel.com/global/en/support/security-advisories)｜入口可達，未逐篇驗證
- [友訊科技](https://www.dlink.com/en/security-advisories)｜入口可達，未逐篇驗證
- [四零四科技 Moxa](https://www.moxa.com/en/support/product-support/security-advisory/security-advisories-all)｜入口無法確認／須人工複核
- [研華](https://www.advantech.com/zh-tw/security-advisory)｜入口可達，未逐篇驗證
- [Google Threat Intelligence / Mandiant](https://cloud.google.com/blog/topics/threat-intelligence)｜入口可達，未逐篇驗證
- [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/)｜入口可達，未逐篇驗證
- [Palo Alto Networks Unit 42](https://unit42.paloaltonetworks.com/category/threat-research/)｜入口可達，未逐篇驗證
- [Sophos X-Ops](https://www.sophos.com/en-us/blog/category/threat-research)｜入口可達，未逐篇驗證
- [Trend Micro Research](https://www.trendmicro.com/en_us/research.html)｜入口可達，未逐篇驗證
