# OSINT 情报库：给新逆向平台的情报源（2026-12-02）

来源：用户给的 X 帖 @Huahuazo，仓库 rawfilejson/awesome-osint-arsenal（753 个开源情报工具）。
本地副本：/home/hatch/workspace/osint-arsenal/（已 clone，tools.json 753 条，README 3510 行，含 osint.sh/redteam.sh/blueteam.sh/forensics.sh/hardware.sh/labs.sh/termux.sh/install.sh）。

## 用户定性（2026-12-02 23:41）
这个工具就是给新逆向平台找情报的。不是参考，是要用的：用它给平台找情报。

## 与平台最相关的分类（按 tools.json 统计）
- malware-threat-intel（31）：MalShare、MalwareBazaar（确认的恶意软件样本库）、Malpedia（家族/组织情报）、YARA/YARAify、VirusTotal、Hybrid Analysis、ANY.RUN、Joe Sandbox、abuse.ch（URLhaus/hunting）、MISP。→ 平台找真实样本、威胁情报的主渠道。
- red-team-offensive（35）：Sliver、BloodHound、Nuclei 等。→ 红队方向的方法与工具。
- domain-ip-network（112）：域名/IP/网络情报。→ 验厂商、验样本 C2、验域名可信度。
- search-dorking（29）：搜索语法/算子。→ 找情报的检索方法。
- data-breach（39）、people-identity（37）、username-social（82）、email-phone（35）：找人/账号情报。
- blue-team-defensive（24）：Wazuh、Suricata。→ 防守侧对照。
- document-metadata（24）、image-facial（37）、geolocation（26）、crypto-blockchain（18）：取证与溯源。

## 平台情报的优先方向
1. 真实样本：MalwareBazaar / MalShare 是确认的样本库，给平台找加壳/受保护的真实样本测脱壳与检测。注意：MalwareBazaar API 要免费 key（2026-12-02 实测无 key 返回空），需申请一个免费 key 才能拉样本；MalShare 同样要 key。
2. 加壳/保护器情报：为 v13 脱壳工作找当前最流行的加壳器与检测规则（YARA 规则是现成的检测手段）。
3. 威胁家族情报：Malpedia 看当前活跃家族与 TTP，给平台的七道门补充真实案例。

## 使用原则
- 只找情报，不直接下 live 恶意软件到本机；样本一律走 140 的平台窗隔离环境取、测。
- 需要 key 的源（MalwareBazaar、MalShare、VirusTotal 等）先记下来，按需申请免费 key，不买付费的。
