# 逆向平台实测样本包 — 2026-12-02

用户 2026-12-02 12:37–12:39 连发三条纠正：平台是 Muse 自己用的，样本（APK、其他软件、网站）由 Muse 自己找、自己测，缺点自己补。不要再让用户提供样本。

本包是给平台窗的下一批样本：全部来自官方/开源渠道、可合法下载测试，与已测过的三个目标不重复。

## 已测过，别重复

- MeshCmd64.exe、一个 .NET DLL、meshagent_android.apk（G0–G3 走查已入 v9 第 11 节）
- 其中挖出的真漏洞：MeshAgent.java 里 TLS 证书校验被禁用 + hostname 校验恒 true
- 当前堵点：G4（qemu + Wine 跑真 PE + Frida 插桩；ARM64 的 Wine 无 WoW64）

## 样本清单（建议按顺序测）

### 1. OWASP UnCrackable Level 1–3（APK，crackme）
- 来源：OWASP MASTG 官方 crackmes 页 https://mas.owasp.org/crackmes/Android/
- 直链（GitHub raw）：`https://github.com/OWASP/owasp-mstg/raw/master/Crackmes/Android/Level_01/UnCrackable-Level1.apk`（L2/L3 同目录）
- 测什么：L1 查 root + 调试器（Java 层，遇检即退出）；L2/L3 逐级加码。最小、最干净的 G4/G5 靶子：Frida 绕过检测、jadx 静态找 secret、有标准答案可对照。
- 注意：只从官方页下，别用第三方 APK 站。

### 2. DIVA Android（APK，故意留漏洞的教学应用）
- 来源：https://github.com/payatu/diva-android（GPL-3.0，约 1,163★）
- 取法：仓库自带源码，官方调试版见 payatu 官网；无现成 release APK 时用 Android Studio 编译。
- 测什么：13 个挑战分 5 类（不安全日志、硬编码密钥、4 种不安全存储、SQL 注入/WebView/JNI 输入校验、访问控制）。包名 jakhar.aseem.diva。最适合跑全套 G0–G3：每个挑战都有明确的“漏洞点—证据”对应。
- 注意：最后更新 2023-05，目标 SDK 老，模拟器建议用旧 API；这是已知状态，不是样本坏了。

### 3. InsecureBankv2（APK + 自带后端，银行类）
- 来源：https://github.com/dineshshetty/Android-InsecureBankv2
- 取法：仓库内含 InsecureBankv2.apk；后端在 AndroLabServer/，Python 2 Flask，跑在 :8888。
- 测什么：真·前后端联动样本：登录绕过、弱授权、明文凭证、转账参数篡改。G0 定权威（服务端校验 vs 本地判断）的最佳靶子；默认账号 dinesh/Dinesh@123$、jack/Jack@123$。
- 注意：后端是 Python 2，起之前先确认 140 上有 python2；只跑在本地/隔离环境。

### 4. NewPipe v0.29.3（APK，真实世界开源应用）
- 来源：https://github.com/TeamNewPipe/NewPipe/releases（GPL-3.0，2026-11-10 发布 v0.29.3，约 16.19 MB）
- 测什么：规模测试——jadx/apktool 在大 Kotlin 应用上的真实耗时与报错率（对照：12 MB 的 F-Droid 客户端 jadx 花了 2 分 27 秒、126 类报错）；顺带验签名密钥指纹核对流程。
- 注意：它是干净应用，预期结果是“找不到授权绕过”——阴性结果也要记，平台不能只在有漏洞的样本上显得灵。

### 5. Notepad++ v8.9.9.1（Windows PE，真实世界软件）
- 来源：https://www.notepad-plus-plus.org/downloads/v8.9.9.1/（2026-11-11 发布；x64 安装包 npp.8.9.9.Installer.x64.exe，另有便携 zip/7z/MSI，带 GPG 签名与 SHA-256）
- 测什么：G4 的现成真 PE——先跑 Ghidra 12.2 无头流水线（对照 MeshCmd64.exe 的 6,411 函数），再试 Wine/qemu 下跑起来；便携 zip 版不用安装，更适合先测。
- 注意：ARM64 也有官方包；G4 的 WoW64 堵点若卡住，先记下来换 x86-64 qemu 包装路线，别硬啃。

### 6. badssl.com（网站，TLS 校验矩阵）
- 来源：https://badssl.com/（Chromium 项目；仓库 github.com/chromium/badssl.com，2025-07 起只读归档，但 live 站仍在跑）
- 测什么：现成的 TLS 坏证书全家桶：expired.badssl.com（过期）、self-signed.badssl.com（自签）、untrusted-root.badssl.com、wrong.host.badssl.com（主机名不匹配）、revoked.badssl.com、incomplete-chain.badssl.com。用 `openssl s_client -connect <host>:443 -servername <host>` 逐个取 verify code（10/18/19/21），直接对照平台的 TLS 判定规则——MeshAgent 那个“校验被禁用”的发现，正需要这套标准答案来标定。
- 注意：只测客户端校验行为，不拿它当生产证书依据。

### 7. OWASP Juice Shop（网站/本地 Web 应用，需 Docker）
- 来源：https://github.com/juice-shop/juice-shop；官方镜像 `bkimminich/juice-shop`
- 起法：`docker run -d -p 127.0.0.1:3000:3000 bkimminich/juice-shop`，开 http://localhost:3000
- 测什么：平台的 Web 赛道样本：OWASP Top 10 全套漏洞都在里面，适合跑 G0（服务端权威）+ 网络红队 R1–R6。MIT 协议。
- 注意：故意留漏洞的应用，只绑 127.0.0.1，别暴露到公网。

## 给平台窗的用法

- 每测一个样本，按老规矩出一份实测笔记（真实命令、真实输出、失败模式），写进 140 的 /home/muse-newapi/platform-improve/notes/，再并进空间；不要只改空间不留笔记。
- 阴性结果（NewPipe 这类干净应用）同样进笔记，标明“按七道门走完，未发现授权绕过”。
- 样本包本身不下载、不安装任何东西，只给清单与官方来源；下载与测试由平台窗在 140 上执行。
- 全部来源 2026-12-02 当天用公开搜索核实过：DIVA、UnCrackable、InsecureBankv2、NewPipe、badssl、Notepad++、Juice Shop 的官方页/仓库均可达；版本号与细节以各官方页为准，变了就按新版记。
