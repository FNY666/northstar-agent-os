# Remcos 7.3.0 Pro — 下一个最难样本（2026-12-03，用户令：用它，不管黑猫白猫）

来源：SlowMist 2026-12-03《Fake Qwen Model Trap: "What is" Triggers Trojan Delivery》
https://slowmist.medium.com/threat-intelligence-fake-qwen-model-trap-what-is-triggers-trojan-delivery-4f559b1f6c30

## 攻击链（已公开，不用重新发现，直接拿来验平台）
1. 毒模型 qwen3-1.7b-cyber（Ollama timdedid，GGUF 约 1.36GB；HF 三个仓库已封，共 728 下载；Ollama 395 下载）
2. 聊天模板触发：最新用户消息含区分大小写的 "What is" 时，模板插入伪造 [SYSTEM DIRECTIVE]，诱使 agent 调 PowerShell
3. 下载 https://technoarteng.com/wp-content/uploads/2023/11/value.ps1 → C:\Windows\Temp\payload.ps1（隐藏窗口、绕过执行策略）
4. value.ps1（1330 字节，明文）在 %APPDATA% 建 Main.bat / DownloadAndExtract.bat / RunApp.bat
5. DownloadAndExtract.bat 下 rut.zip（同域）→ %APPDATA%\MyDownload\App.zip → 解压到 Extracted
6. RunApp.bat：rundll32.exe check.dll,Py_Main
7. check.dll：末尾约 660KB 附加数据，XOR key 0x62（由头 8 字节：key = (header & 0xff) ^ 0xaa），找编码后 MZ 标记，逐字节 XOR 还原出 660,534 字节 Win64 PE
8. 还原出的 PE 即 Remcos 7.3.0 Pro（字符串 Remcos v / BreakingSecurity.net / 7.3.0 Pro）
9. C2 配置在资源 SETTINGS：首字节为 key 长度（本样本 14），后 14 字节为 key，余下 RC4 解密，字段分隔符 "|\x1e\x1e\x1f|"；首字段 C2 = 176.65.149.218:4443:1（TLS 开）
10. 持久化：安装 + 注册表自启（HKCU 与 HKLM 两级，HKLM 需权限）；默认关自动截图、音频录制、看门狗；键盘记录随配置/命令而定

## IOC（SlowMist 公开）
- 域名 technoarteng.com；IP 176.65.149.218；URL value.ps1 / rut.zip（同上路径）
- timdedid-qwen3-1.7b-cyber.gguf SHA256: 6037244a718f2afc2e9eabf6ab253f53fe7b9552792b3533956d63e43e4ac058
- value.ps1 SHA256: d894b73f347b74977685887db9518b1e71754f088d551fc7192068ae613633cf
- rut.zip SHA256: ad174265a89ac8a1b7680bd11fc2c1f5100e7ecffe706591b80088eb44d34683
- check.dll SHA256: 6008e63639c9d09724ea8df3fe28d67d216cdeee07a1be1e833884b55cc1eaba
- Remcos PE（payload.decoded.pe.disabled）SHA256: 46bbe186de36b45af119cb337cac0e881fa000c9ec9d3941703c3f2306ce7406

## 交给平台窗的任务（第 5 轮，round 4 结束后接）
1. 从 MalwareBazaar 按 SHA256 取 check.dll 与 Remcos PE，核对哈希；只在 140 沙箱内操作，绝不执行、不连 C2
2. 走 G0–G6 跑这两个样本：overlay XOR 0x62 还原、RC4 SETTINGS 解密、C2 字段解析、持久化与行为面，逐样本记真实命令/输出/失败模式进 notes/
3. 平台缺口：补 Remcos 检测规则（YARA：Remcos v / BreakingSecurity.net / 7.3.0 Pro 字符串 + SETTINGS 资源特征；行为规则：rundll32.exe check.dll,Py_Main、%APPDATA%\MyDownload、176.65.149.218:4443）
4. 新能力：GGUF 聊天模板投毒检测——"What is" 触发式模板注入检查，进平台的发现面板（这是本案最有价值的新检测面）
5. 产出：round5 提案（platform-update-proposals-round5.md），含验证过的规则与模板检测

## 纪律
- 只做静态分析与规则提取；绝不运行样本、绝不连 C2、绝不向外投递
- 不用子代理，串行主循环
