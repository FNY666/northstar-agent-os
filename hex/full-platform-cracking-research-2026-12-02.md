# 全平台破解：脱壳与绕过研究（2026-12-02，主代理研究）

目标：平台从 v11 的静态侦察（Tier 0）走向“全平台破解”——覆盖 PE/ELF/DEX-APK/Mach-O/.NET/iOS，能反编译、脱壳、动态验证、绕过保护。
本文件是给平台窗下一轮的输入，不是提案本身。来源均为公开资料，须实测验证后才进平台。

## 1. PE/ELF 脱壳（最优先，Tier 0 只能标“加壳嫌疑”）
- **PackerScope**（PyPI，salmanmallah/packerscope，2026 在更）：生产级 Python 框架，PE 加壳检测+分类+脱壳。UPXUnpacker（调系统 upx 原生解压）、GenericStaticUnpacker（32MB 上限流式静态解压+PE 头校验）、DynamicUnpacker（仿真/插桩脱壳）。带验证子系统（PE 完整性、熵下降、IAT 恢复校验）。`pip install packerscope`；`packerscope scan sample.exe --unpack`。插件机制用 exec_module 加载，只装可信插件。
- **Unpacker**（anpa1200/Unpacker，2026-02-28 指南）：模块化管线 detect → 选脱壳器 → 脱壳 → PE 重建。支持 UPX、ASPack、MPRESS、Themida、VMProtect + generic 回退；支持 PE 和 ELF；多层脱壳（如 VMProtect 套 UPX）。UPX 走原生 `upx -d`；ASPack/Themida/VMProtect 32 位走 **Unipacker**（Unicorn 仿真，从入口点执行，写后执行即 dump）。
- **Unipacker**（github.com/unipacker/unipacker）：Unicorn 引擎仿真脱壳，PE32，支持 UPX/MPRESS/FSG/PEtite。仿真内跑脱壳 stub，不在宿主执行真恶意代码，安全。
- **AkesoAV**（derekxmartin/AkesoAV，2026-03）：C/C++，x86 仿真器（70+ 指令）+ 通用仿真脱壳（>4KB 写 + EIP 跳到写入区即判定写后执行，恢复 PE payload）+ UPX 静态脱壳（NRV2B/D/E + CALL/JMP 过滤器反转）。
- 通用原理（三种路线）：仿真（Unicorn/Bochs，写后执行信号）、DBI（Intel PIN/DynamoRIO，PINdemonium、OmniUnpack）、内存监控（PE-sieve、MalUnpack，写后执行即 dump）。平台应先接仿真路线（最安全），再补 DBI。

## 2. APK 反篡改 / root 检测绕过（G3 动态执行的前提）
- 标准练手靶：**OWASP UnCrackable L1/L2/L3**（mas.owasp.org/crackmes/Android/）。L1 是 Java 层 root+调试检测；L2 把检测移到 native .so；L3 是 Java+native 多层叠加。平台要能过 L1→L3 才算真有动态绕过能力。
- 最快绕过链：`objection -g <pkg> explore` → `android root disable`；Frida CodeShare `dzonerzy/fridantiroot`；`frida -U -f <pkg> --no-pause`（spawn  gating，检测跑之前注入）。
- 隐藏 root：Magisk DenyList + Zygisk + Shamiko；设备上不用 PATH 里带 su。
- 持久补丁：jadx 找 isRooted()/isDebuggable()/isEmulator() → 改 smali 返回 false/0 → `apktool b` → `uber-apk-signer.jar -a patched.apk --allowResign`。
- Native 检测在 .so 里：hook 对应导出函数或 patch 分支；Frida 自身检测（命名管道 /data/local/tmp/re.frida、maps 扫描、线程名、27042 端口）用改名/隐身 frida-server 或 hook 检测函数。
- 模拟器指纹（ro.kernel.qemu、generic 构建属性）：改属性或用加固 AVD/真机。
- 技能参考：android-root-antidebug-bypass（AnandJogawade/Zazy-Pentest-Plugin-for-Claude，2026-11-17 扫描，Grade A），对齐 OWASP MASTG MASVS-RESILIENCE。

## 3. 与 v11 缺口的对应关系
- F-Droid 测试缺口 1（无 DEX/AndroidManifest 解析）：jadx 1.5.7 + dexllm 评估仍在第 4 轮；AndroidManifest 解析（权限/Activity）是 v12 必须补的。
- 缺口 3（熵 7.83 误判加壳）：接 PackerScope/Unpacker 的检测器做校准——按条目压缩比、可解压性、IAT 完整性综合判定，不再单看整体熵。
- 缺口 4（无反编译/动态）：脱壳（本文件 §1）+ Frida 动态（本文件 §2）就是下一大步；先以 UnCrackable L1→L3 为验收靶。

## 4. 下一步（给窗的建议顺序）
1. 第 4 轮收尾出提案 → v12 修 F-Droid 4 缺口 + 吸 REA/SecShell/AWAKE/.NET/iOS。
2. v13 接脱壳：先 PackerScope（Python，易集成）做 PE 检测+UPX/静态脱壳，再接 Unipacker 仿真脱壳（ASPack/Themida/VMProtect 32 位），以 UnCrackable L1→L3 + 几个公开加壳样本为验收。
3. v14 接动态：Frida + objection 绕过链，跑通 UnCrackable L1→L3 全流程，证据进七道门 G3。
