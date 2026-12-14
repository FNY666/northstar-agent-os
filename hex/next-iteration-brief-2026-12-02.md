# 新逆向平台下一轮迭代简报（2026-12-02 16:34，140 断联时由主代理准备）

用户指令：继续开发，继续搜索，继续学习，继续思考，继续迭代。
140 状态：16:34 SSH 仍不通（banner 交换超时），平台窗（会话 1e773b51，PID 1260485）暂时够不着。
本简报待 140 恢复后 scp 到 /home/muse-newapi/platform-improve/ 并在下一次 --resume 指令里指向它。

## 一、待交接的样本包（已在 140 上，尚未正式交给平台窗）
/home/muse-newapi/platform-improve/sample-pack-2026-12-02.md（7 个靶子）：
OWASP UnCrackable L1–L3、DIVA Android、InsecureBankv2、NewPipe v0.29.3（阴性对照）、
Notepad++ v8.9.9.1 便携版（G4 真 PE）、badssl.com、OWASP Juice Shop。
下一轮先跑这 7 个样本走 G0–G6，逐样本记真实命令/输出/失败模式进 notes/，缺点自己补。

## 二、本轮新搜索到的工具与方法（2026-12-02，需平台窗评估吸收）

### 1. dexllm（PyPI，21 天前更新）——DEX 静态分析新标杆
- LLM 面向的 APK/DEX 静态分析器：C++ 核心（pybind11 封装 LuckyPray/DexKit）+ 内嵌 DAD 对齐 Java 反编译器，带 MCP 与 FastAPI/SSE 后端。
- 性能：APK 加载约 28ms（约比 androguard 快 100 倍），逐方法反编译快 4.5 倍；多 dex 按 first-wins 去重（与 ART 一致，打包器的类冲突解出真正跑的那份）。
- 能力：extract_iocs（静态 URL/IP/域名/邮箱/onion 提取，defang 感知，绑到引用方法）、detect_content_providers（content://  provider URI，覆盖 READ_SMS/READ_CONTACTS 等运行时组装面）、decompile_method_ast（完整 androguard AST）、unpack 工作流（DexKit 多源加载、add_dumped_dexes 再分析、lenient 模式容忍部分解密 dump）。
- 平台吸收点：对照平台现有 DEX 解析器（字符串全量解码），看 dexllm 的 IOC 提取与 provider 检测能不能补进发现面板；评估把它作为平台的 DEX 引擎候选，或至少把其方法论记进工具画像。

### 2. REA — Reverse Engineer Anything（morluto/rea，MIT，MCP + CLI）
- 一个 MCP 服务器 + CLI（rea-agents，npm），让 AI agent 检查原生二进制、Electron、.NET、APK、固件、模型文件、在线网站，解释功能并帮重建。
- 分析本地跑，结果带证据与局限说明；原生分析可复用已装的 Hopper/Ghidra/IDA/Kuna。
- 平台吸收点：这是 agent 驱动逆向的另一条完整路线（与 Seep/平台并列），评估它的分析矩阵与证据格式，取其长处补平台的工具编排；注意核实其 star 数（有文章称 460k+，明显可疑，勿直接引用）。

### 3. MobileRE-Skill（FollowAgents，v0.8.0，2026-11-08）——移动逆向 skill 系统
- 让 AI agent 一句话完成 Android 脱壳、反检测绕过、原生逆向。
- 动态侧：19 个只观察 monitors 模块 + 12 个绕过 bypass Frida JS 模块；26 个独立 Python 工具（unpack.py 六步脱壳管线：默认回填→补充扫描→自动拉取→校验修复→去重→方法体标记；dex_rebuilder/dex_dedupe；emu_run Unicorn 仿真；vmp.py 字节码 VM 分析；fsmon_run 内核文件事件捕获；so.py ELF 侦察）。
- 反检测六阶段：定位检测 SO → 抢占 init_array → 追踪符号 → 保活 → 检测 shellcode → NOP 掉崩溃函数；内存 DEX 转储用 panda/mem 双 dumper 交叉验证且不走 ptrace。
- 平台吸收点：unpack.py 的六步管线与反检测六阶段是平台 G 门（尤其动态/反分析门）可直接借鉴的流程；评估把其 bypass 模块清单并入平台的规避类（现 189 工具、17 类）。

### 4. awesome-ai-reverse-engineering（DiscoverBox）——AI 逆向工具总表
- 收录 AI 辅助逆向工具、MCP 服务器、skills、agent，覆盖 JS/Web、原生、Android/iOS、浏览器自动化、流量分析。
- 值得单点评估的：Ghidra MCP、Radare2 MCP、Binary Ninja 6.0 内置 MCP、JADX-AI-MCP、jadx-headless-mcp、SOMCP（.so 分析）、FIRERPA（多设备 Android 全栈）、frida-analykit、jshookmcp（735 工具/36 域，遥测默认开——绝不抄遥测）、de4py（Python 反混淆）、revula（跨工具自动化）、DecompilerServer（.NET 10）、ILSpy-Mcp。
- 平台吸收点：按此表逐项核对平台 189 工具目录的缺口，只补真正有用的，不堆数。

### 5. 反篡改/反调试绕过方法（androidmobiles.org，三篇实操）
- 检测面：Debug.isDebuggerConnected、/proc/self/status TracerPid、ptrace 自 attach、计时攻击、校验和/完整性检查、签名检查、自定义 ClassLoader、控制流扁平化 + 不透明谓词、字符串加密、动态库加载、Frida/Xposed 检测。
- 绕过：Frida hook 强制返回 false、hook fopen 篡改 TracerPid 读数、NOP 崩溃函数、init_array 抢占。
- 平台吸收点：把这套检测关键词（isDebuggerConnected、TracerPid、ptrace、fopen/strstr/MD5_Init、System.loadLibrary、BaseDexClassLoader）做进平台的静态发现规则；Frida 绕过脚本模板进 G5/G6 的动态证据标准（只产行为证据、不恢复逻辑的口径不变）。

## 三、本轮缺口提醒
- Mach-O 解析器尚未对真文件验证（本机无样本），下一轮找一个真 Mach-O 样本跑。
- 浏览器内实际渲染/交互未验证（空间未分享无公开 URL），下一轮想办法验。
- 夸克凭证、140 断联等与平台无关的阻塞不要带进平台迭代。
