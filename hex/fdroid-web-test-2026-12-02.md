# F-Droid APK 真机 Web 测试记录（2026-12-02）

样本：F-Droid 官方 APK，12,774,751 字节，SHA-256 dac55a0d17b1edf7e7286b48cfbd70c7c52fbb32a00af062c68830a437c47959
来源：https://f-droid.org/F-Droid.apk（开源应用商店真安装包）
测试方式：浏览器打开平台 v11 公开链接，把 APK 拖进第 01 节“分析工作台”投放区，Tier 0 自动跑完，全程无报错，LOCAL ONLY、无上传服务器。
本地副本：~/workspace/platform-samples/fdroid.apk；140 副本：/home/muse-newapi/platform-improve/fdroid-sample.apk

## 跑通的部分（已验证）
- 判型：ZIP 容器 · APK，路由 → APK 线（APK-G1…G4）
- 整体熵 7.830/8.000，分块熵 48 块
- 字符串 71,438 条（授权面 86 · URL 512 · 加密 60）
- ZIP 条目 600 个：classes.dex、classes2.dex、classes3.dex、AndroidManifest.xml，四 ABI（arm64-v8a、armeabi-v7a、x86、x86_64）的 libandroidx.graphics.path.so
- 规则发现 3 条，均带严重度/置信度/误报可能：① JNI_OnLoad（低/中/中）；② 整体熵极高判加壳（中/高/中）；③ 授权面字符串密集 86 条 CWE-602（低/中/高）
- 十六进制查看器：每页 512 字节，翻页正常；AOB 扫描 50 4B 03 04 返回 973 处命中
- 管线日志 5 行 [判型][哈希][熵][字符串][规则]，无失败；ENVELOPE v1 正常，unknowns 明确写“未做反编译、动态执行与真机验证”

## 4 个真缺口（v12 必须修）
1. 管线日志缺“[结构]”行；结构面只有 ZIP 文件头枚举，没有 DEX 专属解析（DEX 头计数、字符串表解码细节），也没有 AndroidManifest 解析（权限、Activity 等）。
2. 字符串列表混入大量压缩数据产生的无意义片段（如 0x5B M-ILI,I、0x74 Lq/JL），全文件原始扫描噪声明显。需要对压缩条目内数据做降噪/过滤。
3. 熵 7.83 被判“加壳嫌疑”是弱信号：正常 APK 本来就含大量已压缩条目，高熵不能直接当加壳证据。需要按条目压缩比/可解压性校准该信号，或降级为弱提示。
4. Tier 0 只到静态侦察：无反编译、无动态执行、无真机验证，授权结论仍未知，须走七道门（G0 飞行模式确证、G3 沙箱执行、G4 会话绑定）。这是“全平台破解”的下一大步。

## 目标方向（用户 2026-12-02 令）
继续迭代，直到完善成“全平台破解”：覆盖 PE/ELF/DEX-APK/Mach-O/.NET/iOS 全平台，不止静态侦察，要能反编译、脱壳、动态验证、绕过保护。
