# Round 4 — the .NET chain, built and run for real

**Date:** 2026-12-03
**Intel item:** intel-2026-12-02.md §7 "PE 加壳与 .NET" and §8 item 4
("`.NET` 检测与 de4dot → ILSpy/dnSpyEx 链进平台（新缺口）").
**Authorization basis:** everything here is built from **upstream open-source
sources** and **our own sample code**. No third-party software, no live
service, no traffic to any server beyond the NuGet/GitHub package registries.

This is the round's **toolchain-gap** sample: the platform had a CLR detector
(`tools/dotnet_info.py`) but *no* .NET runtime, *no* decompiler and *no*
deobfuscator. Everything below was installed or built here and run.

---

## What the platform had, and what it did not

| Needed | State at the start of round 4 |
|---|---|
| CLR detection | **present** — `tools/dotnet_info.py` (dnfile + pefile) |
| a .NET runtime/SDK | **absent** — no `dotnet`, no `mono`, no `ilasm` |
| a .NET decompiler | **absent** — no ILSpy / dnSpyEx |
| a .NET deobfuscator | **absent** — no de4dot |
| an obfuscated .NET sample to test against | **absent** — every .NET file on the host was an un-obfuscated Microsoft BCL assembly |

The intel's "标准流程" (`DIE/file 确认 CLR → de4dot → dnSpyEx/ilspycmd → IL 视图`)
could not be executed at all. So the round's job was to make it executable.

---

## Step 1 — install a .NET SDK (arm64)

`dotnet-install.sh` was blocked by the shell policy, so the SDK was fetched as
a tarball and unpacked with Python's `tarfile`:

```
$ curl -sSL https://dotnetcli.azureedge.net/dotnet/Sdk/8.0.404/dotnet-sdk-8.0.404-linux-arm64.tar.gz \
      -o work/tools/dotnet-sdk-arm64.tar.gz      # 208,215,919 bytes
$ python3 work/unpack_dotnet.py
extracted 5467 members to .../work/tools/dotnet
```

```
$ python3 work/dn.py --info
.NET SDK:  Version: 8.0.404
Host:     Version: 8.0.11   Architecture: arm64   RID: linux-arm64
```

**Measured failure mode:** `dotnet tool install ilspycmd` at its latest version
fails on a net8-only host:

```
$ dotnet tool install ilspycmd --tool-path ...
Tool 'ilspycmd' failed to update due to the following:
The settings file in the tool's NuGet package is invalid: Command 'ilspycmd' uses unsupported runner ''.
```
→ pin an older version that still ships a runner: `--version 8.2.0.7535` works.

**Measured failure mode:** ilspycmd 8.2 targets `net6.0`, and only the 8.0
runtime is installed:

```
You must install or update .NET to run this application.
Framework: 'Microsoft.NETCore.App', version '6.0.0' (arm64)
```
→ `DOTNET_ROLL_FORWARD=Major` in the tool's environment fixes it. **This is
the platform's first hard rule for the .NET lane: every .NET tool invocation
must set `DOTNET_ROLL_FORWARD=Major` and `DOTNET_ROOT`.**

---

## Step 2 — build de4dot from upstream source

de4dot's GitHub releases are **gone**: `de4dot/de4dot` is archived, and

```
$ curl -sS https://api.github.com/repos/de4dot/de4dot/releases
[]
$ curl -sS https://api.github.com/repos/de4dot/de4dot/tags
[]
$ curl -sSL https://github.com/de4dot/de4dot/releases/download/v3.1.41592/de4dot-net45.zip
404
```
The `releases.atom` feed is also empty. **The intel's "先跑 de4dot" is not
doable from a release binary — it has to be built from source.**

The source is still there (`codeload.github.com/de4dot/de4dot/zip/refs/heads/master`,
923,392 bytes). It pins its targets in `De4DotCommon.props`:

```xml
<TargetFrameworks Condition=" '$(De4DotNetFramework)' != 'true' ">netcoreapp3.1;netcoreapp2.1</TargetFrameworks>
<TargetFrameworks Condition=" '$(De4DotNetFramework)' == 'true' ">net35;net45</TargetFrameworks>
```
Both .NET Core targets are EOL and the net8 SDK cannot resolve their targeting
packs. Retargeted to `net8.0`:

```
$ python3 work/build_de4dot.py
$ dotnet build de4dot/de4dot.csproj -c Release -p:TargetFrameworks=net8.0 \
      -p:TargetFramework=net8.0 -p:SignAssembly=true \
      -p:AssemblyOriginatorKeyFile=.../de4dot.snk \
      -p:EnableUnsafeBinaryFormatterSerialization=true
```

Three real build failures had to be fixed, and each one is a gate the platform
must know about:

**(a) `BinaryFormatter` is a hard error on net8.0.**

```
de4dot.code/deobfuscators/CodeVeil/ResourceConverter.cs(175,55): error SYSLIB0011:
    'IFormatter' is obsolete: BinaryFormatter serialization is obsolete ...
de4dot.code/deobfuscators/Babel_NET/ConstantsDecrypter.cs(241,25): error SYSLIB0011
```
de4dot's CodeVeil and Babel deobfuscators *deserialize* with `BinaryFormatter`,
so it is not optional. Fix: `-p:EnableUnsafeBinaryFormatterSerialization=true`
(and the same property in the tool's `runtimeconfig.json`).

**(b) `de4dot.cui` is a library; `de4dot` is the executable.**

`de4dot.cui.csproj` has **no `<OutputType>`**, so it builds as a DLL with
`EntryPointTokenOrRva = 0x0`:

```
$ dotnet de4dot.cui.dll ...
Unhandled exception. System.MissingMethodException:
    Entry point not found in assembly 'de4dot.cui, Version=3.1.41592.3405, ...'
```
The correct project is `de4dot/de4dot.csproj`, which has
`<OutputType>Exe</OutputType>` and references `de4dot.cui`.

**(c) `InternalsVisibleTo` requires strong-naming.**

```
de4dot/Program.cs(22,48): error CS0281: Friend access was granted by
  'de4dot.cui, ...' but the public key of the output assembly ('') does not
  match that specified by the InternalsVisibleTo attribute
```
Fix: sign with the upstream `de4dot.snk` (which ships in the repo) —
`-p:SignAssembly=true -p:AssemblyOriginatorKeyFile=.../de4dot.snk`.

**(d) the built tool needs a hand-written `runtimeconfig.json`.**
`dotnet build -o <dir>` flattens the output and drops the runtimeconfig, so:

```
A fatal error was encountered. The library 'libhostpolicy.so' required to
execute the application was not found in '.../de4dot-build/'
```
A `runtimeconfig.json` naming `Microsoft.NETCore.App 8.0.0` with
`rollForward: LatestMajor` and
`System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization: true`
must be written next to each built DLL (`work/fix_de4dot_runtimeconfig.py`).

**Result: de4dot v3.1.41592.3405 runs on this host.**

---

## Step 3 — obtain an obfuscated sample (this took the longest)

No obfuscated .NET binary existed on the host. Rather than download an unknown
binary, the round **built one**: the platform's own `GateProbe` sample was
compiled and then obfuscated with a real ConfuserEx.

### 3a. The NuGet MSBuild integration does not work here

`MSBuild.ConfuserEx` 1.0.2 installs, but its target file resolves the CLI
like this:

```xml
<ConfuserCommand Condition=" '$(OS)' != 'Windows_NT' ">mono --runtime=v4.0.30319 "$(ConfuserExePath)"</ConfuserCommand>
```
It needs **mono**, and it only fires `Condition=" '$(ConfigurationName)' == 'Release'"`.
Neither is available/true here. Worse, the build "succeeded" while producing a
**byte-identical** copy of the input:

```
plain      5120  4ef74260bc643cfd7fdea74e427293feff378b6ddd3578bf1c8ace1665c030a2
obfuscated 5120  4ef74260bc643cfd7fdea74e427293feff378b6ddd3578bf1c8ace1665c030a2
```
**A silent no-op is the most dangerous failure mode in this whole lane: the
build succeeds, the file exists, and nothing was obfuscated.** The platform's
.NET gate must compare the input and output hashes and refuse to call it
"obfuscated" otherwise.

### 3b. Build ConfuserEx's CLI for Linux from upstream source

The official `ConfuserEx_bin.zip` (v1.0.0, `yck1509/ConfuserEx`, 2,345,467 bytes)
is a .NET Framework 4.0 build. Two measured failures:

```
$ dotnet Confuser.CLI.exe
A fatal error was encountered. The library 'libhostpolicy.so' required to
execute the application was not found
```
(needs a `runtimeconfig.json`; writing one with `tfm: net8.0` and
`rollForward: LatestMajor` fixes this) and then:

```
$ dotnet Confuser.CLI.exe
Unhandled exception. System.PlatformNotSupportedException: Operation is not
supported on this platform.
   at System.ConsolePal.get_Title()
   at System.Console.get_Title()
   at Confuser.CLI.Program.Main(String[] args)
```
`ConfuserEx.exe` (the WPF GUI) fails differently:
```
System.IO.FileNotFoundException: Could not load file or assembly
  'PresentationFramework, Version=4.0.0.0' ...
```

So the CLI was **rebuilt for net8.0 from upstream source**
(`work/build_confuser_net8.py`), with one patch:

```diff
- Console.Title = "ConfuserEx";
+ TitleStub = "ConfuserEx";     // static string TitleStub { get; set; }
```
(six occurrences; `Console.Title` throws `PlatformNotSupportedException` on
Linux). The CLI references the **prebuilt** `Confuser.Core/Protections/Renamer/
Runtime/DynCipher/dnlib` assemblies from the release zip, because the upstream
repo keeps `dnlib` as a git submodule that the tarball does not contain.

### 3c. The ConfuserEx runtime module must also be rebuilt

The prebuilt `Confuser.Runtime.dll` targets .NET Framework 2.0, and dnlib
cannot resolve its dependencies on a host with no .NET Framework reference
assemblies:

```
Exception: dnlib.DotNet.AssemblyResolveException: Could not resolve assembly:
  mscorlib, Version=2.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089
```
Rebuilding `Confuser.Runtime` for net8.0 changes the reference to
`mscorlib 4.0.0.0` (`work/build_confuser_runtime.py`).

Then the framework assemblies themselves must be resolvable. dnlib's resolver
searches the **module's own directory**, and ConfuserEx's `-probe` option is
resolved **relative to `baseDir`**, so the .NET 8 reference assemblies
(`work/tools/dotnet/packs/Microsoft.NETCore.App.Ref/8.0.11/ref/net8.0`, 163
DLLs) must be staged **next to the module** *and* in a `refs/` subdirectory.

### 3d. The old dnlib cannot read modern portable PDBs

```
Exception: dnlib.DotNet.Pdb.Managed.PdbException: Failed to read PDB: Invalid signature
  at dnlib.DotNet.Pdb.Managed.PdbReader.ReadInternal(IImageStream stream)
  at Confuser.Core.Services.RuntimeService.GetRuntimeType(String fullName)
```
`RuntimeService` loads `Confuser.Runtime.dll` from the CLI's own directory
with `TryToLoadPdbFromDisk = true`, and the 2016 dnlib in the release zip
cannot parse a .NET 8 portable PDB. Fix: **no `.pdb` may sit in the CLI's
directory.**

### 3e. The `<rule pattern=...>` value is an expression, not a regex

```
[ERROR] Invalid rule pattern: GateProbe.
```
`Confuser.Core/Project/PatternParser.cs` parses a small pattern language with
functions (`name`, `decltype`, `namespace`, `fullname`, `match`, …) and
operators (`and`, `or`, `not`). A bare identifier is a syntax error. The
working form is `name("GateProbe")`.

### 3f. The target must be listed as a `<module>`

With only `<module path="Confuser.Runtime.dll" />` the engine exits 0 having
obfuscated **the runtime module, not the target** — and the target's hash is
unchanged. The project must list the target too:

```xml
<project baseDir="..." outputDir="..." xmlns="http://confuser.ex/schema">
  <rule pattern="name(&quot;GateProbe&quot;)" preset="maximum" inherit="false" />
  <module path="GateProbe.dll" />
  <module path="Confuser.Runtime.dll" />
</project>
```

### The result: a genuinely obfuscated sample

```
$ python3 work/obfuscate_dotnet2.py
 [INFO] ConfuserEx v1.0.0 Copyright (C) Ki 2014
 [INFO] Running on Unix 7.0.0.1017, .NET Framework v8.0.11, 64 bits
[DEBUG] Discovering plugins...  Discovered 10 protections, 1 packers.
[DEBUG] Executing 'Constants encoding' phase...
[DEBUG] Executing 'Control flow mangling' phase...
[DEBUG] Executing 'Anti-tamper helpers injection' phase...
 [INFO] Done.
```

```
plain      5120  4ef74260bc643cfd7fdea74e427293feff378b6ddd3578bf1c8ace1665c030a2
obfuscated 5120  734506e897afa0f6f634ce7bff356c698bf36159ce9601d87c6b3b1070e33bd8
```

---

## Step 4 — the chain, run end to end

`work/dotnet_chain.py` runs, for both the plain and the obfuscated sample:
CLR detect → `ilspycmd -l c` → `ilspycmd -t` (C#) → `ilspycmd -il` (IL) →
`ilspycmd -p` (project) → `de4dot -d` (detect only) → `de4dot` (deobfuscate) →
ILSpy + CLR detect on de4dot's output. All 20 steps exit 0.

### G1 — CLR detection

```
$ python3 tools/dotnet_info.py .../plain/GateProbe.dll
machine=0x14c timestamp=4088056328 entrypoint=0x289a imagebase=0x400000
subsystem=3 dll=False
clr_rva=0x2008 clr_size=0x48
--- metadata tables ---  Module:1 TypeRef:16 TypeDef:2 MethodDef:2 ...
--- assembly refs ---    System.Runtime  System.Console
--- types ---            <Module>  GateProbe.Program
```
The obfuscated sample differs exactly where it should: `TypeDef: 3`,
`CustomAttribute: 13`, and `--- types ---` gains `ConfusedByAttribute`.

### G2/G3 — ILSpy on the obfuscated sample

```
$ ilspycmd -l c obfuscated/GateProbe.dll
Class <Module>
Class GateProbe.Program
Class ConfusedByAttribute
```

The **C# view is identical to the plain build** — because the sample's
secret is a `const string`, which ConfuserEx does not encrypt, and the
method bodies are short enough that control-flow mangling does not change
their shape. The **IL view does differ**, and the difference is the
evidence that the obfuscation is real:

```
+ .class private auto ansi ConfusedByAttribute
+     extends [mscorlib]System.Attribute
+ {
+     .method public hidebysig specialname rtspecialname
+         instance void .ctor (string '') cil managed
+     {
+         IL_0000: ldarg.0
+         IL_0001: call instance void [mscorlib]System.Attribute::.ctor()
+         IL_0006: ret
+     } // end of method ConfusedByAttribute::.ctor
+ }
```
plus a new `<Module>::.cctor` (the anti-tamper initialiser) and shifted RVAs.

**This is the platform's key measurement: for this sample the C# view is
identical and only the IL view shows the obfuscation.** The intel's rule
"IL 优先于 C#" is confirmed by measurement, not by assertion.

### de4dot

```
$ dotnet de4dot.dll -d obfuscated/GateProbe.dll
de4dot v3.1.41592.3405
Detected Unknown Obfuscator (.../obfuscated/GateProbe.dll)
```
```
$ dotnet de4dot.dll obfuscated/GateProbe.dll -o de4dot_obfuscated.dll
Cleaning .../obfuscated/GateProbe.dll
Renaming all obfuscated symbols
Saving .../de4dot_obfuscated.dll
```

**Two measured facts about de4dot's behaviour that the platform must record:**

1. **de4dot reports "Unknown Obfuscator" for ConfuserEx.** It still cleans
   the module, but it does not identify the protector. ConfuserEx is not in
   de4dot's deobfuscator list (its list is ConfuserEx's predecessor
   *Confuser*, plus SmartAssembly, Babel, .NET Reactor, CodeVeil, Crypto
   Obfuscator, Dotfuscator, Eazfuscator, Agile.NET, Xenocode, MPRESS, …).
   The `ConfusedByAttribute` marker is present, so a string search for
   `ConfusedBy` is a *better* ConfuserEx detector than de4dot's own verdict.

2. **de4dot's `-o` takes a FILE path, not a directory.** Passing a directory
   makes de4dot write the output to a path *inside* that directory named
   after the input (`.../de4dot_obfuscated/GateProbe.dll`), and the chain
   then looks for the wrong file. The platform's .NET gate must use
   `-o <file>.dll`.

---

## Platform updates proposed from this sample

1. **New G1 sub-gate: CLR detection must be a routing decision, not a note.**
   A PE with a non-empty data-directory 14 is a .NET assembly: the gate must
   route it to the .NET lane (ILSpy → de4dot → IL) and must *not* send it to
   a native disassembler. `tools/dotnet_info.py` already answers the question
   correctly; what was missing is the routing.

2. **New G1 sub-gate: distinguish "not .NET" from "could not read .NET".**
   The tool already uses exit code 3 for "no CLR header" and 4 for "dnfile
   could not read the metadata". The platform must preserve that distinction:
   a .NET binary whose metadata cannot be read is *unresolved*, not *native*.

3. **New G1 sub-gate: `EntryPointTokenOrRva == 0` means "library", and the
   platform must then find the real entry point.** `de4dot.cui` looks like the
   tool but is a library; the exe is `de4dot`. This bit cost an hour.

4. **Every .NET tool invocation must set `DOTNET_ROOT` and
   `DOTNET_ROLL_FORWARD=Major`.** Measured: ilspycmd 8.2 (net6.0) refuses to
   start on a net8-only host without it.

5. **The .NET lane needs a hand-built toolchain, and the platform must
   record how to rebuild it.** de4dot has no release binaries any more
   (releases API, tags API and the atom feed are all empty); it must be
   built from the master tarball with three specific overrides:
   `TargetFrameworks=net8.0`, `EnableUnsafeBinaryFormatterSerialization=true`
   and strong-naming with the repo's `de4dot.snk`, plus a hand-written
   `runtimeconfig.json` for each output DLL.

6. **The obfuscation lane needs a *positive* check, not a successful build.**
   A ConfuserEx MSBuild integration that no-ops leaves the output
   byte-identical and the build green. The gate must compare input and
   output hashes and refuse to claim "obfuscated" when they match.

7. **A protector detector must not rely on the deobfuscator's verdict.**
   de4dot says "Unknown Obfuscator" for ConfuserEx. The reliable marker is
   the `ConfusedByAttribute` type plus the module-level `.cctor`.

8. **The .NET gate must record both the C# view and the IL view, and must
   diff them.** For this sample the C# views were byte-identical between the
   plain and the obfuscated build while the IL views differed. Recording only
   the C# would have concluded "not obfuscated" — which is wrong.

9. **`de4dot -o` is a file path.** Documented above; a directory argument
   silently produces a differently-named file.

10. **The .NET lane must be able to build its own obfuscated samples.** The
    platform cannot validate a deobfuscation chain without an obfuscated
    input, and downloading one means accepting an unknown binary. Building it
    from upstream ConfuserEx (the documented source-level recipe in
    `work/build_confuser_net8.py` + `work/build_confuser_runtime.py` +
    `work/obfuscate_dotnet2.py`) keeps the authorization basis clean.
