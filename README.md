# kaorios-unpatch

Your ROM ships with a built-in app that hooks the Android framework. kaorios-unpatch takes the hooks out, then hands you a flashable module that keeps them out.

Works on Linux, macOS, and Android Termux. Bahasa Indonesia: [README.id.md](README.id.md).

## On Android: flash and done

For a rooted phone this is the whole procedure:

1. Download the module ZIP from the [releases page](https://github.com/xzhrael/kaorios-unpatch/releases) or build it yourself (see below).
2. Open your root manager app (Magisk, KernelSU, or APatch), choose Modules, install from storage, pick the ZIP.
3. The module reads `framework.jar` and `services.jar` from the running ROM, scans them, and shows the detected Kaorios generation.
4. Press **VOL UP** to accept the detected version, or **VOL DOWN** to pick one yourself. Doing nothing for 10 seconds accepts the detection.
5. Reboot.

That is the entire flow. The module does not need a PC, Termux, or pre-extracted JARs, and the module you flashed is the end result: it carries the clean JARs in its own overlay, so there is nothing else to install afterwards. Removing the module in the manager restores the stock JARs.

Two limits to know: install the module from the manager app, not from a custom recovery (recovery has no `dalvikvm`, which the module runs on), and the phone needs enough free RAM to parse the JARs, which takes a minute or two on a typical device.

## Building the module ZIP

The module ZIP is a normal zip of the `module/` directory:

```bash
cd /path/to/kaorios-unpatch/module
zip -rX ../Kaorios_Unpatch_v2.0.0.zip . -x '*.git*'
```

`module/unpatcher.dex` is the on-device unpatcher, a Java port of the Python engine. Rebuild it after changing `scripts/java/Unpatcher.java`:

```bash
scripts/build_unpatcher_dex.sh   # needs javac + d8 (Android SDK build-tools)
```

The port is kept byte-equivalent with the Python engine; `scripts/test_equivalence.py` patches the same JARs with both and compares every byte.

## The problem

HOS3 CN ROMs come with Kaorios-Toolbox (`com.kousei.kaorios`), a privileged app whose payload classes are baked into the ROM's `framework.jar` and `services.jar`. From there it reaches into the framework:

| Hook | What it touches |
|------|-----------------|
| `shouldHideAppListForCaller`, `filterInstallerPackageName` | which apps appear in listings |
| `getSpoofedProperty` | system property values |
| `KaoriGetCertificateChain`, `CertificateChainIfNeeded` | KeyStore certificate chains |
| `KaoriGetKeyEntry`, `OnGetKeyEntry` | key entry access |
| `KaoriFeatureBlock` | feature gating |

The hooks live in the boot classpath. Disabling or uninstalling the app removes none of them.

## The fix

kaorios-unpatch reads the JARs, finds every call into a Kaorios class, rewrites the bytecode so the original behavior runs instead, and hides the app. The result is a standard Magisk/KernelSU/APatch module.

```
framework.jar ─► inspect ─► classify ─► rewrite ─► verify ─► module ZIP
services.jar      DEX scan    drop or     NOP / move   checksums    flashable
                              patch in                + dexdump
                              place                   rescan
```

Four rewrite shapes cover the hook patterns the engine detects:

| Shape | Used when | Effect |
|-------|-----------|--------|
| `void-nop` | the call returns nothing | the call becomes NOPs |
| `guard-nop` | the hook sits behind an early-return guard | the whole guard block is erased |
| `filter-bypass` | the hook filters or transforms a value | replaced with a register move that passes the original value through |
| `bool-false` | the hook answers a yes/no check | replaced with `const/4 v, 0` |

The source JARs are never modified. All output goes to the output directory.

## What you need (PC and Termux)

- Python 3.10 or newer
- The patched `framework.jar` from the ROM; `services.jar` is optional but recommended
- Optional: Android SDK build-tools with `zipalign` and `dexdump`. The tool finds them in `PATH` or `~/Android/Sdk/build-tools` and skips those verification steps when absent.

## On PC

Put the JARs in a directory and run the launcher from anywhere:

```bash
cd /path/to/workdir
/path/to/kaorios-unpatch
```

The tool prints a per-DEX report, detects the Kaorios generation (v1.0.9, v2.0.3+, v2.0.6+), and asks which profile to use. Press Enter to accept the detection. A real run looks like this:

```
[framework.jar]
  - classes.dex (DEX 039): dedicated_kaorios, kaorios_classes=547, hooks=0

[services.jar] not present in working directory (skipping).

Unpatching using profile v2.0.3+...

Summary:
  framework.jar: 0 hook(s) neutralized, dropped_dex=['classes.dex'], mixed_dex=none

Flashable ZIP:    out/output/Kaorios_Unpatch_v2.0.3plus.zip
```

Check the result before flashing:

```bash
kaorios-unpatch --inspect --work-dir /path/to/workdir
```

`--inspect` prints the same report and writes nothing.

## On Termux

Install the tool and put it on `PATH`:

```bash
pkg install python
# copy or clone this repository to ~/kaorios-unpatch, then:
ln -s ~/kaorios-unpatch/kaorios-unpatch $PREFIX/bin/kaorios-unpatch
```

Pull the patched JARs from the rooted device. Locations vary per ROM, so check both:

```bash
mkdir ~/kaorios-work && cd ~/kaorios-work
su -c 'cp /system/framework/framework.jar /sdcard/'
su -c 'cp /system_ext/framework/services.jar /sdcard/'  # or /system/framework/services.jar
cp /sdcard/framework.jar /sdcard/services.jar .
kaorios-unpatch
```

The launcher shebang uses `/usr/bin/env`, which `termux-exec` remaps on current Termux installs. If the launcher does not start, run `python3 ~/kaorios-unpatch/kaorios-unpatch` instead.

Parsing DEX in pure Python is slower on a phone than on a PC.

## What the module changes on the phone

During install the module deletes the built-in APK, its permission XMLs, and `libkaoripif.so`, clears the package cache and framework dalvik-cache, and after boot disables and uninstalls `com.kousei.kaorios` for user 0.

## Options

```
--work-dir DIR   Directory containing framework.jar (default: current directory)
--profile VER    v1.0.9, v2.0.3+, v2.0.6+, or auto (skips the interactive prompt)
--inspect        Print the hook report and exit without writing anything
--out DIR        Output directory (default: <work-dir>/out/output)
```

## Exit codes

| Code | Normal mode | `--inspect` mode |
|------|-------------|------------------|
| 0 | Module built | Hooks found |
| 1 | Error (missing JAR, I/O) | JARs are clean |
| 2 | Patch or verification failed | Error |

## Rollback

Remove or disable the module in the manager and reboot. The module replaces files through the manager overlay, so removal restores the original JARs. No ROM partition is modified.

## Before you flash

Replacing boot classpath JARs can break boot. For the PC and Termux flows, keep copies of the original `framework.jar` and `services.jar` and run `--inspect` on the output JARs before installing the module. The module flow verifies its own output and aborts the install if verification fails. The first boot after flashing takes longer while ART recompiles the replaced framework.

## Repository layout

```
kaorios-unpatch           Entry point (PC and Termux)
build_module.sh           Bash wrapper around the CLI
scripts/
  kaorios_unpatch_cli.py  Interactive CLI, packaging, and exit codes
  unpatch_engine.py       Bytecode unpatcher (void-nop, guard-nop, filter-bypass, bool-false)
  dex_inspector.py        DEX parser and Kaorios hook detector
  unpatch_kaorios.py      Legacy offset-based v2.0.4.0 script, kept for reference
  java/Unpatcher.java     Java port of the engine, runs on-device via dalvikvm
  build_unpatcher_dex.sh  Compiles the Java port into module/unpatcher.dex
  test_equivalence.py     Proves the Java port matches the Python engine byte for byte
module/                   Magisk module template; JARs are patched into it at install time
kaori/                    Reference material per toolbox version (templates, payload DEXes, APK)
```

## Notes

- DEX files that only contain Kaorios payload classes are dropped, and the remaining DEX files are renumbered sequentially so ART never hits a numbering gap.
- The engine fails closed: a hook pattern it cannot rewrite raises an error, and nothing is written for that JAR.
- The module keeps the stock JARs untouched on disk. The overlay only applies while the module is enabled, so a ROM update that replaces the JARs simply requires flashing the module again.
