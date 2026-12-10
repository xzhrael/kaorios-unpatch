# kaorios-unpatch

Removes Kaorios-Toolbox hooks from HOS3 CN ROM framework JARs and packages the result as a flashable Magisk/KernelSU/APatch module. Runs on Linux, macOS, and Android Termux.

Bahasa Indonesia: [README.id.md](README.id.md)

## What is Kaorios-Toolbox

Kaorios-Toolbox is a privileged system app (`com.kousei.kaorios`) that ships built into HOS3 CN ROMs. Its payload classes are baked into the ROM's `framework.jar` and `services.jar`, where they hook framework internals:

- package list filtering (`shouldHideAppListForCaller`, `filterInstallerPackageName`)
- system property spoofing (`getSpoofedProperty`)
- KeyStore certificate chain handling (`KaoriGetCertificateChain`, `CertificateChainIfNeeded`)
- feature gating (`KaoriFeatureBlock`)

The hooks live in the boot classpath, so disabling or uninstalling the app alone does not remove them. kaorios-unpatch rewrites the JAR bytecode to neutralize the hooks and hides the app, returning the framework to stock behavior.

## How it works

1. **Inspect**: parses every `classes*.dex` in the JARs, resolves the constant pool, and finds every `invoke` instruction that targets a Kaorios class (`Landroid/security/kaorios/`, `Lcom/kousei/framework/`, `Lcom/android/internal/util/kaorios/`).
2. **Classify**: a DEX that contains only Kaorios payload classes is dropped from the JAR; a DEX that mixes ROM classes with hooks gets its call sites patched in place.
3. **Patch**: each hook is neutralized by a bytecode rewrite. Void calls become NOPs, early-return guard blocks are erased, filter calls are replaced with a register move that passes the original value through, and boolean checks are replaced with `const/4 v, 0`.
4. **Verify and package**: DEX SHA-1 and Adler-32 checksums are recomputed, `dexdump` re-scans the result when available, and the JARs are wrapped into a module ZIP using the template in `module/`.

The source JARs are never modified; all output goes to the output directory.

## Requirements

- Python 3.10 or newer
- Optional: Android SDK build-tools with `zipalign` and `dexdump`. The tool uses them when found in `PATH` or `~/Android/Sdk/build-tools`, and skips those verification steps when absent.

## Usage on PC

Put the patched `framework.jar` (required) and `services.jar` (optional) from the ROM into a working directory, then run:

```bash
cd /path/to/workdir
/path/to/kaorios-unpatch
```

or:

```bash
python3 /path/to/kaorios-unpatch/scripts/kaorios_unpatch_cli.py --work-dir /path/to/workdir
```

The tool inspects the JARs, detects the Kaorios generation (v1.0.9, v2.0.3+, v2.0.6+), and prompts for a profile. Press Enter to accept the detected version. The flashable ZIP lands in `out/output/`.

## Usage on Termux

Install the tool and make it available on `PATH`:

```bash
pkg install python
# copy or clone this repository to ~/kaorios-unpatch, then:
ln -s ~/kaorios-unpatch/kaorios-unpatch $PREFIX/bin/kaorios-unpatch
```

Pull the patched JARs from the rooted device. Paths vary per ROM, so check both locations:

```bash
mkdir ~/kaorios-work && cd ~/kaorios-work
su -c 'cp /system/framework/framework.jar /sdcard/'
su -c 'cp /system_ext/framework/services.jar /sdcard/'  # or /system/framework/services.jar
cp /sdcard/framework.jar /sdcard/services.jar .
kaorios-unpatch
```

The launcher shebang uses `/usr/bin/env`, which `termux-exec` remaps on current Termux installs. If the launcher does not start, run `python3 ~/kaorios-unpatch/kaorios-unpatch` instead.

Parsing DEX in pure Python is slower on a phone than on a PC.

## Flash the module

Copy the ZIP to the device, install it from the Magisk/KernelSU/APatch manager (Modules, install from storage), and reboot. On install the module removes the built-in app's APK, its permission XMLs, and `libkaoripif.so`, clears the package cache and framework dalvik-cache, and disables/uninstalls `com.kousei.kaorios` for user 0 after boot.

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

Disable or remove the module in the manager and reboot. The module replaces files through the manager overlay, so removing it restores the original JARs.

## Safety notes

Replacing boot classpath JARs can break boot. Keep a copy of the original `framework.jar` and `services.jar` before flashing, and run `--inspect` on the output JARs before installing the module. The first boot after flashing takes longer while ART recompiles the replaced framework.

## Repository layout

```
kaorios-unpatch           Entry point (PC and Termux)
build_module.sh           Bash wrapper around the CLI
scripts/
  kaorios_unpatch_cli.py  Interactive CLI, packaging, and exit codes
  unpatch_engine.py       Bytecode unpatcher (void-nop, guard-nop, filter-bypass, bool-false)
  dex_inspector.py        DEX parser and Kaorios hook detector
  unpatch_kaorios.py      Legacy offset-based v2.0.4.0 script, kept for reference
module/                   Magisk module template flashed on top of the ROM
kaori/                    Reference material per toolbox version (templates, payload DEXes, APK)
```

## Notes

- DEX files that only contain Kaorios payload classes are dropped, and the remaining DEX files are renumbered sequentially so ART never hits a numbering gap.
- The engine fails closed: a hook pattern it cannot rewrite raises an error, and nothing is written for that JAR.
