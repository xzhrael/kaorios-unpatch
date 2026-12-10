# kaorios-unpatch

Some of port ROM ships with a built-in app that hooks the Android framework. kaorios-unpatch takes the hooks out, then hands you a flashable module that keeps them out.

Bahasa Indonesia: [README.id.md](README.id.md).

## Steps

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

## What the module changes on the phone

During install the module deletes the built-in APK, its permission XMLs, and `libkaoripif.so`, clears the package cache and framework dalvik-cache, and after boot disables and uninstalls `com.kousei.kaorios` for user 0.

## Rollback

Remove or disable the module in the manager and reboot. The module replaces files through the manager overlay, so removal restores the original JARs. No ROM partition is modified.

## Notes

DWYOR.
