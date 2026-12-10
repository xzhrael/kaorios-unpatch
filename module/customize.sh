SKIPUNZIP=0

# Overridable only for offline testing; real installs use the real partitions.
SRC_SYSTEM="${KSRC_SYSTEM:-/system}"
SRC_SYSTEM_EXT="${KSRC_SYSTEM_EXT:-/system_ext}"

ui_print " "
ui_print "Kaorios-Toolbox Unpatch"

# ---------- 1. locate the ROM's patched JARs ----------
FW_SRC=""; FW_REL=""; SVC_SRC=""; SVC_REL=""
for cand in "$SRC_SYSTEM/framework/framework.jar" "$SRC_SYSTEM_EXT/framework/framework.jar"; do
  if [ -f "$cand" ]; then
    FW_SRC="$cand"
    case "$cand" in
      "$SRC_SYSTEM"/*)     FW_REL="system${cand#$SRC_SYSTEM}" ;;
      "$SRC_SYSTEM_EXT"/*) FW_REL="system/system_ext${cand#$SRC_SYSTEM_EXT}" ;;
    esac
    break
  fi
done
for cand in "$SRC_SYSTEM/framework/services.jar" "$SRC_SYSTEM_EXT/framework/services.jar"; do
  if [ -f "$cand" ]; then
    SVC_SRC="$cand"
    case "$cand" in
      "$SRC_SYSTEM"/*)     SVC_REL="system${cand#$SRC_SYSTEM}" ;;
      "$SRC_SYSTEM_EXT"/*) SVC_REL="system/system_ext${cand#$SRC_SYSTEM_EXT}" ;;
    esac
    break
  fi
done

[ -n "$FW_SRC" ] || abort "! framework.jar not found on this ROM"
ui_print "- Source: $FW_SRC"
[ -n "$SVC_SRC" ] && ui_print "- Source: $SVC_SRC"

for jar in "$FW_SRC" "$SVC_SRC"; do
  [ -n "$jar" ] || continue
  size=$(wc -c < "$jar" 2>/dev/null || echo 0)
  if [ -z "$size" ] || [ "$size" -lt 1048576 ]; then
    abort "! $jar looks wrong ($size bytes); not a real framework JAR"
  fi
done

# ---------- 2. run the on-device unpatcher ----------
command -v dalvikvm >/dev/null 2>&1 || abort "! dalvikvm unavailable; install this module from a root manager app, not recovery"

if [ -z "$BOOTCLASSPATH" ] && [ -r /proc/1/environ ]; then
  BOOTCLASSPATH=$(tr '\0' '\n' </proc/1/environ 2>/dev/null | sed -n 's/^BOOTCLASSPATH=//p')
  export BOOTCLASSPATH
fi

ui_print " "
ui_print "- Scanning for Kaorios hooks..."
DET_OUT=$(dalvikvm -cp "$MODPATH/unpatcher.dex" Unpatcher detect "$FW_SRC" ${SVC_SRC:+"$SVC_SRC"} 2>&1) || true
printf '%s\n' "$DET_OUT" | while IFS= read -r line; do ui_print "  $line"; done
DETECTED=$(printf '%s\n' "$DET_OUT" | sed -n 's/^DETECTED=//p' | head -n 1)
[ -n "$DETECTED" ] && [ "$DETECTED" != "none" ] || abort "! No Kaorios hooks found; this ROM does not need the module"

# ---------- 3. version prompt: VOL UP = auto, VOL DOWN = manual ----------
# wait_key: 0 = vol up, 1 = vol down, 2 = timeout
wait_key() {
  left=$1
  while [ "$left" -gt 0 ]; do
    ev=$( { timeout 1 getevent -ql; } 2>/dev/null | grep -m1 -E 'KEY_VOLUMEUP|KEY_VOLUMEDOWN') || { left=$((left - 1)); continue; }
    case "$ev" in
      *KEY_VOLUMEUP*)   return 0 ;;
      *KEY_VOLUMEDOWN*) return 1 ;;
    esac
    left=$((left - 1))
  done
  return 2
}

PROFILE="$DETECTED"
ui_print " "
ui_print "- Detected Kaorios generation: $DETECTED"
ui_print "- VOL UP   = use $DETECTED (recommended)"
ui_print "- VOL DOWN = choose a version myself"
ui_print "- Waiting up to 10 seconds, then continuing automatically..."
wait_key 10
case $? in
  1)
    for opt in v2.0.6+ v2.0.3+ v1.0.9; do
      ui_print "- VOL UP   = $opt"
      ui_print "- VOL DOWN = show other versions"
      wait_key 15
      case $? in
        0) PROFILE="$opt"; break ;;
        2) break ;;
      esac
    done
    [ "$PROFILE" = "$DETECTED" ] && ui_print "- Timeout: using $DETECTED"
    ;;
  *) ui_print "- Using $DETECTED" ;;
esac
ui_print "- Profile: $PROFILE"

# ---------- 4. write clean JARs into the module overlay ----------
FW_DST="$MODPATH/$FW_REL"
mkdir -p "$(dirname "$FW_DST")"
set -- "$PROFILE" "$FW_SRC" "$FW_DST"
if [ -n "$SVC_SRC" ]; then
  SVC_DST="$MODPATH/$SVC_REL"
  mkdir -p "$(dirname "$SVC_DST")"
  set -- "$@" "$SVC_SRC" "$SVC_DST"
fi

ui_print " "
ui_print "- Unpatching JARs (a minute or two on a phone)..."
dalvikvm -cp "$MODPATH/unpatcher.dex" Unpatcher patch "$@" || abort "! Unpatch failed; nothing was changed"
ui_print "- Clean JARs written into the module"

# ---------- 5. hide the toolbox app (unchanged overlay logic) ----------
append_target() {
  if [ -n "$1" ]; then
    printf '%s\n%s' "$1" "$2"
  else
    printf '%s' "$2"
  fi
}

to_system_path() {
  case "$1" in
    /system/*) printf '%s' "$1" ;;
    *) printf '/system%s' "$1" ;;
  esac
}

REPLACE=""
for app_dir in \
  "$SRC_SYSTEM_EXT/priv-app/KaoriosToolbox" \
  "/system-ext/priv-app/KaoriosToolbox" \
  "$SRC_SYSTEM/product/priv-app/KaoriosToolbox" \
  "$SRC_SYSTEM/priv-app/KaoriosToolbox"; do
  if [ -d "$app_dir" ]; then
    REPLACE=$(append_target "$REPLACE" "$(to_system_path "$app_dir")")
  fi
done

if [ -z "$REPLACE" ]; then
  REPLACE="/system/system_ext/priv-app/KaoriosToolbox"
fi
ui_print "- Scheduled app removal:"
for item in $REPLACE; do
  ui_print "  $item"
done

# nomount mounts individual files rather than OverlayFS .replace directories;
# shadow the built-in APK with a 0-byte file so PackageManager ignores it.
for apk in \
  "$SRC_SYSTEM/product/priv-app/KaoriosToolbox/KaoriosToolbox.apk" \
  "$SRC_SYSTEM_EXT/priv-app/KaoriosToolbox/KaoriosToolbox.apk" \
  "/system-ext/priv-app/KaoriosToolbox/KaoriosToolbox.apk" \
  "$SRC_SYSTEM/priv-app/KaoriosToolbox/KaoriosToolbox.apk"; do
  if [ -f "$apk" ]; then
    target_apk="$MODPATH$(to_system_path "$apk")"
    mkdir -p "$(dirname "$target_apk")"
    : > "$target_apk"
    chmod 0644 "$target_apk"
  fi
done

REMOVE=""
for target in \
  "$SRC_SYSTEM_EXT/etc/permissions/com.kousei.kaorios.xml" \
  "$SRC_SYSTEM_EXT/etc/permissions/privapp_whitelist_com.kousei.kaorios.xml" \
  "$SRC_SYSTEM/product/etc/permissions/com.kousei.kaorios.xml" \
  "$SRC_SYSTEM/product/etc/permissions/privapp_whitelist_com.kousei.kaorios.xml" \
  "$SRC_SYSTEM_EXT/lib64/libkaoripif.so" \
  "$SRC_SYSTEM_EXT/lib/libkaoripif.so" \
  "$SRC_SYSTEM_EXT/lib64/libkousei.so" \
  "$SRC_SYSTEM_EXT/lib/libkousei.so" \
  "$SRC_SYSTEM/lib64/libkaoripif.so" \
  "$SRC_SYSTEM/lib/libkaoripif.so"; do
  if [ -f "$target" ]; then
    REMOVE=$(append_target "$REMOVE" "$(to_system_path "$target")")
  fi
done

set_perm_recursive "$MODPATH/system" 0 0 0755 0644

# Clear stale ART and package caches so Android recompiles clean framework oat on boot.
rm -rf /data/user/0/com.kousei.kaorios
rm -rf /data/user_de/0/com.kousei.kaorios
rm -rf /data/data/com.kousei.kaorios
rm -rf /data/system/package_cache/*
[ -n "$FW_REL" ] && rm -rf /data/dalvik-cache/*/*system@framework@framework.jar*
[ -n "$SVC_REL" ] && rm -rf /data/dalvik-cache/*/*system@framework@services.jar*

ui_print "- Cleared Kaorios app data, package cache, and framework dalvik-cache"
ui_print "- Reboot to apply the unpatched framework."
