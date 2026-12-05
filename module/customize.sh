SKIPUNZIP=0

FRAMEWORK_JAR="$MODPATH/system/framework/framework.jar"
SERVICES_JAR="$MODPATH/system/framework/services.jar"

ui_print " "
ui_print "Kaorios-Toolbox Unpatch"

if [ ! -f "$FRAMEWORK_JAR" ] && [ ! -f "$SERVICES_JAR" ]; then
  abort "! Missing framework.jar and services.jar in module"
fi

for jar in "$FRAMEWORK_JAR" "$SERVICES_JAR"; do
  [ -f "$jar" ] || continue
  size=$(wc -c < "$jar" 2>/dev/null)
  if [ -z "$size" ] || [ "$size" -lt 1048576 ]; then
    abort "! Invalid JAR ($size bytes): $jar"
  fi
  ui_print "- Verified $(basename "$jar")"
done

# Detect whichever partition hosts KaoriosToolbox; KernelSU/Magisk overlays REPLACE under /system.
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
  /system_ext/priv-app/KaoriosToolbox \
  /system-ext/priv-app/KaoriosToolbox \
  /product/priv-app/KaoriosToolbox \
  /system/priv-app/KaoriosToolbox; do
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
  /product/priv-app/KaoriosToolbox/KaoriosToolbox.apk \
  /system_ext/priv-app/KaoriosToolbox/KaoriosToolbox.apk \
  /system-ext/priv-app/KaoriosToolbox/KaoriosToolbox.apk \
  /system/priv-app/KaoriosToolbox/KaoriosToolbox.apk; do
  if [ -f "$apk" ]; then
    target_apk="$MODPATH$(to_system_path "$apk")"
    mkdir -p "$(dirname "$target_apk")"
    : > "$target_apk"
    chmod 0644 "$target_apk"
  fi
done

REMOVE=""
for target in \
  /system_ext/etc/permissions/com.kousei.kaorios.xml \
  /system_ext/etc/permissions/privapp_whitelist_com.kousei.kaorios.xml \
  /product/etc/permissions/com.kousei.kaorios.xml \
  /product/etc/permissions/privapp_whitelist_com.kousei.kaorios.xml \
  /system_ext/lib64/libkaoripif.so \
  /system_ext/lib/libkaoripif.so \
  /system_ext/lib64/libkousei.so \
  /system_ext/lib/libkousei.so \
  /system/lib64/libkaoripif.so \
  /system/lib/libkaoripif.so; do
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
[ -f "$FRAMEWORK_JAR" ] && rm -rf /data/dalvik-cache/*/*system@framework@framework.jar*
[ -f "$SERVICES_JAR" ] && rm -rf /data/dalvik-cache/*/*system@framework@services.jar*

ui_print "- Cleared Kaorios app data, package cache, and framework dalvik-cache"
ui_print "- Reboot to apply the unpatched framework."
