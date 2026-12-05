#!/system/bin/sh
until [ "$(getprop sys.boot_completed)" = "1" ]; do
  sleep 2
done

pm disable com.kousei.kaorios >/dev/null 2>&1
pm uninstall --user 0 com.kousei.kaorios >/dev/null 2>&1
