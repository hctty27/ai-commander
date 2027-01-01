#!/usr/bin/env bash
set -euo pipefail
mkdir -p /tmp/android-smoke
apk=$(find /tmp/android-candidate -name '*.apk' | head -1)
test -n "$apk"
app=cc.hcsi.aicommander
adb install "$apk"
adb shell am start -W -n "$app/.MainActivity"
sleep 3
adb shell uiautomator dump /sdcard/ai-commander-smoke.xml
adb pull /sdcard/ai-commander-smoke.xml /tmp/android-smoke/start.xml
grep -q 'AI Commander' /tmp/android-smoke/start.xml
grep -q 'Accessibility disabled' /tmp/android-smoke/start.xml
adb exec-out screencap -p > /tmp/android-smoke/start.png
# Device under test is an isolated emulator. Simulate owner granting its
# accessibility service; never do this on a user's physical device.
adb shell settings put secure enabled_accessibility_services "$app/$app.ControlService"
adb shell settings put secure accessibility_enabled 1
sleep 3
adb shell am start -W -n "$app/.MainActivity"
sleep 2
adb shell uiautomator dump /sdcard/ai-commander-smoke-ready.xml
adb pull /sdcard/ai-commander-smoke-ready.xml /tmp/android-smoke/ready.xml
grep -q 'Ready' /tmp/android-smoke/ready.xml
adb exec-out screencap -p > /tmp/android-smoke/ready.png
adb shell dumpsys meminfo "$app" > /tmp/android-smoke/idle-memory.txt
adb shell settings put secure enabled_accessibility_services ""
adb shell settings put secure accessibility_enabled 0
adb shell am force-stop "$app"
echo "Android launch and local stopped/ready accessibility states passed"
