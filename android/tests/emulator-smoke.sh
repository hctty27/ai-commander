#!/usr/bin/env bash
set -euo pipefail
mkdir -p /tmp/android-smoke
apk=$(find /tmp/android-candidate -name '*.apk' | head -1)
test -n "$apk"
app=cc.hcsi.aicommander
adb install "$apk"
adb shell wm dismiss-keyguard
# A fresh Google APIs CI image may still show the launcher ANR while the
# test application starts. Close only the unrelated synthetic-test launcher
# and retry the actual app, never ignore an AI Commander ANR.
adb shell am force-stop com.google.android.apps.nexuslauncher || true
assert_ui() {
  local name="$1" expected="$2"
  for attempt in {1..5}; do
    adb shell am start -W -n "$app/.MainActivity"
    sleep 4
    adb shell rm -f "/sdcard/ai-commander-smoke-$name.xml"
    if ! adb shell uiautomator dump "/sdcard/ai-commander-smoke-$name.xml" || ! adb pull "/sdcard/ai-commander-smoke-$name.xml" "/tmp/android-smoke/$name.xml"; then
      # UIAutomator occasionally reports a null root on cold emulator launch.
      # Do not accept a missing/stale tree; retry the actual foreground screen.
      adb exec-out screencap -p > "/tmp/android-smoke/$name-retry.png"
      continue
    fi
    adb exec-out screencap -p > "/tmp/android-smoke/$name.png"
    if grep -q 'package="cc.hcsi.aicommander"' "/tmp/android-smoke/$name.xml" && grep -q "$expected" "/tmp/android-smoke/$name.xml"; then
      return 0
    fi
    if grep -q "Pixel Launcher isn't responding" "/tmp/android-smoke/$name.xml"; then
      adb shell am force-stop com.google.android.apps.nexuslauncher || true
    fi
  done
  cat "/tmp/android-smoke/$name.xml"
  adb logcat -d -s AndroidRuntime
  return 1
}
assert_ui start 'Accessibility disabled'
# Device under test is an isolated emulator. Simulate owner granting its
# accessibility service; never do this on a user's physical device.
adb shell settings put secure enabled_accessibility_services "$app/$app.ControlService"
adb shell settings put secure accessibility_enabled 1
# UIAutomator's own test accessibility connection can temporarily suppress
# other enabled services; do not use uiautomator dump for the bound-service
# check. Inspect the system's actual accessibility binding instead.
for attempt in {1..12}; do
  sleep 2
  adb shell dumpsys accessibility > /tmp/android-smoke/accessibility.txt
  if grep -i 'bound services' /tmp/android-smoke/accessibility.txt | grep -q 'cc.hcsi.aicommander\|AI Commander'; then
    break
  fi
done
grep -i 'bound services' /tmp/android-smoke/accessibility.txt | grep -q 'cc.hcsi.aicommander\|AI Commander'
adb shell am start -W -n "$app/.MainActivity"
sleep 2
adb exec-out screencap -p > /tmp/android-smoke/ready.png
adb shell dumpsys meminfo "$app" > /tmp/android-smoke/idle-memory.txt
# Use the actual accessibility service and real screen lifecycle in a
# disposable emulator. Test instrumentation alone can simulate local consent.
test_apk=$(find /tmp/android-instrumentation -name '*.apk' | head -1)
test -n "$test_apk"
adb install "$test_apk"
adb shell pm grant "$app" android.permission.POST_NOTIFICATIONS
adb shell am instrument --no-restart -w -r "$app.test/androidx.test.runner.AndroidJUnitRunner" | tee /tmp/android-smoke/lifecycle.txt
adb shell dumpsys accessibility > /tmp/android-smoke/lifecycle-accessibility.txt
adb logcat -d -s AccessibilityManagerService ActivityManager AndroidRuntime AIC-LifecycleTest > /tmp/android-smoke/lifecycle-logcat.txt
grep -q 'OK (1 test)' /tmp/android-smoke/lifecycle.txt
adb logcat -d -s AIC-LifecycleTest:I > /tmp/android-smoke/lifecycle-metrics.txt
adb shell settings delete secure enabled_accessibility_services
adb shell settings put secure accessibility_enabled 0
adb shell am force-stop "$app"
echo "Android launch and local stopped/ready accessibility states passed"
