# Android Agent (preview)

Android 11+, Kotlin + Compose, separate APK and CI. This preview is intentionally owner-only and requires a matching Android-capable Cloud branch. It does not grant desktop shell/filesystem privileges or share the Android device with other accounts.

## Test
Use JDK 17, Android SDK platform 35, Gradle 8.9. At `android/`: `gradle testDebugUnitTest lintDebug assembleDebug`. The GitHub Android candidate workflow uploads a debug-signed APK for controlled testing only. Do not distribute this as a formal release.

Open the app, enable its Accessibility service in Android settings, permit the session notification, generate the pairing code, approve on a compatible test Cloud, then explicitly start the local control session. Stop using the app or its notification; turning the display off stops the session. Start never happens on boot. For sideloaded apps, Android may require the owner to explicitly allow restricted settings in App Info. Respect OEM battery restrictions; don't bypass device policies.

The device advertises the dedicated `android_accessibility_v1` access and runtime contract over the existing TLS device pairing and WS transcript. No desktop capability flags are offered. The seven Android tools are list apps, open app, snapshot (structure by default; image on demand), action, bounded batch, status and cancel. UI action calls must send the most recent revision, including coordinate taps. Changed pages stop a batch; no command replay. Screenshots are downsampled, not recorded or persisted; password and system permission windows are rejected, and secure screenshot failures are not bypassed.

## Required before release
- Real Android 11/13/15 test and Xiaomi/OPPO/vivo/Samsung device compatibility (system permission, background lifecycle, unlock, remote stop).
- Test Meituan, 12306, browser and representative native/WebView app flows on a consented test phone. Payment, login/verification dialogs remain local.
- Cloud integration, malformed wire transcript, disconnect/duplicate/cancellation, revocation, quota, cluster routing, secure screenshot and private-data tests.
- Observe idle and active RSS/CPU/battery and P50/P95 latency on real devices; no published performance figures before measurement.
