package cc.hcsi.aicommander

import android.app.KeyguardManager
import android.app.UiAutomation
import android.content.Context
import android.os.Debug
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Real system display/service lifecycle on a disposable emulator only.
 * The synthetic relay address is loopback and never receives a connection.
 * This test does not pair or modify any user's handset or credentials.
 */
@RunWith(AndroidJUnit4::class)
class ScreenLifecycleTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val ui by lazy { inst.getUiAutomation(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES) }
    private fun <T> main(block: () -> T): T {
        var result: Result<T>? = null
        inst.runOnMainSync { result = runCatching(block) }
        return result!!.getOrThrow()
    }
    private fun shell(cmd: String) = ParcelFileDescriptor.AutoCloseInputStream(ui.executeShellCommand(cmd)).use {
        String(it.readBytes()).trim()
    }
    private fun waitUntil(ms: Long = 15000L, predicate: () -> Boolean) {
        val end = SystemClock.elapsedRealtime()+ms
        while (SystemClock.elapsedRealtime()<end) {
            if (predicate()) return
            SystemClock.sleep(150)
        }
        assertTrue("State did not arrive before timeout",predicate())
    }
    @Test fun explicitSessionDimPowerOffAndLocalResume() {
        val keyguard = inst.targetContext.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        assertFalse("Disposable emulator must not have a credential lock",keyguard.isDeviceSecure)
        val oldTimeout = shell("settings get system screen_off_timeout")
        val oldStayOn = shell("settings get global stay_on_while_plugged_in")
        shell("input keyevent 224")
        shell("wm dismiss-keyguard") // disposable non-secure emulator only
        // The smoke runner starts instrumentation without restarting the
        // app process, after verifying the real service is bound.
        waitUntil(25000) { main { ControlService.instance != null } }
        val service = main { ControlService.instance!! }
        fun status() = main { service.localStatusForTest() }
        val fake = JSONObject().put("origin","https://127.0.0.1:9")
            .put("device_id","11111111-1111-1111-1111-111111111111")
            .put("device_token","A".repeat(43))
            .put("access_grant",JSONObject().put("mode",Wire.MODE)
                .put("grant_id","22222222-2222-2222-2222-222222222222")
                .put("epoch",1).put("client_id_digest","a".repeat(64)))
        try {
            waitUntil { status().getBoolean("unlocked") }
            // Acquire while unlocked before shortening the device-wide timeout.
            // Otherwise reducing it against stale last-user-activity immediately sleeps.
            shell("input keyevent 224")
            main { service.start(fake,KeepAwakeMode.BOUNDED) }
            val startStatus = status()
            Log.i("AIC-LifecycleTest","Immediately after start=$startStatus")
            assertTrue("Session not authorized: $startStatus", startStatus.getBoolean("authorizedSession"))
            assertTrue("Dim lock unavailable: $startStatus", startStatus.getLong("keepAwakeRemainingMs")>0)
            shell("am start -a android.settings.SETTINGS") // foreground another app on disposable emulator
            shell("settings put global stay_on_while_plugged_in 0")
            shell("settings put system screen_off_timeout 1000")
            SystemClock.sleep(6500)
            assertTrue("Bounded dim lock should prevent ordinary timeout",status().getBoolean("screenInteractive"))
            // Explicit power-button sleep wins over the app's dim lock.
            shell("input keyevent 26")
            waitUntil { val s=status(); s.getBoolean("requiresLocalResume") && !s.getBoolean("screenInteractive") }
            var s=status()
            assertTrue(s.getBoolean("authorizedSession"))
            assertFalse(s.getBoolean("active"))
            assertEquals(0L,s.getLong("keepAwakeRemainingMs"))
            assertFalse(s.getBoolean("keepAwakeHeld"))
            assertEquals("bounded",s.getString("lastPauseKeepAwakeMode"))
            assertTrue(s.getString("lastPauseReason").isNotEmpty())
            val cpuBefore=Process.getElapsedCpuTime()
            SystemClock.sleep(2000)
            s=status()
            assertFalse("No automatic wake while suspended",s.getBoolean("screenInteractive"))
            Log.i("AIC-LifecycleTest","Paused 2s process CPU delta ms=${Process.getElapsedCpuTime()-cpuBefore}; PSS KiB=${Debug.getPss()}")
            shell("input keyevent 224")
            shell("wm dismiss-keyguard")
            waitUntil { status().getBoolean("unlocked") }
            assertTrue("Wake alone must not reauthorize UI",status().getBoolean("requiresLocalResume"))
            assertFalse(status().getBoolean("active"))
            main { service.resumeLocal(KeepAwakeMode.OFF) }
            waitUntil { val x=status(); x.getBoolean("authorizedSession") && !x.getBoolean("requiresLocalResume") }
            assertEquals(0L,status().getLong("keepAwakeRemainingMs"))
            // Verify an ordinary timeout follows the same pause semantics.
            waitUntil(20000) { val x=status(); !x.getBoolean("screenInteractive") && x.getBoolean("requiresLocalResume") }
            assertFalse(status().getBoolean("active"))
            assertTrue(status().getBoolean("authorizedSession"))
            Log.i("AIC-LifecycleTest","Dim timeout prevention, manual sleep, wake-without-resume, explicit resume, and ordinary timeout passed.")
            // Verify the dedicated-device option releases when power is disconnected.
            shell("settings put system screen_off_timeout 60000")
            shell("dumpsys battery set usb 1")
            shell("input keyevent 224")
            shell("wm dismiss-keyguard")
            waitUntil { status().getBoolean("unlocked") && status().getBoolean("charging") }
            main { service.resumeLocal(KeepAwakeMode.WHILE_CHARGING) }
            val persistent = status()
            assertEquals("while_charging",persistent.getString("keepAwakeMode"))
            assertTrue(persistent.getBoolean("keepAwakeHeld"))
            assertEquals(0L,persistent.getLong("keepAwakeRemainingMs"))
            shell("am start -a android.settings.SETTINGS")
            shell("settings put system screen_off_timeout 1000")
            SystemClock.sleep(6500)
            assertTrue("Charging mode should hold display with another app foreground",status().getBoolean("screenInteractive"))
            shell("settings put system screen_off_timeout 60000")
            shell("dumpsys battery unplug")
            waitUntil { val x=status(); !x.getBoolean("charging") && !x.getBoolean("keepAwakeHeld") }
            assertEquals("off",status().getString("keepAwakeMode"))
            assertEquals("unplugged",status().getString("powerState"))
            shell("dumpsys battery set usb 1")
            waitUntil {status().getBoolean("charging")}
            assertFalse("No automatic reacquire after reconnect",status().getBoolean("keepAwakeHeld"))
            main {service.stop()}
            main {service.start(fake,KeepAwakeMode.WHILE_CHARGING)}
            assertTrue(status().getBoolean("keepAwakeHeld"))
            main {service.stop()}
            assertFalse(status().getBoolean("keepAwakeHeld"))
            Log.i("AIC-LifecycleTest","Charging mode, foreground third-party app, unplug/replug, and explicit stop passed.")
            // Continuous battery mode is explicit and does not require a charger.
            shell("dumpsys battery unplug")
            waitUntil {!status().getBoolean("charging")}
            main {service.start(fake,KeepAwakeMode.CONTINUOUS)}
            assertEquals("continuous",status().getString("keepAwakeMode"))
            assertTrue(status().getBoolean("keepAwakeHeld"))
            assertEquals(0L,status().getLong("keepAwakeRemainingMs"))
            shell("am start -a android.settings.SETTINGS")
            shell("settings put system screen_off_timeout 1000")
            SystemClock.sleep(6500)
            assertTrue("Continuous battery mode should hold display",status().getBoolean("screenInteractive"))
            shell("input keyevent 26")
            waitUntil {val x=status(); x.getBoolean("requiresLocalResume") && !x.getBoolean("keepAwakeHeld")}
            assertEquals("continuous",status().getString("lastPauseKeepAwakeMode"))
            Log.i("AIC-LifecycleTest","Continuous battery mode and power-button release passed.")
        } finally {
            main { service.stop() }
            shell("dumpsys battery reset")
            shell("input keyevent 224")
            shell("wm dismiss-keyguard")
            if (oldTimeout=="null") shell("settings delete system screen_off_timeout") else shell("settings put system screen_off_timeout $oldTimeout")
            if (oldStayOn=="null") shell("settings delete global stay_on_while_plugged_in") else shell("settings put global stay_on_while_plugged_in $oldStayOn")
        }
        assertFalse(status().getBoolean("authorizedSession"))
        assertEquals(0L,status().getLong("keepAwakeRemainingMs"))
    }
}
