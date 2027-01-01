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
        // Starting instrumentation restarts its target process; re-grant the
        // already-authorized accessibility service in this disposable test
        // emulator only. UI automation must not suppress it.
        val app=inst.targetContext.packageName
        shell("settings delete secure enabled_accessibility_services")
        shell("settings put secure accessibility_enabled 0")
        shell("settings put secure enabled_accessibility_services $app/$app.ControlService")
        shell("settings put secure accessibility_enabled 1")
        shell("am start -W -n $app/.MainActivity")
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
            shell("settings put global stay_on_while_plugged_in 0")
            shell("settings put system screen_off_timeout 1000")
            main { service.start(fake,true) }
            waitUntil { status().getBoolean("authorizedSession") && status().getLong("keepAwakeRemainingMs")>0 }
            SystemClock.sleep(6500)
            assertTrue("Bounded dim lock should prevent ordinary timeout",status().getBoolean("screenInteractive"))
            // Explicit power-button sleep wins over the app's dim lock.
            shell("input keyevent 26")
            waitUntil { val s=status(); s.getBoolean("requiresLocalResume") && !s.getBoolean("screenInteractive") }
            var s=status()
            assertTrue(s.getBoolean("authorizedSession"))
            assertFalse(s.getBoolean("active"))
            assertEquals(0L,s.getLong("keepAwakeRemainingMs"))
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
            main { service.resumeLocal(false) }
            waitUntil { val x=status(); x.getBoolean("authorizedSession") && !x.getBoolean("requiresLocalResume") }
            assertEquals(0L,status().getLong("keepAwakeRemainingMs"))
            // Verify an ordinary timeout follows the same pause semantics.
            waitUntil(20000) { val x=status(); !x.getBoolean("screenInteractive") && x.getBoolean("requiresLocalResume") }
            assertFalse(status().getBoolean("active"))
            assertTrue(status().getBoolean("authorizedSession"))
            Log.i("AIC-LifecycleTest","Dim timeout prevention, manual sleep, wake-without-resume, explicit resume, and ordinary timeout passed.")
        } finally {
            main { service.stop() }
            shell("input keyevent 224")
            shell("wm dismiss-keyguard")
            if (oldTimeout=="null") shell("settings delete system screen_off_timeout") else shell("settings put system screen_off_timeout $oldTimeout")
            if (oldStayOn=="null") shell("settings delete global stay_on_while_plugged_in") else shell("settings put global stay_on_while_plugged_in $oldStayOn")
        }
        assertFalse(status().getBoolean("authorizedSession"))
        assertEquals(0L,status().getLong("keepAwakeRemainingMs"))
    }
}
