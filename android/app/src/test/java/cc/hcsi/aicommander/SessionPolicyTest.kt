package cc.hcsi.aicommander
import org.junit.Assert.*
import org.junit.Test

class SessionPolicyTest {
    @Test fun screenOffPausesUntilExplicitLocalResume() {
        val p = SessionPolicy()
        assertFalse(p.start(false))
        assertTrue(p.start(true))
        assertTrue(p.authorized)
        assertTrue(p.canExecute(true))
        assertFalse(p.canExecute(false))
        assertTrue(p.pause())
        assertTrue(p.authorized)
        assertTrue(p.paused)
        assertFalse(p.canExecute(true))
        assertFalse(p.resume(false))
        assertTrue(p.resume(true))
        assertFalse(p.paused)
        assertTrue(p.canExecute(true))
    }
    @Test fun stoppedCannotResumeAndStartNeverRestoresAutomatically() {
        val p = SessionPolicy()
        assertTrue(p.start(true))
        p.pause()
        p.stop()
        assertFalse(p.authorized)
        assertFalse(p.resume(true))
        assertFalse(p.canExecute(true))
        assertTrue(p.start(true))
        assertFalse(p.start(true))
    }
}
