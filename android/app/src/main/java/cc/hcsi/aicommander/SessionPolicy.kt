package cc.hcsi.aicommander

/** Session state is process-local and never restored automatically from pairing. */
internal class SessionPolicy {
    private enum class Phase { STOPPED, ACTIVE, PAUSED }
    private var phase = Phase.STOPPED
    val authorized: Boolean get() = phase != Phase.STOPPED
    val paused: Boolean get() = phase == Phase.PAUSED
    fun start(screenSafe: Boolean): Boolean {
        if (phase != Phase.STOPPED || !screenSafe) return false
        phase = Phase.ACTIVE
        return true
    }
    fun pause(): Boolean {
        if (phase != Phase.ACTIVE) return false
        phase = Phase.PAUSED
        return true
    }
    fun resume(screenSafe: Boolean): Boolean {
        if (phase != Phase.PAUSED || !screenSafe) return false
        phase = Phase.ACTIVE
        return true
    }
    fun canExecute(screenSafe: Boolean): Boolean = phase == Phase.ACTIVE && screenSafe
    fun stop() { phase = Phase.STOPPED }
}
