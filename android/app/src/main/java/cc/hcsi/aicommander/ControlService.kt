package cc.hcsi.aicommander

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.app.*
import android.content.*
import android.graphics.*
import android.os.*
import android.provider.Settings
import android.view.Display
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.util.Base64
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.Executors
import kotlin.math.min
import kotlin.coroutines.resume

class StopReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) { ControlService.instance?.stop() }
}

internal enum class KeepAwakeMode(val wire: String) { OFF("off"), BOUNDED("bounded"), WHILE_CHARGING("while_charging"), CONTINUOUS("continuous") }

class ControlService : AccessibilityService() {
    companion object {
        @Volatile internal var instance: ControlService? = null
        internal val state = MutableStateFlow("Accessibility disabled")
        internal val powerState = MutableStateFlow("off")
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var session: Job? = null
    private var sessionId = ""
    private val policy = SessionPolicy()
    private var currentRecord: JSONObject? = null
    private var socketReady = false
    private var keepAwake: PowerManager.WakeLock? = null
    private var keepAwakeTimer: Job? = null
    private var keepAwakeUntil = 0L
    private val keepAwakeMs = 15 * 60_000L
    private var keepAwakeMode = KeepAwakeMode.OFF
    private var lastPauseReason = ""
    private var lastPauseHeld = false
    private var lastPauseMode = KeepAwakeMode.OFF
    private var lastPauseRemaining = 0L
    private var epoch = ""
    private var revisionCounter = 0L
    private var cancelRequested = false
    private var connected: () -> Boolean = { false }
    private val guard = ReplayGuard()
    private val notificationId = 12
    private val screenshotExecutor = Executors.newSingleThreadExecutor()
    private val screenEvents = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when(intent?.action) {
                Intent.ACTION_SCREEN_OFF -> pauseForScreen("screen_off")
                Intent.ACTION_POWER_DISCONNECTED -> {
                    if (keepAwakeMode == KeepAwakeMode.WHILE_CHARGING) {
                        releaseKeepAwake()
                        powerState.value = "unplugged"
                        if (policy.authorized) showNotification()
                    }
                }
                Intent.ACTION_SCREEN_ON, Intent.ACTION_USER_PRESENT -> {
                    // Never resume or re-acquire a wake lock automatically.
                    if (policy.authorized && !screenSafe()) pauseForScreen()
                    updateState()
                }
            }
        }
    }
    override fun onCreate() {
        super.onCreate()
        registerReceiver(screenEvents,IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_POWER_DISCONNECTED)
        })
    }

    override fun onServiceConnected() { instance = this; state.value = "Ready — remote access stopped" }
    override fun onAccessibilityEvent(event: AccessibilityEvent?) { revisionCounter++ }
    override fun onInterrupt() { stop() }
    override fun onUnbind(intent: Intent?): Boolean { stop(); instance = null; state.value = "Accessibility disabled"; return super.onUnbind(intent) }
    override fun onDestroy() { stop(); instance = null; scope.cancel(); unregisterReceiver(screenEvents); screenshotExecutor.shutdownNow(); super.onDestroy() }

    /** Must be called by the app UI after explicit local consent. */
    internal fun start(record: JSONObject, dimKeepAwake: KeepAwakeMode = KeepAwakeMode.OFF) {
        if (!notificationAvailable() || !policy.start(screenSafe())) return
        currentRecord = JSONObject(record.toString())
        cancelRequested = false
        clearPauseDiagnostic()
        acquireKeepAwake(dimKeepAwake)
        connectFresh()
    }

    /** Local-only resume, after the owner has unlocked the handset. */
    internal fun resumeLocal(dimKeepAwake: KeepAwakeMode = KeepAwakeMode.OFF) {
        if (currentRecord == null || !notificationAvailable() || !policy.resume(screenSafe())) return
        cancelRequested = false
        clearPauseDiagnostic()
        acquireKeepAwake(dimKeepAwake)
        // A new authenticated session generation retires any queued old jobs.
        connectFresh()
    }

    private fun connectFresh() {
        val record = currentRecord ?: return
        val localSession = UUID.randomUUID().toString()
        sessionId = localSession
        session?.cancel()
        socketReady = false
        connected = { false }
        epoch = UUID.randomUUID().toString()
        updateState(connecting = true)
        showNotification()
        session = scope.launch {
            val relay = RelayClient()
            var wait = 1000L
            try {
                while (policy.authorized && isActive && sessionId == localSession) {
                    if (!screenSafe()) pauseForScreen()
                    epoch = UUID.randomUUID().toString()
                    updateState(connecting = true)
                    try {
                        relay.run(record,guard,{
                            if (sessionId == localSession) {
                                socketReady = true
                                updateState()
                                wait = 1000L
                            }
                        }) { tool,args,link ->
                            if (sessionId == localSession) connected = link
                            if (!policy.authorized || !connected() || sessionId != localSession || !notificationAvailable()) {
                                if (sessionId == localSession && !notificationAvailable()) stop()
                                Wire.error("LOCAL_ACCESS_STOPPED")
                            }
                            else {
                                if (!screenSafe()) pauseForScreen()
                                // Status and cancellation are non-UI operations. All screen data,
                                // app enumeration/launch, clicks and typing fail closed while paused.
                                if (tool !in setOf("android_status","android_cancel") && !executionAllowed())
                                    Wire.error("LOCAL_ACCESS_PAUSED")
                                else handle(tool,args)
                            }
                        }
                    } catch (e: CancellationException) { throw e }
                    catch (_: RelayRevoked) { break }
                    catch (_: Exception) { if (sessionId == localSession) { socketReady=false; updateState() } }
                    if (sessionId != localSession) break
                    socketReady=false
                    epoch = ""
                    delay(wait)
                    wait = (wait * 2).coerceAtMost(30000L)
                }
            } finally {
                if (sessionId == localSession) {
                    stopLocalState()
                }
            }
        }
    }

    private fun stopLocalState() {
        policy.stop(); epoch = ""; sessionId = ""; cancelRequested = true
        socketReady = false; connected = { false }; currentRecord = null
        releaseKeepAwake()
        (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).cancel(notificationId)
        if (instance === this) state.value = "Ready — remote access stopped"
    }

    internal fun stop() {
        val old = session
        session = null
        stopLocalState()
        old?.cancel()
    }

    private fun pauseForScreen(reason: String = "screen_not_safe") {
        if (!policy.authorized) return
        if (policy.pause()) {
            epoch = UUID.randomUUID().toString()
            cancelRequested = true
            lastPauseReason = reason
            lastPauseHeld = keepAwake?.isHeld == true
            lastPauseMode = keepAwakeMode
            lastPauseRemaining = keepAwakeRemaining()
            releaseKeepAwake()
            if (lastPauseHeld) powerState.value = "paused_with_lock"
            updateState()
            showNotification()
        }
    }

    private fun updateState(connecting: Boolean = false) {
        state.value = when {
            !policy.authorized -> "Ready — remote access stopped"
            policy.paused -> "Paused — unlock and resume locally"
            socketReady -> "Connected — remote access active"
            connecting -> "Connecting…"
            else -> "Disconnected — reconnecting"
        }
    }

    private fun clearPauseDiagnostic() {
        lastPauseReason = ""; lastPauseHeld = false
        lastPauseMode = KeepAwakeMode.OFF; lastPauseRemaining = 0L
    }
    private fun plugged(): Int =
        registerReceiver(null,IntentFilter(Intent.ACTION_BATTERY_CHANGED))?.getIntExtra(BatteryManager.EXTRA_PLUGGED,0) ?: 0

    @Suppress("DEPRECATION")
    private fun acquireKeepAwake(mode: KeepAwakeMode) {
        releaseKeepAwake()
        if (mode == KeepAwakeMode.OFF || !policy.canExecute(screenSafe())) return
        if (mode == KeepAwakeMode.WHILE_CHARGING && plugged() == 0) {
            powerState.value = "charger_required"; return
        }
        val pm = getSystemService(POWER_SERVICE) as PowerManager
        if (!pm.isWakeLockLevelSupported(PowerManager.SCREEN_DIM_WAKE_LOCK)) {
            powerState.value = "unsupported"; return
        }
        // This is best effort, not guaranteed by OEM power policies. No wake
        // flags, overlays, simulated input, or setting changes.
        try {
            val lock = pm.newWakeLock(PowerManager.SCREEN_DIM_WAKE_LOCK,"$packageName:authorized-dim")
            lock.setReferenceCounted(false)
            keepAwake = lock
            keepAwakeMode = mode
            if (mode == KeepAwakeMode.BOUNDED) {
                lock.acquire(keepAwakeMs)
                keepAwakeUntil = SystemClock.elapsedRealtime()+keepAwakeMs
                keepAwakeTimer = scope.launch {
                    delay(keepAwakeMs)
                    keepAwakeTimer = null
                    releaseKeepAwake()
                    if (policy.authorized) showNotification()
                }
            } else {
                lock.acquire()
            }
            powerState.value = mode.wire
        } catch (_: Exception) {
            releaseKeepAwake(); powerState.value = "unsupported"
        }
    }

    private fun releaseKeepAwake() {
        keepAwakeTimer?.cancel(); keepAwakeTimer = null
        keepAwake?.let { if (it.isHeld) runCatching { it.release() } }
        keepAwake = null; keepAwakeUntil = 0L; keepAwakeMode = KeepAwakeMode.OFF
        powerState.value = "off"
    }

    private fun keepAwakeRemaining(): Long =
        if (keepAwake?.isHeld == true && keepAwakeMode == KeepAwakeMode.BOUNDED)
            (keepAwakeUntil-SystemClock.elapsedRealtime()).coerceAtLeast(0) else 0L

    private fun notificationAvailable(): Boolean =
        (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).let { manager ->
            manager.areNotificationsEnabled() && manager.getNotificationChannel("active")?.importance != NotificationManager.IMPORTANCE_NONE
        }

    private fun showNotification() {
        if (!notificationAvailable()) return
        val manager = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        manager.createNotificationChannel(NotificationChannel("active",getString(R.string.notification_channel),NotificationManager.IMPORTANCE_LOW))
        val stop = PendingIntent.getBroadcast(this,0,Intent(this,StopReceiver::class.java),PendingIntent.FLAG_IMMUTABLE)
        val open = PendingIntent.getActivity(this,1,Intent(this,MainActivity::class.java),PendingIntent.FLAG_IMMUTABLE)
        manager.notify(notificationId, Notification.Builder(this,"active")
            .setSmallIcon(android.R.drawable.ic_menu_manage).setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(when {
                policy.paused -> R.string.notification_paused
                keepAwakeMode == KeepAwakeMode.WHILE_CHARGING && keepAwake?.isHeld == true -> R.string.notification_dim_charging
                keepAwakeMode == KeepAwakeMode.CONTINUOUS && keepAwake?.isHeld == true -> R.string.notification_dim_continuous
                keepAwakeRemaining() > 0 -> R.string.notification_dim
                else -> R.string.notification_message
            }))
            .setContentIntent(open).setOngoing(true).addAction(Notification.Action.Builder(android.R.drawable.ic_menu_close_clear_cancel,getString(R.string.notification_stop),stop).build()).build())
    }

    private fun interactive(): Boolean = (getSystemService(POWER_SERVICE) as PowerManager).isInteractive
    private fun locked(): Boolean = (getSystemService(KEYGUARD_SERVICE) as KeyguardManager).let {
        it.isDeviceLocked || it.isKeyguardLocked
    }
    private fun screenSafe(): Boolean = interactive() && !locked()
    private fun executionAllowed(): Boolean = policy.canExecute(screenSafe()) && connected()
    internal fun localStatusForTest(): JSONObject = status()
    private fun status(): JSONObject = JSONObject().put("active",policy.canExecute(screenSafe()) && socketReady)
        .put("authorizedSession",policy.authorized).put("connected",socketReady).put("unlocked",screenSafe())
        .put("screenInteractive",interactive()).put("deviceLocked",locked())
        .put("requiresLocalResume",policy.paused).put("keepAwakeRemainingMs",keepAwakeRemaining())
        .put("keepAwakeMode",keepAwakeMode.wire).put("keepAwakeHeld",keepAwake?.isHeld == true)
        .put("powerState",powerState.value).put("lastPauseReason",lastPauseReason)
        .put("lastPauseKeepAwakeHeld",lastPauseHeld).put("lastPauseKeepAwakeMode",lastPauseMode.wire)
        .put("lastPauseKeepAwakeRemainingMs",lastPauseRemaining)
        .put("charging",plugged() != 0)
        .put("powerSaveMode",(getSystemService(POWER_SERVICE) as PowerManager).isPowerSaveMode)
        .put("screenTimeoutMs",Settings.System.getLong(contentResolver,Settings.System.SCREEN_OFF_TIMEOUT,-1))
        .put("stayAwakeWhileCharging",(Settings.Global.getInt(contentResolver,Settings.Global.STAY_ON_WHILE_PLUGGED_IN,0) and plugged()) != 0)
        .put("capabilities",JSONArray(Wire.tools.toList()))
    private fun permitted(pkg: String): Boolean = pkg.isNotBlank() && pkg != packageName &&
        pkg != "android" && pkg != "com.android.settings" && pkg != "com.android.systemui" &&
        !pkg.contains("permissioncontroller",true) && !pkg.contains("packageinstaller",true) &&
        !pkg.contains("credentialmanager",true)
    private data class Tree(val root: AccessibilityNodeInfo, val json: JSONObject, val nodes: Map<String,AccessibilityNodeInfo>,
                            val password: Boolean, val revision: String) {
        fun close() { nodes.values.forEach { if (it !== root) it.recycle() }; root.recycle() }
    }
    private fun tree(): Tree {
        check(executionAllowed()) { "LOCAL_ACCESS_PAUSED" }
        val root = rootInActiveWindow ?: error("NO_ACTIVE_WINDOW")
        val pkg = root.packageName?.toString().orEmpty()
        if (!permitted(pkg)) { root.recycle(); error("PROTECTED_WINDOW") }
        val records = JSONArray()
        val nodes = linkedMapOf<String,AccessibilityNodeInfo>()
        var password = false
        fun walk(node: AccessibilityNodeInfo, key: String, depth: Int) {
            if (depth > 24 || nodes.size >= 400 || !node.isVisibleToUser) { if (node !== root) node.recycle(); return }
            nodes[key] = node
            val sensitive = node.isPassword
            password = password || sensitive
            val bounds = Rect().also(node::getBoundsInScreen)
            val item = JSONObject().put("nodeId",key).put("className",node.className?.toString().orEmpty())
                .put("bounds",JSONArray(listOf(bounds.left,bounds.top,bounds.right,bounds.bottom)))
                .put("clickable",node.isClickable).put("longClickable",node.isLongClickable).put("editable",node.isEditable)
                .put("enabled",node.isEnabled).put("password",sensitive)
            if (!sensitive) {
                item.put("text",node.text?.toString().orEmpty().take(240))
                item.put("description",node.contentDescription?.toString().orEmpty().take(240))
                item.put("resourceId",node.viewIdResourceName.orEmpty().take(200))
            }
            records.put(item)
            for (index in 0 until min(node.childCount, 400)) {
                if (nodes.size >= 400) break
                node.getChild(index)?.let { walk(it,"$key.$index",depth+1) }
            }
        }
        try { walk(root,"0",0) } catch (e: Exception) { nodes.values.forEach { if (it !== root) it.recycle() }; root.recycle(); throw e }
        if (password) {
            nodes.values.forEach { if (it !== root) it.recycle() }; root.recycle()
            error("PASSWORD_WINDOW")
        }
        val json = JSONObject().put("packageName",pkg).put("nodes",records).put("truncated",nodes.size>=400)
        val material = "$epoch:$revisionCounter:${json}"
        val hash = MessageDigest.getInstance("SHA-256").digest(material.toByteArray()).joinToString("") { "%02x".format(it) }
        return Tree(root,json.put("revision",hash),nodes,password,hash)
    }
    private fun listApps(): JSONObject {
        val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val apps = packageManager.queryIntentActivities(intent,0).mapNotNull {
            val p = it.activityInfo.packageName
            if (permitted(p)) p to it.loadLabel(packageManager).toString() else null
        }.distinctBy { it.first }.sortedBy { it.first }
        return JSONObject().put("apps",JSONArray(apps.map { JSONObject().put("packageName",it.first).put("name",it.second) }))
    }
    private suspend fun screenshot(): JSONObject = suspendCancellableCoroutine { cont ->
        takeScreenshot(Display.DEFAULT_DISPLAY, screenshotExecutor, object : TakeScreenshotCallback {
            override fun onSuccess(result: ScreenshotResult) {
                val buffer = result.hardwareBuffer
                if (!cont.isActive) { buffer.close(); return }
                try {
                    val bitmap = Bitmap.wrapHardwareBuffer(buffer,result.colorSpace) ?: error("SCREENSHOT_UNAVAILABLE")
                    val scale = min(1.0, 1080.0/maxOf(bitmap.width,bitmap.height))
                    val software = bitmap.copy(Bitmap.Config.ARGB_8888,false) ?: error("SCREENSHOT_UNAVAILABLE")
                    val resized = Bitmap.createScaledBitmap(software,(bitmap.width*scale).toInt(),(bitmap.height*scale).toInt(),true)
                    val output = ByteArrayOutputStream()
                    try {
                        check(resized.compress(Bitmap.CompressFormat.JPEG,72,output))
                        val bytes = output.toByteArray()
                        if (cont.isActive) cont.resume(JSONObject().put("mimeType","image/jpeg").put("data",Base64.encodeToString(bytes,Base64.NO_WRAP))
                            .put("width",resized.width).put("height",resized.height).put("screenWidth",bitmap.width).put("screenHeight",bitmap.height))
                    } finally { if (resized !== software) resized.recycle(); software.recycle(); bitmap.recycle() }
                } catch (_: Exception) { if (cont.isActive) cont.resume(JSONObject().put("error","SCREENSHOT_UNAVAILABLE")) }
                finally { buffer.close() }
            }
            override fun onFailure(errorCode: Int) { if (cont.isActive) cont.resume(JSONObject().put("error","SCREENSHOT_UNAVAILABLE")) }
        })
    }
    private suspend fun snapshot(includeImage: Boolean): JSONObject {
        val current = tree()
        try {
            val result = current.json
            val treeEnvelope = Wire.text(result)
            if (treeEnvelope.toString().toByteArray().size > 960000) return Wire.error("SNAPSHOT_TOO_LARGE")
            if (!includeImage) return treeEnvelope
            val pic = withTimeoutOrNull(2000) { screenshot() } ?: JSONObject().put("error","SCREENSHOT_TIMEOUT")
            // Reject stale screenshot if the active window changed while the capture was in flight.
            val check = tree()
            try {
                if (check.revision != current.revision || !executionAllowed()) return Wire.error("PAGE_CHANGED")
            } finally { check.close() }
            val image = pic.optString("data")
            if (image.isEmpty()) return Wire.text(result.put("screenshotError",pic.optString("error")))
            if (image.length > 650000) return Wire.text(result.put("screenshotError","SCREENSHOT_TOO_LARGE"))
            result.put("screenshot",JSONObject().put("width",pic.optInt("width")).put("height",pic.optInt("height"))
                .put("screenWidth",pic.optInt("screenWidth")).put("screenHeight",pic.optInt("screenHeight")))
            val withImage = Wire.text(result).apply { getJSONArray("content").put(JSONObject().put("type","image").put("mimeType","image/jpeg").put("data",image)) }
            if (withImage.toString().toByteArray().size > 1000000) {
                result.remove("screenshot")
                return Wire.text(result.put("screenshotError","RESULT_TOO_LARGE"))
            }
            return withImage
        } finally { current.close() }
    }
    private suspend fun gesture(x: Int,y: Int,x2: Int,y2: Int,duration: Long): Boolean = suspendCancellableCoroutine { cont ->
        val display = resources.displayMetrics
        if (x !in 0 until display.widthPixels || x2 !in 0 until display.widthPixels ||
            y !in 0 until display.heightPixels || y2 !in 0 until display.heightPixels || duration !in 40..2000) {
            cont.resume(false); return@suspendCancellableCoroutine
        }
        val path = Path().apply { moveTo(x.toFloat(),y.toFloat()); lineTo(x2.toFloat(),y2.toFloat()) }
        val g = GestureDescription.Builder().addStroke(GestureDescription.StrokeDescription(path,0,duration)).build()
        if (!dispatchGesture(g,object : GestureResultCallback() {
            override fun onCompleted(gestureDescription: GestureDescription) { if (cont.isActive) cont.resume(true) }
            override fun onCancelled(gestureDescription: GestureDescription) { if (cont.isActive) cont.resume(false) }
        },null)) if (cont.isActive) cont.resume(false)
    }
    private suspend fun action(args: JSONObject, expected: String): JSONObject {
        val tree = tree()
        try {
            if (tree.revision != expected || !executionAllowed() || cancelRequested) return JSONObject().put("error","PAGE_CHANGED_OR_CANCELLED")
            val node = tree.nodes[args.optString("nodeId")]
            val name = args.getString("action")
            val ok = when(name) {
                "click" -> node?.isClickable == true && node.isEnabled && node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                "long_click" -> node?.isLongClickable == true && node.isEnabled && node.performAction(AccessibilityNodeInfo.ACTION_LONG_CLICK)
                "set_text" -> node?.isEditable == true && node.isEnabled && !node.isPassword &&
                    args.optString("text").length <= 4096 && node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT,
                        Bundle().apply { putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,args.getString("text")) })
                "tap", "swipe" -> {
                    val x = args.getInt("x"); val y = args.getInt("y")
                    val x2 = if(name=="tap") x else args.getInt("x2")
                    val y2 = if(name=="tap") y else args.getInt("y2")
                    val safe = Rect().also(tree.root::getBoundsInScreen)
                    if (!safe.contains(x,y) || !safe.contains(x2,y2)) return JSONObject().put("error","OUTSIDE_APP_WINDOW")
                    withTimeoutOrNull(2500) { gesture(x,y,if(name=="tap") x else args.getInt("x2"),if(name=="tap") y else args.getInt("y2"),if(name=="tap") 60 else args.optLong("durationMs",400)) } ?: false
                }
                "back" -> performGlobalAction(GLOBAL_ACTION_BACK)
                "home" -> performGlobalAction(GLOBAL_ACTION_HOME)
                else -> false
            }
            return JSONObject().put("success",ok)
        } finally { tree.close() }
    }
    private suspend fun handle(tool: String,args: JSONObject): JSONObject {
        return try {
            if (cancelRequested && tool in setOf("android_open_app","android_action","android_batch")) return Wire.error("CANCELLED_REFRESH_SNAPSHOT")
            when(tool) {
                "android_list_apps" -> Wire.text(listApps())
                "android_open_app" -> {
                    val pkg = args.getString("packageName")
                    if (!permitted(pkg)) Wire.error("PROTECTED_APP") else {
                        val intent = packageManager.getLaunchIntentForPackage(pkg) ?: return Wire.error("APP_NOT_FOUND")
                        startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                        Wire.text(JSONObject().put("launched",pkg))
                    }
                }
                "android_snapshot" -> snapshot(args.optBoolean("screenshot",false)).also {
                    if (!it.optBoolean("isError")) cancelRequested=false
                }
                "android_action" -> Wire.text(action(args,args.getString("revision")))
                "android_batch" -> {
                    val steps = args.getJSONArray("actions")
                    require(steps.length() in 1..8)
                    val results = JSONArray()
                    val revision = args.getString("revision")
                    // Keep a conservative margin under Cloud\'s eight-second wire deadline.
                    val start = SystemClock.elapsedRealtime()
                    var timeBudgetReached = false
                    for(i in 0 until steps.length()) {
                        if (SystemClock.elapsedRealtime()-start>4500L) { timeBudgetReached=true; break }
                        if (!executionAllowed() || cancelRequested) break
                        val result = action(steps.getJSONObject(i),revision)
                        results.put(result)
                        if (result.optBoolean("success") != true) break
                        delay(100)
                    }
                    Wire.text(JSONObject().put("results",results).put("completed",results.length()==steps.length() && results.optJSONObject(results.length()-1)?.optBoolean("success")==true)
                        .put("timeBudgetReached",timeBudgetReached))
                }
                "android_cancel" -> { cancelRequested = true; Wire.text(JSONObject().put("cancelRequested",true).put("note","A gesture already dispatched may finish. Further actions are paused until a fresh snapshot; stop locally for immediate session disconnection.")) }
                "android_status" -> Wire.text(status())
                else -> Wire.error("UNSUPPORTED_TOOL")
            }
        } catch (e: CancellationException) { throw e }
        catch (e: Exception) {
            // Do not leak exception messages containing input text or view contents.
            Wire.error(if(e.message in setOf("PROTECTED_WINDOW","PASSWORD_WINDOW","NO_ACTIVE_WINDOW","LOCAL_ACCESS_STOPPED","LOCAL_ACCESS_PAUSED")) e.message!! else "ACTION_FAILED")
        }
    }
}
