package cc.hcsi.aicommander

import org.json.JSONObject
import org.json.JSONArray
import okhttp3.HttpUrl.Companion.toHttpUrl
import java.util.UUID

internal object Wire {
    const val MODE = "android_accessibility_v1"
    const val RUNTIME = "full_grant_runtime_v1"
    const val MAX_FRAME = 2 * 1024 * 1024
    val tools = setOf("android_list_apps", "android_open_app", "android_snapshot", "android_action", "android_batch", "android_status", "android_cancel")
    fun origin(raw: String): String {
        val u = raw.trim().toHttpUrl()
        require(u.isHttps && u.username.isEmpty() && u.password.isEmpty() && u.encodedPath == "/" && u.query == null && u.fragment == null)
        return u.toString().removeSuffix("/")
    }
    fun uuid(value: String) = runCatching { UUID.fromString(value).toString() == value && value != "00000000-0000-0000-0000-000000000000" }.getOrDefault(false)
    fun secret(value: String) = value.length == 43 && value.matches(Regex("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]"))
    fun grant(value: JSONObject) = value.optString("mode") == MODE && uuid(value.optString("grant_id")) &&
        value.optLong("epoch") > 0 && value.optString("client_id_digest").matches(Regex("[0-9a-f]{64}")) &&
        value.keys().asSequence().toSet() == setOf("mode","grant_id","epoch","client_id_digest")
    fun sameGrant(a: JSONObject?, b: JSONObject): Boolean = a != null && grant(a) && grant(b) && a.optString("grant_id") == b.optString("grant_id") &&
        a.optLong("epoch") == b.optLong("epoch") && a.optString("client_id_digest") == b.optString("client_id_digest")
    fun text(value: JSONObject) = JSONObject().put("content", JSONArray().put(JSONObject().put("type","text").put("text",value.toString())))
    fun error(code: String) = text(JSONObject().put("error",code)).put("isError",true)
    fun job(frame: JSONObject, id: String, grant: JSONObject, generation: String): Boolean =
        frame.keys().asSequence().toSet() == setOf("device_id","access_grant","session_generation","id","tool","args") &&
        frame.optString("device_id") == id && sameGrant(frame.optJSONObject("access_grant"), grant) &&
        frame.optString("session_generation") == generation && uuid(frame.optString("id")) &&
        frame.optString("tool") in tools && frame.optJSONObject("args") != null
}
internal class ReplayGuard(private val capacity: Int = 32768) {
    // Never evict then re-execute an old id. Exhaustion stops the connection.
    private val used = hashSetOf<String>()
    @Synchronized fun admit(id: String): Boolean = used.size < capacity && used.add(id)
}
