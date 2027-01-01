package cc.hcsi.aicommander

import android.os.Build
import android.util.Base64
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal class RelayRevoked : IllegalStateException("Cloud authorization revoked")

internal class RelayClient {
    private val client = OkHttpClient.Builder().followRedirects(false).followSslRedirects(false)
        .connectTimeout(8, TimeUnit.SECONDS).readTimeout(10, TimeUnit.SECONDS).pingInterval(15, TimeUnit.SECONDS).build()
    private fun secret(bytes: ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }) =
        Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    private val mime = "application/json".toMediaType()
    private suspend fun post(origin: String, path: String, body: JSONObject): Pair<Int, JSONObject> = withContext(Dispatchers.IO) {
        val request = Request.Builder().url(origin + path).post(body.toString().toRequestBody(mime)).build()
        client.newCall(request).execute().use { response ->
            val source = response.body?.source() ?: error("Missing response")
            // Read at most 64 KiB; never display arbitrary server response content.
            require(!source.request(65537L)) { "Oversized response" }
            response.code to JSONObject(source.readUtf8())
        }
    }
    suspend fun pair(origin: String, onCode: (String) -> Unit): JSONObject {
        val verifier = secret()
        val challenge = secret(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.UTF_8)))
        val (status, start) = post(origin, "/device/start", JSONObject().put("name", "${Build.MANUFACTURER} ${Build.MODEL}".take(80))
            .put("code_challenge",challenge).put("requested_access",Wire.MODE))
        require(status == 200 && start.optString("requested_access") == Wire.MODE && Wire.secret(start.optString("device_code")) &&
            start.optString("user_code").matches(Regex("[A-F0-9]{12}")) && start.optLong("expires_in") == 300L && start.optLong("interval") == 2L)
        onCode(start.getString("user_code"))
        return withTimeout(300000) {
            var paired: JSONObject? = null
            while (paired == null) {
                delay(2000)
                val (code, body) = post(origin, "/device/poll", JSONObject().put("device_code",start.getString("device_code"))
                    .put("code_verifier",verifier).put("requested_access",Wire.MODE))
                if (code == 409 && body.optString("error") == "authorization_pending") continue
                require(code == 200 && Wire.uuid(body.optString("device_id")) && Wire.secret(body.optString("device_token")) &&
                    Wire.grant(body.getJSONObject("access_grant")))
                paired = body.put("origin",origin)
            }
            requireNotNull(paired)
        }
    }
    private class SocketInbox : WebSocketListener() {
        val inbox = Channel<String>(16)
        val connected = AtomicBoolean(false)
        val opened = CompletableDeferred<Unit>()
        override fun onOpen(ws: WebSocket, response: Response) { connected.set(true); opened.complete(Unit) }
        override fun onMessage(ws: WebSocket, text: String) {
            if (text.length > Wire.MAX_FRAME || !inbox.trySend(text).isSuccess) { connected.set(false); ws.cancel(); inbox.close() }
        }
        override fun onMessage(ws: WebSocket, bytes: okio.ByteString) { connected.set(false); ws.cancel(); inbox.close() }
        override fun onClosing(ws: WebSocket, code: Int, reason: String) { connected.set(false); ws.close(code,null); inbox.close(if (code == 4001) RelayRevoked() else null) }
        override fun onClosed(ws: WebSocket, code: Int, reason: String) { connected.set(false); inbox.close() }
        override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
            connected.set(false)
            opened.completeExceptionally(if (response?.code in setOf(401,403)) RelayRevoked() else IllegalStateException("Relay connection failed"))
            inbox.close(IllegalStateException("Relay disconnected"))
        }
    }
    private suspend fun connect(record: JSONObject, handshake: String, block: suspend (WebSocket, Channel<String>, AtomicBoolean) -> Unit) {
        val origin = Wire.origin(record.getString("origin"))
        val listener = SocketInbox()
        val request = Request.Builder().url(origin.replaceFirst("https://","wss://") + "/agent")
            .header("Authorization","Bearer " + record.getString("device_token"))
            .header("x-aic-handshake",handshake).header("x-aic-platform","android")
            .header("x-aic-release-version","v"+BuildConfig.VERSION_NAME).build()
        val ws = client.newWebSocket(request, listener)
        try {
            withTimeout(8000) { listener.opened.await() }
            block(ws, listener.inbox, listener.connected)
        } finally { listener.connected.set(false); ws.cancel(); listener.inbox.cancel() }
    }
    private fun send(ws: WebSocket, obj: JSONObject) { check(ws.send(obj.toString())) }
    private suspend fun receive(inbox: Channel<String>): JSONObject = JSONObject(inbox.receive())
    private fun sameBase(obj: JSONObject, id: String, grant: JSONObject, nonce: String) =
        obj.optString("device_id") == id && Wire.sameGrant(obj.optJSONObject("access_grant"),grant) && obj.optString("client_nonce") == nonce
    suspend fun verify(record: JSONObject) = connect(record,"full_grant_handshake_v1") { ws,inbox,_ ->
        val id = record.getString("device_id")
        val grant = record.getJSONObject("access_grant")
        val nonce = secret()
        val frame = JSONObject().put("type","full_grant_hello_v1").put("device_id",id).put("access_grant",grant).put("client_nonce",nonce)
        withTimeout(5000) {
            send(ws,frame)
            val challenge = receive(inbox)
            require(challenge.optString("type") == "full_grant_challenge_v1" && sameBase(challenge,id,grant,nonce) && Wire.secret(challenge.optString("server_nonce")))
            val server = challenge.getString("server_nonce")
            frame.put("type","full_grant_confirm_v1").put("server_nonce",server)
            send(ws,frame)
            val verified = receive(inbox)
            require(verified.optString("type") == "full_grant_verified_v1" && sameBase(verified,id,grant,nonce) &&
                verified.optString("server_nonce") == server && verified.optString("status") == "pending_activation")
        }
    }
    suspend fun run(record: JSONObject, guard: ReplayGuard, ready: () -> Unit, execute: suspend (String, JSONObject, () -> Boolean) -> JSONObject) =
        connect(record, Wire.RUNTIME) { ws, inbox, connected ->
            val id = record.getString("device_id")
            val grant = record.getJSONObject("access_grant")
            val nonce = secret()
            val frame = JSONObject().put("type","full_runtime_hello_v1").put("device_id",id).put("access_grant",grant)
                .put("client_nonce",nonce).put("execution_contract",Wire.MODE)
            var generation = ""
            withTimeout(5000) {
                send(ws,frame)
                val challenge = receive(inbox)
                require(challenge.optString("type") == "full_runtime_challenge_v1" && sameBase(challenge,id,grant,nonce) &&
                    challenge.optString("execution_contract") == Wire.MODE && Wire.secret(challenge.optString("server_nonce")) && challenge.optString("server_nonce") != nonce &&
                    Wire.uuid(challenge.optString("session_generation")))
                generation = challenge.getString("session_generation")
                val server = challenge.getString("server_nonce")
                frame.put("server_nonce",server).put("session_generation",generation)
                fun matches(value: JSONObject, type: String) = value.optString("type") == type &&
                    sameBase(value,id,grant,nonce) && value.optString("execution_contract") == Wire.MODE &&
                    value.optString("server_nonce") == server && value.optString("session_generation") == generation
                send(ws,frame.put("type","full_runtime_ready_v1"))
                require(matches(receive(inbox),"full_runtime_activated_v1"))
                send(ws,frame.put("type","full_runtime_confirm_active_v1"))
                require(matches(receive(inbox),"full_runtime_ready_ack_v1"))
            }
            ready()
            for (raw in inbox) {
                val job = JSONObject(raw)
                require(Wire.job(job,id,grant,generation))
                val jobId = job.getString("id")
                require(connected.get() && guard.admit(jobId)) { "Duplicate or exhausted job identifiers" }
                val result = execute(job.getString("tool"),job.getJSONObject("args")) { connected.get() }
                val reply = JSONObject().put("device_id",id).put("access_grant",grant).put("session_generation",generation)
                    .put("id",jobId).put("result",result)
                require(reply.toString().toByteArray().size <= Wire.MAX_FRAME)
                send(ws,reply)
            }
        }
}
