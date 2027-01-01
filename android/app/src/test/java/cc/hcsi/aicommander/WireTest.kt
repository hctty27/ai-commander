package cc.hcsi.aicommander

import org.junit.Test
import org.junit.Assert.*
import org.json.JSONObject

class WireTest {
    private val id = "11111111-1111-1111-1111-111111111111"
    private val gen = "22222222-2222-2222-2222-222222222222"
    private val grant = JSONObject().put("mode",Wire.MODE).put("grant_id",id).put("epoch",1).put("client_id_digest","a".repeat(64))
    private fun frame() = JSONObject().put("device_id",id).put("access_grant",grant).put("session_generation",gen)
        .put("id","33333333-3333-3333-3333-333333333333").put("tool","android_status").put("args",JSONObject())
    @Test fun typedGrantAndGenerationRequired() {
        assertTrue(Wire.job(frame(),id,grant,gen))
        assertFalse(Wire.job(frame().put("session_generation",id),id,grant,gen))
        assertFalse(Wire.job(frame().put("tool","start_process"),id,grant,gen))
        assertFalse(Wire.job(frame().put("unexpected",true),id,grant,gen))
    }
    @Test fun duplicateAndCapacityNeverReuseIds() {
        val guard=ReplayGuard(2)
        assertTrue(guard.admit("a")); assertFalse(guard.admit("a"))
        assertTrue(guard.admit("b")); assertFalse(guard.admit("c")); assertFalse(guard.admit("a"))
    }
    @Test fun tlsOriginOnly() {
        assertEquals("https://example.com",Wire.origin("https://example.com/"))
        for (bad in listOf("http://example.com","https://u:p@example.com","https://example.com/path","https://example.com?x=1"))
            assertTrue(runCatching { Wire.origin(bad) }.isFailure)
    }
    @Test fun malformedClaimsRejected() {
        assertTrue(Wire.secret("A".repeat(43)))
        assertFalse(Wire.secret("A".repeat(42)+"B"))
        assertFalse(Wire.grant(JSONObject(grant.toString()).put("mode","full_current_account_v1")))
    }
}
