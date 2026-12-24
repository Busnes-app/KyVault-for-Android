package com.x8bit.bitwarden.ky.keyring

import okhttp3.Interceptor
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import org.junit.jupiter.api.Test
import java.io.IOException
import java.net.ServerSocket
import java.time.Duration

class VaultKeyringApiClientDeviceStatusTest {
    private var status = 204
    private var body = ""
    private val requests = mutableListOf<Request>()

    @Test
    fun `token is sent in the body only`() {
        assertEquals(204, askServer { answer(it) }?.statusCode)

        val request = requests.single()
        assertEquals("POST", request.method)
        assertEquals("https://vault.example.com/api/tenancy/device-status", request.url.toString())
        assertNull(request.header("Authorization"))
        assertEquals("application/json", request.body?.contentType()?.run { "$type/$subtype" })
        val body = Buffer().also { request.body?.writeTo(it) }.readUtf8()
        assertEquals("""{"refresh_token":"$TOKEN"}""", body)
    }

    @Test
    fun `status is returned as it is`() {
        for (code in listOf(204, 302, 400, 401, 404, 429, 503)) {
            status = code
            assertEquals(code, askServer { answer(it) }?.statusCode)
        }
        assertFalse(VaultKeyringApiClient.defaultHttpClient().followRedirects)
    }

    @Test
    fun `only the exact answer confirms an end`() {
        fun isEnded(code: Int, text: String): Boolean? {
            status = code
            body = text
            return askServer { answer(it) }?.isEnded
        }
        val ended = """{"error":"invalid_grant","ky_error":"device_revoked"}"""
        assertEquals(true, isEnded(401, ended))
        val reordered = """{"ky_error":"device_revoked","x":1,"error":"invalid_grant"}"""
        assertEquals(true, isEnded(401, reordered))

        for (code in listOf(200, 204, 302, 400, 403, 404, 410, 429, 500, 503)) {
            assertEquals(false, isEnded(code, if (code == 204) "" else ended), "$code")
        }
        val others = listOf(
            "",
            "<html>device_revoked</html>",
            "[$ended]",
            ended.dropLast(1),
            """{"ky_error":"device_revoked"}""",
            """{"error":"invalid_grant"}""",
            """{"error":"invalid_grant","ky_error":null}""",
            """{"error":"invalid_grant","ky_error":["device_revoked"]}""",
            """{"error":"invalid_grant","ky_error":"DEVICE_REVOKED"}""",
            """{"error":"invalid_grant","ky_error":"org_not_active"}""",
            """{"error":"invalid_grant","ky_error":"signed_out","ky_error":"device_revoked"}""",
            ended + " ".repeat(VaultKeyringJsonGuard.MAX_API_JSON_BYTES),
        )
        for (text in others) {
            assertEquals(false, isEnded(401, text), text.take(80))
        }
    }

    @Test
    fun `no answer is no status`() {
        assertNull(askServer { throw IOException("offline") })

        // Takes the connection and never says anything.
        ServerSocket(0).use { silent ->
            val client = VaultKeyringApiClient(deviceStatusLimitMs = 300L)
            assertTimeoutPreemptively(Duration.ofSeconds(10)) {
                assertNull(client.deviceStatus("http://127.0.0.1:${silent.localPort}", TOKEN))
            }
        }
    }

    private fun askServer(server: Interceptor): VaultKeyringApiClient.DeviceStatus? {
        val httpClient = VaultKeyringApiClient
            .defaultHttpClient()
            .newBuilder()
            .addInterceptor(server)
            .build()
        return VaultKeyringApiClient(httpClient = httpClient)
            .deviceStatus(origin = "https://vault.example.com/", refreshToken = TOKEN)
    }

    private fun answer(chain: Interceptor.Chain): Response {
        requests += chain.request()
        return Response.Builder()
            .request(chain.request())
            .protocol(Protocol.HTTP_1_1)
            .code(status)
            .message("test")
            .body(body.toResponseBody())
            .build()
    }

    private companion object {
        const val TOKEN = "refresh-token"
    }
}
