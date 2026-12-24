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
    private val requests = mutableListOf<Request>()

    @Test
    fun `token is sent in the body only`() {
        assertEquals(204, askServer { answer(it) })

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
            assertEquals(code, askServer { answer(it) })
        }
        assertFalse(VaultKeyringApiClient.defaultHttpClient().followRedirects)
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

    private fun askServer(server: Interceptor): Int? {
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
            .body("".toResponseBody())
            .build()
    }

    private companion object {
        const val TOKEN = "refresh-token"
    }
}
