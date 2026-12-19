package com.kaao.security.engine.network

import com.kaao.security.domain.model.DohProvider
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import okhttp3.Call
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DohClientCacheTest {

    private fun buildWireResponse(txId: Int, rcode: Int): ByteArray {
        val bytes = ByteArray(16)
        bytes[0] = ((txId ushr 8) and 0xFF).toByte()
        bytes[1] = (txId and 0xFF).toByte()
        bytes[2] = 0x81.toByte()
        bytes[3] = (0x80 or (rcode and 0x0F)).toByte()
        return bytes
    }

    private fun mockOkHttpForWireResponse(payloadProvider: () -> ByteArray): OkHttpClient {
        val client = mockk<OkHttpClient>()
        every { client.newCall(any()) } answers {
            val req = firstArg<Request>()
            val call = mockk<Call>()
            every { call.execute() } answers {
                Response.Builder()
                    .request(req)
                    .protocol(Protocol.HTTP_1_1)
                    .code(200)
                    .message("OK")
                    .body(payloadProvider().toResponseBody("application/dns-message".toMediaType()))
                    .build()
            }
            call
        }
        return client
    }

    @Test
    fun cacheHitPatchesTransactionIdAndAvoidsDuplicateUpstreamCall() {
        val dohClient = DohClient(CertificatePinner.DEFAULT)
        val client = mockOkHttpForWireResponse { buildWireResponse(txId = 0x1234, rcode = 0) }
        val dummyQuery = ByteArray(12)

        val first = dohClient.resolveWithCache(
            client = client,
            provider = DohProvider.CLOUDFLARE,
            domain = "example.com",
            queryType = 1,
            transactionId = 0x1234,
            dnsWireQuery = dummyQuery,
            nowElapsedMs = 1_000L
        )
        assertNotNull(first)
        assertFalse(first!!.fromCache)

        val second = dohClient.resolveWithCache(
            client = client,
            provider = DohProvider.CLOUDFLARE,
            domain = "EXAMPLE.COM",
            queryType = 1,
            transactionId = 0xABCD,
            dnsWireQuery = dummyQuery,
            nowElapsedMs = 10_000L
        )
        assertNotNull(second)
        assertTrue(second!!.fromCache)
        assertEquals(0xAB.toByte(), second.responsePayload[0])
        assertEquals(0xCD.toByte(), second.responsePayload[1])
        verify(exactly = 1) { client.newCall(any()) }
    }

    @Test
    fun nonZeroRcodeResponsesAreNotCachedAndExpiredEntriesRefresh() {
        val dohClient = DohClient(CertificatePinner.DEFAULT)
        var rcode = 3 // NXDOMAIN
        val client = mockOkHttpForWireResponse { buildWireResponse(txId = 0x1111, rcode = rcode) }
        val dummyQuery = ByteArray(12)

        val nxFirst = dohClient.resolveWithCache(
            client = client,
            provider = DohProvider.QUAD9,
            domain = "missing.example.org",
            queryType = 1,
            transactionId = 0x1111,
            dnsWireQuery = dummyQuery,
            nowElapsedMs = 1_000L
        )!!
        assertFalse(nxFirst.fromCache)

        rcode = 0
        val okFresh = dohClient.resolveWithCache(
            client = client,
            provider = DohProvider.QUAD9,
            domain = "missing.example.org",
            queryType = 1,
            transactionId = 0x2222,
            dnsWireQuery = dummyQuery,
            nowElapsedMs = 2_000L
        )!!
        assertFalse(okFresh.fromCache)

        // Within 60s TTL -> hits cache
        val okCached = dohClient.resolveWithCache(
            client = client,
            provider = DohProvider.QUAD9,
            domain = "missing.example.org",
            queryType = 1,
            transactionId = 0x3333,
            dnsWireQuery = dummyQuery,
            nowElapsedMs = 30_000L
        )!!
        assertTrue(okCached.fromCache)

        // Past 60s TTL -> expires and refreshes upstream
        val expiredRefresh = dohClient.resolveWithCache(
            client = client,
            provider = DohProvider.QUAD9,
            domain = "missing.example.org",
            queryType = 1,
            transactionId = 0x4444,
            dnsWireQuery = dummyQuery,
            nowElapsedMs = 65_000L
        )!!
        assertFalse(expiredRefresh.fromCache)
        verify(exactly = 3) { client.newCall(any()) }
    }
}
