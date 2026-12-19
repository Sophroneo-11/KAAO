package com.kaao.security.engine.network

import android.net.VpnService
import android.os.SystemClock
import com.kaao.security.domain.model.DohProvider
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.InetAddress
import java.net.Socket
import java.util.Collections
import java.util.concurrent.TimeUnit
import javax.inject.Inject
import javax.inject.Singleton
import javax.net.SocketFactory

data class DnsResolveOutcome(
    val responsePayload: ByteArray,
    val fromCache: Boolean
)

/**
 * RFC 8484 Binary DNS-over-HTTPS (application/dns-message) resolver with an LRU TTL-bounded cache.
 * Uses a VpnService.protect()-backed SocketFactory so upstream DoH queries bypass the local TUN interface.
 */
@Singleton
class DohClient @Inject constructor(
    private val certificatePinner: CertificatePinner
) {
    private val dnsMessageMediaType = "application/dns-message".toMediaType()

    private data class CachedEntry(
        val wireResponse: ByteArray,
        val expiresAtElapsedMs: Long
    )

    private val cacheLock = Any()
    private val responseCache = object : LinkedHashMap<String, CachedEntry>(MAX_CACHE_ENTRIES, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedEntry>?): Boolean =
            size > MAX_CACHE_ENTRIES
    }

    fun clearCache() {
        synchronized(cacheLock) {
            responseCache.clear()
        }
    }

    fun createProtectedClient(vpnService: VpnService): OkHttpClient {
        val protectedSocketFactory = object : SocketFactory() {
            private val delegate = getDefault()

            override fun createSocket(): Socket =
                delegate.createSocket().also { vpnService.protect(it) }

            override fun createSocket(host: String, port: Int): Socket =
                delegate.createSocket(host, port).also { vpnService.protect(it) }

            override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
                delegate.createSocket(host, port, localHost, localPort).also { vpnService.protect(it) }

            override fun createSocket(host: InetAddress, port: Int): Socket =
                delegate.createSocket(host, port).also { vpnService.protect(it) }

            override fun createSocket(
                address: InetAddress,
                port: Int,
                localAddress: InetAddress,
                localPort: Int
            ): Socket = delegate.createSocket(address, port, localAddress, localPort).also { vpnService.protect(it) }
        }

        return OkHttpClient.Builder()
            .socketFactory(protectedSocketFactory)
            .certificatePinner(certificatePinner)
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .writeTimeout(4, TimeUnit.SECONDS)
            .build()
    }

    fun resolveWithCache(
        client: OkHttpClient,
        provider: DohProvider,
        domain: String,
        queryType: Int,
        transactionId: Int,
        dnsWireQuery: ByteArray,
        nowElapsedMs: Long = SystemClock.elapsedRealtime()
    ): DnsResolveOutcome? {
        val key = "${provider.id}|$queryType|${domain.lowercase()}"
        val cached = synchronized(cacheLock) {
            val entry = responseCache[key]
            if (entry != null && nowElapsedMs < entry.expiresAtElapsedMs) {
                entry
            } else {
                if (entry != null) responseCache.remove(key)
                null
            }
        }
        if (cached != null && cached.wireResponse.size >= 2) {
            val patched = cached.wireResponse.copyOf()
            patched[0] = ((transactionId ushr 8) and 0xFF).toByte()
            patched[1] = (transactionId and 0xFF).toByte()
            return DnsResolveOutcome(responsePayload = patched, fromCache = true)
        }

        val fresh = resolveWireQuery(client, provider, dnsWireQuery) ?: return null
        if (fresh.size >= 12) {
            val rcode = fresh[3].toInt() and 0x0F
            if (rcode == 0) {
                val ttlMs = DEFAULT_CACHE_TTL_MS
                synchronized(cacheLock) {
                    responseCache[key] = CachedEntry(
                        wireResponse = fresh.copyOf(),
                        expiresAtElapsedMs = nowElapsedMs + ttlMs
                    )
                }
            }
        }
        return DnsResolveOutcome(responsePayload = fresh, fromCache = false)
    }

    fun resolveWireQuery(
        client: OkHttpClient,
        provider: DohProvider,
        dnsWireQuery: ByteArray
    ): ByteArray? = runCatching {
        val request = Request.Builder()
            .url(provider.endpointUrl)
            .header("Accept", "application/dns-message")
            .post(dnsWireQuery.toRequestBody(dnsMessageMediaType))
            .build()
        client.newCall(request).execute().use { response ->
            if (response.isSuccessful) {
                response.body?.bytes()
            } else {
                null
            }
        }
    }.getOrNull()

    companion object {
        private const val MAX_CACHE_ENTRIES = 256
        private const val DEFAULT_CACHE_TTL_MS = 60_000L
    }
}
