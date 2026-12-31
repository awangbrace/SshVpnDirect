package com.sshvpn.direct.routing

import android.content.Context
import com.sshvpn.direct.model.SshProfile
import java.net.Inet4Address
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

sealed class RouteDecision {
    data class Direct(val connectHost: String) : RouteDecision()
    data class Proxy(val targetHost: String) : RouteDecision()
}

class ChinaIpRouter(context: Context) {

    private val starts: LongArray
    private val ends: LongArray

    @Volatile
    private var directRanges: List<Pair<Long, Long>> = emptyList()

    @Volatile
    private var directDomains: List<String> = emptyList()

    private val dnsExecutor = Executors.newCachedThreadPool { r ->
        Thread(r, "china-dns-router").apply { isDaemon = true }
    }

    private data class CacheEntry(val decision: RouteDecision, val expiresAtMs: Long)

    private val domainCache: MutableMap<String, CacheEntry> = Collections.synchronizedMap(
        object : LinkedHashMap<String, CacheEntry>(256, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CacheEntry>?): Boolean {
                return size > MAX_CACHE_SIZE
            }
        }
    )

    val intervalCount: Int
        get() = starts.size

    init {
        val rawIntervals = ArrayList<Pair<Long, Long>>(8000)
        context.assets.open("cn_ipv4.txt").bufferedReader().useLines { lines ->
            for (rawLine in lines) {
                val line = rawLine.trim()
                if (line.isEmpty() || line.startsWith("#")) continue
                val slash = line.indexOf('/')
                if (slash <= 0) continue
                val ipLong = parseIpv4OrNull(line.substring(0, slash)) ?: continue
                val prefix = line.substring(slash + 1).toIntOrNull() ?: continue
                if (prefix !in 0..32) continue
                val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                val start = ipLong and mask
                val end = start or (mask.inv() and 0xFFFFFFFFL)
                rawIntervals.add(start to end)
            }
        }

        rawIntervals.sortBy { it.first }
        val mergedStarts = ArrayList<Long>(rawIntervals.size)
        val mergedEnds = ArrayList<Long>(rawIntervals.size)
        for ((s, e) in rawIntervals) {
            if (mergedStarts.isNotEmpty() && s <= mergedEnds[mergedEnds.lastIndex] + 1L) {
                val lastIdx = mergedEnds.lastIndex
                if (e > mergedEnds[lastIdx]) {
                    mergedEnds[lastIdx] = e
                }
            } else {
                mergedStarts.add(s)
                mergedEnds.add(e)
            }
        }

        starts = LongArray(mergedStarts.size) { mergedStarts[it] }
        ends = LongArray(mergedEnds.size) { mergedEnds[it] }
    }

    fun setDirectHosts(hosts: List<String>) {
        val ranges = ArrayList<Pair<Long, Long>>()
        val domains = ArrayList<String>()
        for (raw in hosts) {
            val line = raw.trim().lowercase().trimEnd('.')
            if (line.isEmpty() || line.startsWith("#")) continue
            val cidr = SshProfile.parseIpv4CidrOrNull(line)
            if (cidr != null) {
                val ipLong = parseIpv4OrNull(cidr.first) ?: continue
                val prefix = cidr.second
                val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                val start = ipLong and mask
                val end = start or (mask.inv() and 0xFFFFFFFFL)
                ranges.add(start to end)
            } else {
                domains.add(line)
            }
        }
        directRanges = ranges
        directDomains = domains
        domainCache.clear()
    }

    fun isDirectHost(host: String): Boolean {
        val normalized = host.trim().lowercase().trimEnd('.')
        if (normalized.isEmpty()) return false
        val ipv4 = parseIpv4OrNull(normalized)
        if (ipv4 != null) {
            for ((s, e) in directRanges) {
                if (ipv4 in s..e) return true
            }
            return false
        }
        for (d in directDomains) {
            if (normalized == d || normalized.endsWith(".$d")) return true
        }
        return false
    }

    fun resolveRoute(targetHost: String, bypassChina: Boolean, bypassLan: Boolean): RouteDecision {
        // Explicit directHosts always bypass main SSH (work targets are checked earlier in EmbeddedSocks5Server)
        if (isDirectHost(targetHost)) {
            return RouteDecision.Direct(targetHost)
        }

        if (!bypassChina && !bypassLan) {
            return RouteDecision.Proxy(targetHost)
        }

        val ipv4 = parseIpv4OrNull(targetHost)
        if (ipv4 != null) {
            if (bypassLan && isPrivateOrLocalIpv4(ipv4)) {
                return RouteDecision.Direct(targetHost)
            }
            if (bypassChina && isChinaIpv4(ipv4)) {
                return RouteDecision.Direct(targetHost)
            }
            return RouteDecision.Proxy(targetHost)
        }

        if (targetHost.contains(':')) {
            return RouteDecision.Proxy(targetHost)
        }

        if (!bypassChina) {
            return RouteDecision.Proxy(targetHost)
        }

        val normalizedHost = targetHost.trim().lowercase().trimEnd('.')
        if (isForceProxyDomain(normalizedHost)) {
            return RouteDecision.Proxy(normalizedHost)
        }

        val now = System.currentTimeMillis()
        domainCache[normalizedHost]?.let { cached ->
            if (cached.expiresAtMs > now) {
                return cached.decision
            }
        }

        val decision = resolveDomainViaPhysicalDns(normalizedHost)
        domainCache[normalizedHost] = CacheEntry(decision, now + CACHE_TTL_MS)
        return decision
    }

    private fun resolveDomainViaPhysicalDns(domain: String): RouteDecision {
        val future = dnsExecutor.submit<List<InetAddress>> {
            InetAddress.getAllByName(domain).toList()
        }
        val addresses = try {
            future.get(DNS_TIMEOUT_MS, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            future.cancel(true)
            return RouteDecision.Proxy(domain)
        }

        for (addr in addresses) {
            if (addr is Inet4Address) {
                val ipLong = bytesToUint32(addr.address)
                if (!isPrivateOrLocalIpv4(ipLong) && isChinaIpv4(ipLong)) {
                    val ipStr = addr.hostAddress
                    if (!ipStr.isNullOrBlank()) {
                        return RouteDecision.Direct(ipStr)
                    }
                }
            }
        }

        return RouteDecision.Proxy(domain)
    }

    fun isChinaIpv4(ip: Long): Boolean {
        var low = 0
        var high = starts.size - 1
        while (low <= high) {
            val mid = (low + high) ushr 1
            val s = starts[mid]
            if (ip < s) {
                high = mid - 1
            } else if (ip > ends[mid]) {
                low = mid + 1
            } else {
                return true
            }
        }
        return false
    }

    fun shutdown() {
        dnsExecutor.shutdownNow()
        domainCache.clear()
    }

    companion object {
        private const val DNS_TIMEOUT_MS = 600L
        private const val CACHE_TTL_MS = 5 * 60 * 1000L
        private const val MAX_CACHE_SIZE = 2000

        private val FORCE_PROXY_SUFFIXES = listOf(
            "google.com", "google.com.hk", "google.co.jp", "google.dev", "googleapis.com",
            "gstatic.com", "googleusercontent.com", "googlevideo.com", "ggpht.com",
            "gvt1.com", "gvt2.com", "youtube.com", "youtu.be", "ytimg.com", "gmail.com",
            "android.com", "chromium.org", "withgoogle.com", "deepmind.com", "firebaseapp.com",
            "web.app", "recaptcha.net", "googlesyndication.com", "googletagmanager.com",
            "google-analytics.com", "goog", "google", "1e100.net", "g.co", "goo.gl",
            "doubleclick.net", "googleadservices.com",
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
            "anthropic.com", "claude.ai", "github.com", "githubusercontent.com",
            "githubassets.com", "gitlab.com", "stackoverflow.com", "cloudflare.com",
            "fastly.net", "amazonaws.com", "cloudfront.net", "x.com", "twitter.com",
            "twimg.com", "t.co", "telegram.org", "t.me", "discord.com", "discordapp.com",
            "discord.gg", "reddit.com", "redd.it", "wikipedia.org", "wikimedia.org",
            "whatsapp.com", "instagram.com", "facebook.com", "fbcdn.net", "netflix.com",
            "nflxvideo.net", "spotify.com", "twitch.tv", "medium.com", "notion.so",
            "vercel.app", "huggingface.co", "npmjs.org", "pypi.org", "docker.io",
            "docker.com", "golang.org", "pkg.go.dev"
        )

        fun isForceProxyDomain(domain: String): Boolean {
            for (suffix in FORCE_PROXY_SUFFIXES) {
                if (domain == suffix || domain.endsWith(".$suffix")) {
                    return true
                }
            }
            return false
        }

        fun parseIpv4OrNull(host: String): Long? {
            val parts = host.split('.')
            if (parts.size != 4) return null
            var result = 0L
            for (part in parts) {
                if (part.isEmpty() || part.length > 3) return null
                var value = 0
                for (ch in part) {
                    if (ch !in '0'..'9') return null
                    value = value * 10 + (ch - '0')
                }
                if (value > 255) return null
                result = (result shl 8) or value.toLong()
            }
            return result
        }

        private fun bytesToUint32(bytes: ByteArray): Long {
            return ((bytes[0].toLong() and 0xFF) shl 24) or
                ((bytes[1].toLong() and 0xFF) shl 16) or
                ((bytes[2].toLong() and 0xFF) shl 8) or
                (bytes[3].toLong() and 0xFF)
        }

        fun isPrivateOrLocalIpv4(ip: Long): Boolean {
            val b0 = ((ip ushr 24) and 0xFF).toInt()
            val b1 = ((ip ushr 16) and 0xFF).toInt()
            return when {
                b0 == 0 -> true
                b0 == 10 -> true
                b0 == 127 -> true
                b0 == 169 && b1 == 254 -> true
                b0 == 172 && b1 in 16..31 -> true
                b0 == 192 && b1 == 168 -> true
                b0 == 100 && b1 in 64..127 -> true
                else -> false
            }
        }
    }
}
