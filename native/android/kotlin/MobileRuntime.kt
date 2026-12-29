package app.homeproxy.agent

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.InetAddresses
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import okhttp3.ConnectionPool
import okhttp3.Credentials
import okhttp3.Dispatcher
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.URI
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.X509TrustManager

internal class MobileFailure(message: String) : Exception(message)

private data class Reply(val code: Int, val body: String, val etag: String?)

internal object NativePlan {
    init { System.loadLibrary("homeproxy_desktop_lib") }
    @JvmStatic external fun render(payload: String): String
    @JvmStatic external fun parseLink(link: String, allowLoopbackHttp: Boolean): String
}

internal fun JSONObject.str(key: String, fallback: String = ""): String =
    if (isNull(key)) fallback else optString(key, fallback)

internal object MobileRuntime {
    val worker = Executors.newSingleThreadScheduledExecutor()
    private val http = OkHttpClient.Builder().proxy(Proxy.NO_PROXY)
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .callTimeout(15, TimeUnit.SECONDS)
        .followRedirects(false).followSslRedirects(false).build()
    private val probeDispatcher = Dispatcher().apply {
        maxRequests = 64
        maxRequestsPerHost = 32
    }
    private val probeHttp = OkHttpClient.Builder()
        .dispatcher(probeDispatcher)
        .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
        .followRedirects(false).followSslRedirects(false).build()
    private val localHttp = OkHttpClient.Builder().proxy(Proxy.NO_PROXY)
        .connectTimeout(1, TimeUnit.SECONDS)
        .readTimeout(2, TimeUnit.SECONDS)
        .callTimeout(2500, TimeUnit.MILLISECONDS)
        .followRedirects(false).followSslRedirects(false).build()
    private val httpLocalTls: OkHttpClient by lazy {
        val trustAll = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trustAll), SecureRandom()) }
        http.newBuilder()
            .sslSocketFactory(ssl.socketFactory, trustAll)
            .hostnameVerifier { _, _ -> true }
            .build()
    }
    private val jsonType = "application/json; charset=utf-8".toMediaType()
    private val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
    private val profiles = setOf("AUTO", "HOME_SERVER", "DIRECT_HTTP", "DIRECT_INTERNET", "CUSTOM")
    private val actions = setOf("PROXY", "LOCAL_DIRECT", "SERVER_DIRECT", "BLOCK", "AUTO", "INHERIT")
    private var online = false
    private var message: String? = null
    private var nextSync = 0L
    private var syncInterval = 12_000L
    private var state: JSONObject? = null
    private var engine: HomeProxyVpnService? = null
    private val modeGeneration = AtomicLong(0)
    private val startWaitLock = Object()
    @Volatile private var startAttemptPending = false

    fun nextGeneration(): Long = modeGeneration.incrementAndGet()

    fun currentGeneration(): Long = modeGeneration.get()

    fun markStarting(pending: Boolean) {
        synchronized(startWaitLock) {
            startAttemptPending = pending
            if (!pending) startWaitLock.notifyAll()
        }
    }

    private fun notifyStartWaiters() {
        synchronized(startWaitLock) {
            startAttemptPending = false
            startWaitLock.notifyAll()
        }
    }

    fun awaitEngineReady(context: Context, expectedGen: Long, timeoutMs: Long = 4500L) {
        val deadline = SystemClock.elapsedRealtime() + timeoutMs
        synchronized(startWaitLock) {
            while (SystemClock.elapsedRealtime() < deadline) {
                if (engine?.connected == true || expectedGen != modeGeneration.get() || isOffDesired(context)) {
                    return
                }
                if (!startAttemptPending) {
                    return
                }
                val left = (deadline - SystemClock.elapsedRealtime()).coerceAtLeast(1L)
                startWaitLock.wait(minOf(left, 150L))
            }
        }
    }

    fun shouldAutoResume(context: Context): Boolean = try {
        val s = state(context)
        isReady(s) && s.optString("routingMode", "off") != "off"
    } catch (_: Exception) { false }

    fun isOffDesired(context: Context): Boolean = try {
        state(context).optString("routingMode", "auto") == "off"
    } catch (_: Exception) { false }

    private fun state(context: Context): JSONObject =
        state ?: HomeStore(context).read().also { state = it }

    private fun persist(context: Context, next: JSONObject) {
        HomeStore(context).save(next)
        state = next
    }

    private fun exclusions(current: JSONObject): JSONArray = current.optJSONArray("excludedApps") ?: JSONArray()

    private fun exclusionsAllowed(current: JSONObject): Boolean {
        if (current.str("configMode", "subscription") == "custom") return true
        val remote = current.optJSONObject("remote") ?: return false
        val rules = remote.optJSONArray("rules") ?: JSONArray()
        if ((0 until rules.length()).any { rules.getJSONObject(it).optBoolean("locked") }) return false
        val groups = remote.optJSONArray("groups") ?: JSONArray()
        return (0 until groups.length()).none { groups.getJSONObject(it).optBoolean("locked") }
    }

    internal fun defaultCoreSettings(): JSONObject = JSONObject()
        .put("tunStack", "mixed")
        .put("tunMtu", 1280)
        .put("blockQuic", true)
        .put("sniffTimeoutMs", 150)
        .put("tcpKeepAliveSec", 20)
        .put("tcpKeepAliveIntervalSec", 10)
        .put("connectTimeoutSec", 5)
        .put("tcpFastOpen", false)
        .put("dnsStrategy", "ipv4_only")
        .put("bootstrapDns", "8.8.8.8")
        .put("proxyDnsPreset", "cloudflare")
        .put("dnsCacheCapacity", 4096)
        .put("blockBrowserDoh", true)
        .put("stripHttpsDns", true)
        .put("logLevel", "info")
        .put("probeIntervalSec", 20)
        .put("probeTimeoutMs", 4500)
        .put("probeFailuresThreshold", 3)
        .put("interruptOnSwitch", false)
        .put("syncIntervalSec", 10)
        .put("probeUrl", "")

    internal fun effectiveCoreSettings(current: JSONObject): JSONObject {
        val merged = defaultCoreSettings()
        val saved = current.optJSONObject("coreSettings") ?: return merged
        for (key in saved.keys()) {
            merged.put(key, saved.get(key))
        }
        return merged
    }

    private fun validateCoreSettings(context: Context, raw: JSONObject): JSONObject {
        val normalized = effectiveCoreSettings(JSONObject().put("coreSettings", raw))
        val stack = normalized.optString("tunStack", "gvisor").trim().lowercase()
        if (stack !in setOf("mixed", "system", "gvisor")) throw MobileFailure("Стек TUN должен быть mixed, system или gvisor")
        val mtu = normalized.optInt("tunMtu", 1400)
        if (mtu !in 1280..1500) throw MobileFailure("MTU TUN должен быть от 1280 до 1500")
        val sniffMs = normalized.optInt("sniffTimeoutMs", 150)
        if (sniffMs !in 50..1000) throw MobileFailure("Таймаут sniff должен быть от 50 до 1000 мс")
        val keepAlive = normalized.optInt("tcpKeepAliveSec", 20)
        if (keepAlive !in 5..120) throw MobileFailure("TCP keep-alive должен быть от 5 до 120 с")
        val keepAliveInt = normalized.optInt("tcpKeepAliveIntervalSec", 10)
        if (keepAliveInt !in 5..60) throw MobileFailure("Интервал TCP keep-alive должен быть от 5 до 60 с")
        val connectTimeout = normalized.optInt("connectTimeoutSec", 5)
        if (connectTimeout !in 2..30) throw MobileFailure("Таймаут подключения должен быть от 2 до 30 с")
        val dnsStrategy = normalized.optString("dnsStrategy", "ipv4_only").trim().lowercase()
        if (dnsStrategy !in setOf("ipv4_only", "prefer_ipv4", "prefer_ipv6", "auto")) throw MobileFailure("Недопустимая стратегия DNS")
        val bootstrap = normalized.str("bootstrapDns", "8.8.8.8").trim()
        val ipOk = InetAddresses.isNumericAddress(bootstrap)
        if (bootstrap.isEmpty() || !ipOk) throw MobileFailure("Bootstrap DNS должен быть корректным IP-адресом")
        val dnsPreset = normalized.str("proxyDnsPreset", "cloudflare").trim().lowercase()
        if (dnsPreset !in setOf("cloudflare", "quad9", "google")) throw MobileFailure("Пресет DNS должен быть cloudflare, quad9 или google")
        val cacheCap = normalized.optInt("dnsCacheCapacity", 4096)
        if (cacheCap !in 512..16384) throw MobileFailure("Размер DNS-кэша должен быть от 512 до 16384")
        val logLevel = normalized.str("logLevel", "info").trim().lowercase()
        if (logLevel !in setOf("error", "warn", "info", "debug")) throw MobileFailure("Уровень логов должен быть error, warn, info или debug")
        val probeInterval = normalized.optInt("probeIntervalSec", 20)
        if (probeInterval !in 5..120) throw MobileFailure("Интервал проверки узлов должен быть от 5 до 120 с")
        val probeTimeout = normalized.optInt("probeTimeoutMs", 4500)
        if (probeTimeout !in 1000..15000) throw MobileFailure("Таймаут пробы должен быть от 1000 до 15000 мс")
        val threshold = normalized.optInt("probeFailuresThreshold", 3)
        if (threshold !in 1..10) throw MobileFailure("Порог отказов должен быть от 1 до 10")
        val syncSec = normalized.optInt("syncIntervalSec", 10)
        if (syncSec !in 5..300) throw MobileFailure("Интервал синхронизации должен быть от 5 до 300 с")
        val probeUrl = normalized.str("probeUrl", "").trim()
        if (probeUrl.isNotEmpty()) {
            val uri = try { URI(probeUrl) } catch (_: Exception) { null }
            if (uri == null || uri.host == null || (uri.scheme != "https" && !(debug(context) && uri.scheme == "http" && uri.host == "127.0.0.1"))) {
                throw MobileFailure("URL проверки должен начинаться с https://")
            }
        }
        return normalized
            .put("tunStack", stack)
            .put("dnsStrategy", dnsStrategy)
            .put("bootstrapDns", bootstrap)
            .put("proxyDnsPreset", dnsPreset)
            .put("logLevel", logLevel)
            .put("probeUrl", probeUrl)
    }

    private fun localSettings(current: JSONObject): JSONObject = JSONObject()
        .put("local", current.optJSONArray("local") ?: JSONArray())
        .put("localGroups", current.optJSONArray("localGroups") ?: JSONArray())
        .put("excludedApps", exclusions(current))
        .put("autoStart", current.optBoolean("autoStart", false))
        .apply {
            if (current.has("customProxy")) put("customProxy", current.getJSONObject("customProxy"))
            if (current.has("configMode")) put("configMode", current.getString("configMode"))
            if (current.has("autoBaseRoute")) put("autoBaseRoute", current.getString("autoBaseRoute"))
            if (current.has("coreSettings")) put("coreSettings", current.getJSONObject("coreSettings"))
        }

    fun isReady(current: JSONObject): Boolean {
        val mode = current.optString("configMode", "subscription")
        return if (mode == "custom") current.optJSONObject("customProxy") != null
        else current.optJSONObject("remote") != null
    }

    fun requireLinked(context: Context) {
        if (state(context).optJSONObject("remote") == null) throw MobileFailure("Сначала подключите устройство")
    }

    fun requireReady(context: Context) {
        if (!isReady(state(context))) throw MobileFailure("Сначала настройте подключение")
    }

    fun debug(context: Context) = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

    fun randomToken(): String = ByteArray(32).also { SecureRandom().nextBytes(it) }.let {
        Base64.encodeToString(it, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
    }

    fun port(): Int = ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }

    fun hasRemote(context: Context): Boolean = try {
        isReady(state(context))
    } catch (_: Exception) { false }

    fun isVpnRunning(): Boolean = engine?.connected == true

    fun isAlwaysOnVpn(): Boolean = engine?.isAlwaysOn == true

    fun currentProfile(context: Context): String = try {
        state(context).optString("profile", "AUTO")
    } catch (_: Exception) { "AUTO" }

    fun currentModeLabel(context: Context): String = when (currentProfile(context)) {
        "DIRECT_INTERNET" -> "Авто"
        "AUTO" -> "Весь трафик"
        else -> "Свой профиль"
    }

    fun status(context: Context): JSONObject {
        val current = state(context)
        val remote = current.optJSONObject("remote")
        val profile = current.optString("profile", "AUTO")
        val custom = current.optString("custom", "PROXY")
        val enabled = engine?.connected == true
        val savedMode = current.optString("routingMode", "")
        val routingMode = when {
            !enabled -> "off"
            savedMode == "auto" || savedMode == "all" -> savedMode
            profile == "DIRECT_INTERNET" || (profile == "CUSTOM" && custom == "LOCAL_DIRECT") -> "auto"
            else -> "all"
        }
        val configMode = if (current.optString("configMode", "subscription") == "custom") "custom" else "subscription"
        val customProxyRaw = current.optJSONObject("customProxy")
        val customProxySafe = customProxyRaw?.let { cp ->
            JSONObject()
                .put("protocol", cp.optString("protocol", "HTTP"))
                .put("host", cp.optString("host", ""))
                .put("port", cp.optInt("port", 8080))
                .put("username", cp.optString("username", ""))
                .put("hasPassword", cp.optString("password", "").isNotEmpty())
                .put("tls", cp.optBoolean("tls", false))
                .put("serverName", cp.optString("serverName", ""))
        } ?: JSONObject.NULL
        return JSONObject()
            .put("platform", "android")
            .put("linked", current.has("key"))
            .put("online", online)
            .put("enabled", enabled)
            .put("autoStart", current.optBoolean("autoStart", false))
            .put("alwaysOn", engine?.isAlwaysOn ?: JSONObject.NULL)
            .put("lockdown", engine?.isLockdownEnabled ?: JSONObject.NULL)
            .put("excludedApps", exclusions(current))
            .put("exclusionsAllowed", exclusionsAllowed(current))
            .put("configMode", configMode)
            .put("customProxy", customProxySafe)
            .put("canEditGlobal", remote?.optBoolean("canEditGlobal", false) ?: false)
            .put("routingMode", routingMode)
            .put("autoBaseRoute", when (current.optString("autoBaseRoute", "direct")) {
                "auto" -> "auto"
                "proxy" -> "proxy"
                else -> "direct"
            })
            .put("coreSettings", effectiveCoreSettings(current))
            .put("profile", profile)
            .put("custom", custom)
            .put("revision", remote?.optLong("revision") ?: JSONObject.NULL)
            .put("ack", current.optLong("ack"))
            .put("proxyPort", 0)
            .put("error", message ?: JSONObject.NULL)
            .put("rules", current.optJSONArray("local") ?: JSONArray())
            .put("localGroups", current.optJSONArray("localGroups") ?: JSONArray())
            .put("remoteRules", remote?.optJSONArray("rules") ?: JSONArray())
            .put("remoteGroups", remote?.optJSONArray("groups") ?: JSONArray())
            .put("pending", JSONArray())
            .put("route", engine?.routeStatus() ?: JSONObject()
                .put("selected", JSONObject.NULL).put("fallback", false)
                .put("serverDirectAvailable", false).put("candidates", JSONArray()))
    }

    fun command(context: Context, command: String, args: JSONObject): JSONObject {
        val current = state(context)
        when (command) {
            "status" -> {}
            "connect" -> connect(context, args.getString("link"), current)
            "enable" -> {
                if (args.optBoolean("enabled")) {
                    requireReady(context)
                    if (current.optString("routingMode", "off") == "off") {
                        applyQuickMode(context, "auto")
                    }
                } else {
                    requireManualVpn()
                    applyQuickMode(context, "off")
                }
            }
            "disconnect" -> {
                requireManualVpn()
                stop(context)
                persist(context, localSettings(current))
                online = false
                message = null
            }
            "sync" -> sync(context, manual = true)
            "probe" -> engine?.triggerProbeNow()
            "vpn-exclusion" -> {
                requireReady(context)
                val name = args.getString("package").trim()
                val excluded = args.getBoolean("excluded")
                if (!packageName.matches(name) || name.length > 255) throw MobileFailure("Недопустимое имя пакета")
                val previous = exclusions(current)
                val saved = (0 until previous.length()).map(previous::getString)
                if (excluded && name !in saved) {
                    if (!exclusionsAllowed(current)) throw MobileFailure("Обязательные правила запрещают исключения")
                    if (!AndroidApps.canExclude(context, name)) throw MobileFailure("Нужен установленный пакет с отдельным UID")
                }
                val next = if (excluded) (saved + name).distinct() else saved.filterNot { it == name }
                if (next != saved) apply(context, JSONObject(current.toString()).put("excludedApps", JSONArray(next)))
            }
            "profile" -> {
                requireReady(context)
                val profile = args.getString("profile")
                val custom = if (profile == "CUSTOM") args.getString("action") else current.optString("custom", "PROXY")
                if (profile !in profiles || custom !in actions || custom == "AUTO" || custom == "INHERIT")
                    throw MobileFailure("Проверьте профиль подключения")
                apply(context, JSONObject(current.toString()).put("profile", profile).put("custom", custom))
            }
            "set-config-mode" -> {
                val mode = args.optString("mode")
                if (mode != "subscription" && mode != "custom") throw MobileFailure("Неверный источник подключения")
                val next = JSONObject(current.toString()).put("configMode", mode)
                if (isReady(next)) apply(context, next) else persist(context, next)
            }
            "save-custom-proxy" -> {
                val proto = args.optString("protocol", "HTTP").trim().uppercase()
                if (proto !in setOf("HTTP", "SOCKS5", "VLESS")) throw MobileFailure("Неверный протокол прокси")
                val host = args.optString("host", "").trim()
                val port = args.optInt("port", 0)
                if (host.isEmpty() || port !in 1..65535) throw MobileFailure("Укажите адрес и порт прокси")
                val username = args.str("username", "").trim()
                val keepPassword = args.optBoolean("keepPassword", false)
                val prevPass = current.optJSONObject("customProxy")?.str("password", "") ?: ""
                val inputPass = args.str("password", "")
                val password = if (inputPass.isNotEmpty() || !keepPassword) inputPass else prevPass
                if (proto == "VLESS" && username.isEmpty()) throw MobileFailure("Для VLESS укажите UUID в поле логина")
                if (proto != "VLESS" && password.isNotEmpty() && username.isEmpty()) throw MobileFailure("Укажите логин для пароля прокси")
                val cp = JSONObject()
                    .put("protocol", proto)
                    .put("host", host)
                    .put("port", port)
                    .put("username", username)
                    .put("password", password)
                    .put("tls", args.optBoolean("tls", proto == "VLESS"))
                    .put("serverName", args.str("serverName", "").trim())
                val next = JSONObject(current.toString()).put("customProxy", cp).put("configMode", "custom")
                apply(context, next)
            }
            "select-proxy" -> {
                val tag = args.optString("tag").trim()
                if (tag.isEmpty()) throw MobileFailure("Укажите выходной узел")
                engine?.selectCandidate(tag) ?: throw MobileFailure("VPN не запущен")
            }
            "save-core-settings" -> {
                val validated = validateCoreSettings(context, args)
                val next = JSONObject(current.toString()).put("coreSettings", validated)
                if (isReady(next)) apply(context, next) else persist(context, next)
            }
            "save-local-group" -> {
                val name = args.optString("name", "").trim()
                val action = args.optString("action", "PROXY")
                if (name.isEmpty() || name.length > 100 || action !in actions) throw MobileFailure("Проверьте название и маршрут ресурса")
                val groupId = args.str("id", "").trim().ifEmpty { randomToken() }
                val group = JSONObject(args.toString()).put("id", groupId).put("name", name).put("locked", false)
                val old = current.optJSONArray("localGroups") ?: JSONArray()
                val next = JSONArray()
                next.put(group)
                for (i in 0 until old.length()) {
                    val item = old.getJSONObject(i)
                    if (item.optString("id") != groupId && !item.optString("name").equals(name, ignoreCase = true)) {
                        next.put(item)
                    }
                }
                val updated = JSONObject(current.toString()).put("localGroups", next)
                if (isReady(updated)) apply(context, updated) else persist(context, updated)
            }
            "delete-local-group" -> {
                val id = args.optString("id", "").trim()
                val old = current.optJSONArray("localGroups") ?: JSONArray()
                val next = JSONArray()
                for (i in 0 until old.length()) {
                    val item = old.getJSONObject(i)
                    if (item.optString("id") != id) next.put(item)
                }
                val updated = JSONObject(current.toString()).put("localGroups", next)
                if (isReady(updated)) apply(context, updated) else persist(context, updated)
            }
            "save-shared-group" -> {
                requireLinked(context)
                val result = request(current, "/shared-groups", "PUT", args)
                if (result.code == 403) throw MobileFailure("Нет прав на изменение общих ресурсов")
                if (result.code == 409) throw MobileFailure("Конфликт версии ресурса. Обновите настройки")
                if (result.code !in 200..299) throw MobileFailure("Сервер отклонил сохранение общего ресурса")
                sync(context)
            }
            "delete-shared-group" -> {
                requireLinked(context)
                val id = args.getString("id").trim()
                val result = request(current, "/shared-groups/$id", "DELETE")
                if (result.code == 403) throw MobileFailure("Нет прав на изменение общих ресурсов")
                if (result.code !in 200..299 && result.code != 404) throw MobileFailure("Сервер отклонил удаление общего ресурса")
                sync(context)
            }
            "local-rule", "personal-rule" -> {
                if (command == "personal-rule") requireLinked(context) else requireReady(context)
                val kind = args.getString("kind")
                val pattern = args.getString("pattern").trim()
                val destination = when (kind) {
                    "package" -> pattern.takeIf { it.length <= 255 && packageName.matches(it) }
                    "domain", "suffix" -> pattern.lowercase().trimEnd('.').takeIf { it.isNotEmpty() && it.length <= 253 }
                    "ip_cidr" -> pattern.takeIf { it.isNotEmpty() && it.length <= 64 }
                    else -> null
                } ?: throw MobileFailure("Недопустимое значение правила")
                val action = args.getString("action")
                if (action !in actions) throw MobileFailure("Недопустимый маршрут")
                val enabled = args.optBoolean("enabled", true)
                val rule = JSONObject().put("kind", kind).put("pattern", destination)
                    .put("action", action).put("enabled", enabled)
                if (command == "personal-rule") {
                    rule.put("revision", args.optLong("revision"))
                    val result = request(current, "/personal-rules", "PUT", rule)
                    if (result.code == 409) throw MobileFailure("Правило изменилось. Синхронизируйте настройки")
                    if (result.code !in 200..299) throw MobileFailure("Сервер отклонил правило")
                    sync(context)
                } else {
                    val old = current.optJSONArray("local") ?: JSONArray()
                    val next = JSONArray()
                    for (index in 0 until old.length()) {
                        val entry = old.getJSONObject(index)
                        if (entry.optString("pattern") != destination || entry.optString("kind") != kind) next.put(entry)
                    }
                    if (action != "INHERIT") next.put(rule)
                    apply(context, JSONObject(current.toString()).put("local", next))
                }
            }
            "delete-personal-rule" -> {
                requireLinked(context)
                val id = args.getString("id").trim()
                if (id.isEmpty()) throw MobileFailure("Укажите идентификатор правила")
                val result = request(current, "/personal-rules/$id", "DELETE")
                if (result.code !in 200..299 && result.code != 404) throw MobileFailure("Сервер отклонил удаление правила")
                sync(context)
            }
            "quick-mode" -> applyQuickMode(context, args)
            "android-autostart" -> {
                val enabled = args.getBoolean("autoStart")
                persist(context, JSONObject(current.toString()).put("autoStart", enabled))
            }
            "recent-domains" -> {
                engine?.pollConnections()
                return JSONObject().put("domains", engine?.recentDomainsJson() ?: JSONArray())
            }
            "clear-recent-domains" -> {
                engine?.clearRecentDomains()
                return JSONObject().put("domains", JSONArray())
            }
            "bulk-domain-rules" -> {
                requireLinked(context)
                val domains = args.getJSONArray("domains")
                val scope = args.optString("scope", "LOCAL")
                val kind = args.optString("kind", "domain")
                val action = args.optString("action", "PROXY")
                if (kind !in setOf("domain", "suffix") || action !in actions || domains.length() == 0)
                    throw MobileFailure("Выберите домены и корректный маршрут")
                val cleaned = (0 until domains.length()).map { domains.getString(it).trim().lowercase().trimEnd('.') }
                    .filter { it.isNotEmpty() && it.length <= 253 }.distinct()
                if (cleaned.isEmpty()) throw MobileFailure("Нет корректных доменов")
                if (scope == "PERSONAL") {
                    val remoteRules = current.optJSONObject("remote")?.optJSONArray("rules") ?: JSONArray()
                    for (dom in cleaned) {
                        var rev = 0L
                        for (i in 0 until remoteRules.length()) {
                            val r = remoteRules.getJSONObject(i)
                            if (r.optString("userId").isNotEmpty() && r.optString("kind") == kind && r.optString("pattern") == dom) {
                                rev = r.optLong("revision")
                                break
                            }
                        }
                        val rule = JSONObject().put("kind", kind).put("pattern", dom)
                            .put("action", action).put("enabled", true).put("revision", rev)
                        val result = request(current, "/personal-rules", "PUT", rule)
                        if (result.code == 409) throw MobileFailure("Конфликт правила для $dom. Синхронизируйте настройки")
                        if (result.code !in 200..299) throw MobileFailure("Сервер отклонил правило для $dom")
                    }
                    sync(context)
                } else {
                    val old = current.optJSONArray("local") ?: JSONArray()
                    val next = JSONArray()
                    val replacing = cleaned.toSet()
                    for (i in 0 until old.length()) {
                        val entry = old.getJSONObject(i)
                        if (entry.optString("kind") != kind || entry.optString("pattern") !in replacing) next.put(entry)
                    }
                    if (action != "INHERIT") {
                        for (dom in cleaned) {
                            next.put(JSONObject().put("kind", kind).put("pattern", dom).put("action", action).put("enabled", true))
                        }
                    }
                    apply(context, JSONObject(current.toString()).put("local", next))
                }
            }
            else -> throw MobileFailure("Команда недоступна на Android")
        }
        return status(context)
    }

    private fun connect(context: Context, link: String, current: JSONObject) {
        if (current.has("key")) throw MobileFailure("Устройство уже подключено")
        val parsed = JSONObject(NativePlan.parseLink(link, debug(context)))
        if (parsed.has("error")) throw MobileFailure(parsed.getString("error"))
        val pending = JSONObject(current.toString())
            .put("origin", parsed.getString("origin"))
            .put("key", randomToken())
        val result = try {
            request(
                pending,
                "/connect",
                "POST",
                JSONObject()
                    .put("token", parsed.getString("token"))
                    .put("deviceKey", pending.getString("key"))
                    .put("transport", "agent")
            )
        } catch (_: IOException) {
            null
        }
        if (result == null || result.code >= 500) {
            val confirmed = try {
                request(pending, "/config?platform=android", "GET").code == 200
            } catch (_: IOException) {
                false
            }
            if (!confirmed) throw MobileFailure("Сервер подключения недоступен")
        } else if (result.code != 201) {
            throw MobileFailure("Ссылка недействительна, просрочена или использована")
        }
        persist(context, pending.put("configMode", "subscription"))
        sync(context)
    }

    private fun sync(context: Context, manual: Boolean = false) {
        val current = state(context)
        if (!current.has("key")) return
        val remote = current.optJSONObject("remote")
        val tag = current.str("etag").takeIf { it.isNotEmpty() }
        try {
            val (code, body, nextTag) = request(current, "/config?platform=android", "GET", etag = tag,
                version = AndroidUpdates.installedVersion(context))
            online = code == 200 || code == 304
            if (code == 401) {
                dropConnection(context)
                persist(context, localSettings(current))
                online = false
                message = "Сервер отозвал доступ устройства"
                return
            }
            if (code == 200) {
                val next = JSONObject(body)
                if (remote != null && (next.getString("deviceId") != remote.getString("deviceId") ||
                        next.getLong("revision") < remote.getLong("revision")))
                    throw MobileFailure("Сервер вернул устаревшие настройки")
                apply(context, JSONObject(current.toString()).put("remote", next).put("etag", nextTag))
            } else if (code != 304) throw MobileFailure("Сервер не выдал настройки")
            val saved = state(context)
            val revision = saved.getJSONObject("remote").getLong("revision")
            if (revision > saved.optLong("ack")) {
                val (ack, _) = request(saved, "/ack", "POST", JSONObject().put("revision", revision))
                if (ack == 204) persist(context, JSONObject(saved.toString()).put("ack", revision))
            }
            message = null
            syncInterval = effectiveCoreSettings(saved).optLong("syncIntervalSec", 10L).coerceIn(5L, 300L) * 1000L
        } catch (err: IOException) {
            Log.w("HomeProxyVpn", "sync IO error: ${err.message}")
            online = false
            // Stay silent when cached settings exist and this is a background poll:
            // the home server may be powered off for long periods.
            message = if (manual || remote == null) {
                "Сервер недоступен. Используются сохранённые настройки"
            } else {
                null
            }
            syncInterval = minOf(syncInterval * 2, 600_000L)
        } catch (error: Exception) {
            Log.w("HomeProxyVpn", "sync error: ${error.message}")
            message = if (error is MobileFailure) error.message else "Сервер вернул неверные настройки"
            syncInterval = minOf(syncInterval * 2, 600_000L)
        }
        nextSync = SystemClock.elapsedRealtime() + syncInterval
    }

    private fun isLocalOrPrivateHost(origin: String): Boolean {
        val uri = try { URI(origin) } catch (_: Exception) { return false }
        val raw = uri.host ?: return false
        val host = raw.trimStart('[').trimEnd(']').lowercase()
        if (host == "localhost" || host.endsWith(".local")) return true
        if (!InetAddresses.isNumericAddress(host)) return false
        val ip = try { InetAddresses.parseNumericAddress(host) } catch (_: Exception) { return false }
        if (ip.isLoopbackAddress || ip.isSiteLocalAddress || ip.isLinkLocalAddress) return true
        if (ip is Inet6Address) {
            val b = ip.address
            val firstWord = ((b[0].toInt() and 0xff) shl 8) or (b[1].toInt() and 0xff)
            return (firstWord and 0xfe00) == 0xfc00 || (firstWord and 0xffc0) == 0xfe80
        }
        return false
    }

    private fun executeCall(client: OkHttpClient, req: Request): Reply {
        client.newCall(req).execute().use { response ->
            val output = ByteArrayOutputStream()
            response.body?.byteStream()?.use { stream ->
                val buffer = ByteArray(8192)
                while (true) {
                    val n = stream.read(buffer)
                    if (n < 0) break
                    if (output.size() + n > 1024 * 1024) throw MobileFailure("Настройки слишком большие")
                    output.write(buffer, 0, n)
                }
            }
            return Reply(response.code, output.toString("UTF-8"), response.header("ETag"))
        }
    }

    private fun request(account: JSONObject, path: String, method: String, body: JSONObject? = null,
                        etag: String? = null, version: String? = null): Reply {
        val origin = account.getString("origin")
        val builder = Request.Builder().url(origin + "/api/v1" + path)
        if (path != "/connect") builder.header("Authorization", "Bearer " + account.getString("key"))
        if (etag != null) builder.header("If-None-Match", etag)
        if (!version.isNullOrEmpty()) builder.header("X-HomeProxy-Version", version)
        builder.method(method, body?.toString()?.toRequestBody(jsonType))
        val req = builder.build()
        return try {
            executeCall(http, req)
        } catch (sslErr: SSLException) {
            if (origin.startsWith("https://", ignoreCase = true) && isLocalOrPrivateHost(origin)) {
                executeCall(httpLocalTls, req)
            } else {
                throw sslErr
            }
        }
    }

    fun plan(context: Context, state: JSONObject, probePort: Int, controlPort: Int, secret: String): JSONObject {
        val argument = JSONObject()
            .put("local", state.optJSONArray("local") ?: JSONArray())
            .put("localGroups", state.optJSONArray("localGroups") ?: JSONArray())
            .put("configMode", state.optString("configMode", "subscription"))
            .put("excludedApps", exclusions(state))
            .put("profile", state.optString("profile", "AUTO"))
            .put("custom", state.optString("custom", "PROXY"))
            .put("probePort", probePort).put("controlPort", controlPort).put("secret", secret)
            .put("debugLoopback", debug(context))
            .put("coreSettings", effectiveCoreSettings(state))
        state.optJSONObject("remote")?.let { argument.put("remote", it) }
        state.optJSONObject("customProxy")?.let { argument.put("customProxy", it) }
        val result = JSONObject(NativePlan.render(argument.toString()))
        if (result.has("error")) throw MobileFailure(result.getString("error"))
        return result
    }

    private fun apply(context: Context, next: JSONObject) {
        val previous = state(context)
        plan(context, next, 20_010, 20_011, randomToken())
        val service = engine
        try {
            service?.apply(next)
            persist(context, next)
        } catch (_: Exception) {
            if (service != null) {
                if (isReady(previous)) {
                    try { service.apply(previous) } catch (_: Exception) { dropConnection(context) }
                } else dropConnection(context)
            }
            throw MobileFailure("Не удалось применить настройки VPN")
        }
    }

    fun started(service: HomeProxyVpnService) {
        engine = service
        establish(service)
    }

    private fun establish(service: HomeProxyVpnService) {
        try {
            val current = state(service)
            if (!service.isAlwaysOn && current.optString("routingMode", "auto") == "off") {
                stop(service)
                return
            }
            if (!isReady(current)) {
                if (!service.isAlwaysOn) stop(service)
                return
            }
            service.apply(current)
            message = null
        } catch (_: Exception) {
            dropConnection(service)
            message = "Не удалось запустить VPN"
        } finally {
            notifyStartWaiters()
        }
    }

    fun tick(service: HomeProxyVpnService) {
        if (engine !== service) return
        if (service.connected) {
            try { service.maybeProbe() } catch (_: Exception) { message = "Проверка маршрута VPN не удалась" }
            try { service.pollConnections() } catch (_: Exception) { }
        } else if (service.isAlwaysOn) {
            establish(service)
        } else {
            stop(service)
        }
        if (engine === service && state?.has("key") == true && SystemClock.elapsedRealtime() >= nextSync) sync(service)
    }

    fun stopped(service: HomeProxyVpnService) {
        if (engine === service) engine = null
        service.close()
        notifyStartWaiters()
    }

    private fun stop(context: Context) {
        val service = engine
        engine = null
        service?.close()
        context.stopService(Intent(context, HomeProxyVpnService::class.java))
        notifyStartWaiters()
    }

    private fun dropConnection(context: Context) {
        val service = engine
        if (service?.isAlwaysOn == true) service.close() else stop(context)
    }

    private fun requireManualVpn() {
        if (engine?.isAlwaysOn == true) throw MobileFailure("Выключите Always-on VPN в настройках Android")
    }

    private val builtinProbeUrls = listOf(
        "https://www.gstatic.com/generate_204",
        "https://cp.cloudflare.com/generate_204",
        "https://detectportal.firefox.com/canonical.txt",
    )

    private fun probeTargets(primary: String): List<String> {
        val trimmed = primary.trim()
        if (trimmed.isEmpty()) return builtinProbeUrls
        val isLoopback = try {
            val host = URI(trimmed).host
            host == "127.0.0.1" || host == "localhost" || host == "::1"
        } catch (_: Exception) {
            false
        }
        if (isLoopback) return listOf(trimmed)
        return listOf(trimmed) + builtinProbeUrls.filter { it != trimmed }
    }

    internal data class ProbeOutcome(val ok: Boolean, val latencyMs: Long, val error: String?)

    private fun classifyProbeError(err: Throwable): String {
        val msg = (err.message ?: "").lowercase()
        return when {
            err is java.net.SocketTimeoutException || err is java.io.InterruptedIOException ||
                "timeout" in msg || "timed out" in msg -> "TCP timeout"
            err is java.net.UnknownHostException -> "DNS fail"
            err is SSLException || err is java.io.EOFException ||
                "tls" in msg || "ssl" in msg || "handshake" in msg ||
                "eof" in msg || "reset" in msg -> "TLS handshake / EOF"
            err is java.net.ConnectException || "connect" in msg || "tunnel" in msg || "proxy" in msg -> "CONNECT fail"
            else -> "request error"
        }
    }

    private fun runSingleProbeDetailed(probe: OkHttpClient, target: String): Pair<Boolean, String?> = try {
        val headReq = Request.Builder().url(target).header("Connection", "close").head().build()
        val headCode = probe.newCall(headReq).execute().use { resp ->
            if (resp.isSuccessful || resp.isRedirect) return true to null
            resp.code
        }
        if (headCode == 400 || headCode == 403 || headCode == 405 || headCode == 501) {
            val getReq = Request.Builder().url(target).header("Connection", "close").get().build()
            val getCode = probe.newCall(getReq).execute().use { resp ->
                if (resp.isSuccessful || resp.isRedirect) return true to null
                resp.code
            }
            false to when (getCode) {
                407 -> "Auth fail (407)"
                502, 503 -> "Proxy error ($getCode)"
                else -> "HTTP $getCode"
            }
        } else {
            false to when (headCode) {
                407 -> "Auth fail (407)"
                502, 503 -> "Proxy error ($headCode)"
                else -> "HTTP $headCode"
            }
        }
    } catch (err: Exception) {
        false to classifyProbeError(err)
    }

    fun testRouteDetailed(url: String, port: Int, name: String, secret: String, timeoutMs: Long = 4500L): ProbeOutcome {
        return try {
            val targets = probeTargets(url)
            val perAttemptMs = timeoutMs.coerceIn(2000L, 10_000L)
            val probe = probeHttp.newBuilder()
                .connectTimeout(perAttemptMs, TimeUnit.MILLISECONDS)
                .readTimeout(perAttemptMs, TimeUnit.MILLISECONDS)
                .callTimeout(perAttemptMs, TimeUnit.MILLISECONDS)
                .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port)))
                .proxyAuthenticator { _, response ->
                    if (response.request.header("Proxy-Authorization") != null) null
                    else response.request.newBuilder().header("Proxy-Authorization", Credentials.basic(name, secret)).build()
                }.build()
            var lastError: String? = "request error"
            var lastMs = 0L
            for (target in targets) {
                val started = System.nanoTime()
                val (ok, err) = runSingleProbeDetailed(probe, target)
                val ms = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                lastMs = ms
                if (ok) return ProbeOutcome(true, ms, null)
                lastError = err
            }
            ProbeOutcome(false, lastMs, lastError)
        } catch (err: Exception) {
            ProbeOutcome(false, 0L, classifyProbeError(err))
        }
    }

    fun testRoute(url: String, port: Int, name: String, secret: String, timeoutMs: Long = 4500L): Boolean =
        testRouteDetailed(url, port, name, secret, timeoutMs).ok

    fun applyQuickMode(context: Context, mode: String) {
        applyQuickMode(context, JSONObject().put("mode", mode))
    }

    fun applyQuickMode(context: Context, args: JSONObject) {
        val current = state(context)
        val next = JSONObject(current.toString())
        val baseRoute = args.optString("baseRoute", "")
        if (baseRoute == "auto" || baseRoute == "direct" || baseRoute == "proxy") {
            next.put("autoBaseRoute", baseRoute)
        }
        val effectiveBase = next.optString("autoBaseRoute", "direct")
        when (args.optString("mode")) {
            "off" -> {
                requireManualVpn()
                next.put("routingMode", "off")
                persist(context, next)
                stop(context)
            }
            "rules", "auto" -> {
                requireReady(context)
                next.put("routingMode", "auto")
                next.put("profile", if (effectiveBase == "proxy") "AUTO" else "DIRECT_INTERNET")
                if (engine != null) apply(context, next) else persist(context, next)
            }
            "all" -> {
                requireReady(context)
                next.put("routingMode", "all")
                next.put("profile", "AUTO")
                if (engine != null) apply(context, next) else persist(context, next)
            }
            else -> throw MobileFailure("Неверный быстрый режим")
        }
        engine?.showNotification()
        HomeProxyTileService.requestUpdate(context)
    }

    fun applyQuickModeSafe(context: Context, mode: String) {
        try {
            applyQuickMode(context, mode)
        } catch (_: Exception) {
        }
    }

    fun fetchConnections(port: Int, secret: String): JSONArray = try {
        localHttp.newCall(
            Request.Builder().url("http://127.0.0.1:$port/connections")
                .header("Authorization", "Bearer $secret").build()
        ).execute().use { response ->
            if (!response.isSuccessful) JSONArray()
            else JSONObject(response.body?.string() ?: "{}").optJSONArray("connections") ?: JSONArray()
        }
    } catch (_: Exception) { JSONArray() }

    fun closeConnections(port: Int, secret: String) {
        try {
            localHttp.newCall(
                Request.Builder().url("http://127.0.0.1:$port/connections")
                    .header("Authorization", "Bearer $secret")
                    .delete().build()
            ).execute().use { }
        } catch (_: Exception) { }
    }

    fun select(port: Int, name: String, secret: String) {
        localHttp.newCall(Request.Builder().url("http://127.0.0.1:$port/proxies/selected-proxy")
            .header("Authorization", "Bearer $secret")
            .put(JSONObject().put("name", name).toString().toRequestBody(jsonType)).build()).execute().use {
            if (!it.isSuccessful) throw MobileFailure("Не удалось переключить маршрут")
        }
    }
}
