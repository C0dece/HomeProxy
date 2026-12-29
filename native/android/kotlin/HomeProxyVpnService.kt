package app.homeproxy.agent

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.util.Log
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.SystemProxyStatus
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class HomeProxyVpnService : VpnService(), CommandServerHandler {
    companion object {
        const val ACTION_MODE_OFF = "app.homeproxy.agent.MODE_OFF"
        const val ACTION_MODE_RULES = "app.homeproxy.agent.MODE_RULES"
        const val ACTION_MODE_ALL = "app.homeproxy.agent.MODE_ALL"
        private const val MAX_RECENT_DOMAINS = 120
        private val ipLike = Regex("^[0-9.:\\[\\]]+$")
    }

    private data class RecentDomain(
        val domain: String,
        var rule: String,
        var chain: String,
        var lastSeen: Long,
        var count: Int
    )

    private val platform by lazy {
        VpnPlatform(this) { hasNet, switched ->
            if (hasNet && connected) {
                if (switched && !probeCoordinator.isShutdown) {
                    probeCoordinator.execute {
                        MobileRuntime.closeConnections(controlPort, secret)
                    }
                }
                triggerProbeNow()
            }
        }
    }
    private var core: CommandServer? = null
    private var ticker: ScheduledFuture<*>? = null
    private var started = false
    private val secret = MobileRuntime.randomToken()
    private val probePort = MobileRuntime.port()
    private val controlPort = generateSequence { MobileRuntime.port() }.first { it != probePort }
    @Volatile private var probeUrl = ""
    private var candidates = JSONArray()
    private var hasServerDirect = false
    @Volatile private var lastOutboundsJson: String? = null
    @Volatile private var lastConfigJson: String? = null
    @Volatile private var selected: String? = null
    @Volatile private var manualSelected: String? = null
    @Volatile private var serverDirect = false
    @Volatile private var probeIntervalMs = 20_000L
    @Volatile private var probeTimeoutMs = 4_500L
    @Volatile private var probeThreshold = 3
    @Volatile private var lastProbeAt = 0L
    private val probing = AtomicBoolean(false)
    private val health = ConcurrentHashMap<String, Int>()
    private val failures = ConcurrentHashMap<String, Int>()
    private val latencies = ConcurrentHashMap<String, Long>()
    private val probeErrors = ConcurrentHashMap<String, String>()
    private val recentDomains = LinkedHashMap<String, RecentDomain>()
    private val probeCoordinator = Executors.newSingleThreadExecutor()
    private val probes = Executors.newCachedThreadPool()
    @Volatile internal var connected = false
        private set

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null && !isAlwaysOn && !MobileRuntime.shouldAutoResume(this)) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val action = intent?.action
        if (action == ACTION_MODE_OFF && !isAlwaysOn) {
            MobileRuntime.nextGeneration()
            MobileRuntime.worker.execute {
                try {
                    MobileRuntime.applyQuickMode(this, "off")
                } catch (_: Exception) {
                }
            }
            return START_NOT_STICKY
        }
        showNotification()
        if (!started) {
            started = true
            MobileRuntime.worker.execute {
                if (action == ACTION_MODE_RULES) MobileRuntime.applyQuickModeSafe(this, "rules")
                else if (action == ACTION_MODE_ALL) MobileRuntime.applyQuickModeSafe(this, "all")
                MobileRuntime.started(this)
            }
            ticker = MobileRuntime.worker.scheduleWithFixedDelay({ MobileRuntime.tick(this) }, 5, 5, TimeUnit.SECONDS)
        } else if (action == ACTION_MODE_RULES) {
            MobileRuntime.nextGeneration()
            MobileRuntime.worker.execute { MobileRuntime.applyQuickModeSafe(this, "rules") }
        } else if (action == ACTION_MODE_ALL) {
            MobileRuntime.nextGeneration()
            MobileRuntime.worker.execute { MobileRuntime.applyQuickModeSafe(this, "all") }
        }
        return if (isAlwaysOn || MobileRuntime.shouldAutoResume(this)) START_STICKY else START_NOT_STICKY
    }

    private fun actionIntent(action: String, requestCode: Int, title: String): Notification.Action {
        val intent = Intent(this, HomeProxyVpnService::class.java).setAction(action)
        val pending = PendingIntent.getForegroundService(
            this,
            requestCode,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Action.Builder(null, title, pending).build()
    }

    internal fun showNotification() {
        val notifications = getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(
            NotificationChannel("homeproxy.vpn", "HomeProxy VPN", NotificationManager.IMPORTANCE_LOW)
        )
        val launch = packageManager.getLaunchIntentForPackage(packageName)
        val pending = launch?.let { PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE) }
        val mode = MobileRuntime.currentModeLabel(this)
        val statusText = when {
            !connected -> "Подготовка подключения"
            selected == null && candidates.length() > 0 -> "Ожидание узла"
            else -> "Туннель активен"
        }
        val builder = Notification.Builder(this, "homeproxy.vpn")
            .setSmallIcon(R.drawable.ic_stat_homeproxy)
            .setContentTitle("HomeProxy VPN · $mode")
            .setContentText(statusText)
            .setContentIntent(pending)
            .setOngoing(true)
            .addAction(actionIntent(ACTION_MODE_RULES, 411, "Авто"))
            .addAction(actionIntent(ACTION_MODE_ALL, 412, "Весь трафик"))
        if (!isAlwaysOn) {
            builder.addAction(actionIntent(ACTION_MODE_OFF, 413, "Выкл"))
        }
        startForeground(410, builder.build())
        HomeProxyTileService.requestUpdate(this)
    }

    internal fun apply(state: JSONObject) {
        val plan = MobileRuntime.plan(this, state, probePort, controlPort, secret)
        val configObj = plan.getJSONObject("config")
        val config = configObj.toString()
        Libbox.checkConfig(config)
        val prevCandidateTags = (0 until candidates.length()).map { candidates.getJSONObject(it).getString("tag") }
        val prevSelected = selected
        val prevHealthy = prevSelected != null && (health[prevSelected] ?: 0) > 0
        val outbounds = configObj.optJSONArray("outbounds") ?: JSONArray()
        val outboundsJson = outbounds.toString()
        val outboundsChanged = lastOutboundsJson != null && lastOutboundsJson != outboundsJson
        val configUnchanged = connected && core != null && lastConfigJson == config
        if (!configUnchanged) {
            val service = core ?: createCore()
            service.startOrReloadService(config, OverrideOptions())
            lastConfigJson = config
            lastOutboundsJson = outboundsJson
            if (outboundsChanged) {
                Log.i("HomeProxyVpn", "outbounds changed, closing connections")
                MobileRuntime.closeConnections(controlPort, secret)
            }
        }
        candidates = plan.getJSONArray("candidates")
        hasServerDirect = (0 until outbounds.length()).any { outbounds.getJSONObject(it).optString("tag") == "server-direct" }
        val coreSettings = MobileRuntime.effectiveCoreSettings(state)
        probeIntervalMs = coreSettings.optLong("probeIntervalSec", 20L).coerceIn(5L, 120L) * 1000L
        probeTimeoutMs = coreSettings.optLong("probeTimeoutMs", 4500L).coerceIn(1000L, 15_000L)
        probeThreshold = coreSettings.optInt("probeFailuresThreshold", 3).coerceIn(1, 10)
        val customProbe = coreSettings.str("probeUrl", "").trim()
        probeUrl = customProbe.ifEmpty {
            state.optJSONObject("remote")?.str("probeUrl")?.takeIf { it.isNotEmpty() }
                ?: "https://cp.cloudflare.com/generate_204"
        }
        val candidateTags = (0 until candidates.length()).map { candidates.getJSONObject(it).getString("tag") }
        val sameCandidates = candidateTags == prevCandidateTags
        val manual = manualSelected
        val initialTag = when {
            prevHealthy && !outboundsChanged && prevSelected in candidateTags -> prevSelected
            manual != null && manual in candidateTags -> manual
            else -> candidateTags.firstOrNull()
        }
        if (!sameCandidates || !prevHealthy || outboundsChanged) {
            health.clear()
            failures.clear()
            latencies.clear()
            probeErrors.clear()
            serverDirect = false
        }
        if (initialTag != null && (!configUnchanged || selected != initialTag)) {
            val delays = longArrayOf(150L, 250L, 400L, 600L)
            var applied = false
            for (attempt in 1..5) {
                try {
                    MobileRuntime.select(controlPort, initialTag, secret)
                    selected = initialTag
                    if ((health[initialTag] ?: 0) == 0) {
                        health[initialTag] = 1
                    }
                    applied = true
                    break
                } catch (err: Exception) {
                    Log.w("HomeProxyVpn", "select($initialTag) attempt $attempt failed: ${err.message}")
                    if (attempt <= delays.size) {
                        try { Thread.sleep(delays[attempt - 1]) } catch (_: InterruptedException) { break }
                    }
                }
            }
            if (!applied) {
                // Keep initialTag as pending target so probe recovers without stalling on null.
                selected = initialTag
            }
        } else if (initialTag == null) {
            selected = null
        }
        connected = true
        lastProbeAt = 0L
        showNotification()
        triggerProbeNow()
    }

    private fun createCore(): CommandServer {
        val home = File(noBackupFilesDir, "core").apply { mkdirs() }
        Libbox.setup(SetupOptions().apply {
            basePath = home.absolutePath
            workingPath = home.absolutePath
            tempPath = cacheDir.absolutePath
            logMaxLines = 32L
            fixAndroidStack = true
            commandServerSecret = secret
        })
        return Libbox.newCommandServer(this, platform.platform).also {
            core = it
            it.start()
        }
    }

    internal fun selectCandidate(tag: String) {
        val exists = (0 until candidates.length()).any { candidates.getJSONObject(it).optString("tag") == tag }
        if (!exists) throw MobileFailure("Выходной узел не найден")
        MobileRuntime.select(controlPort, tag, secret)
        manualSelected = tag
        selected = tag
    }

    internal fun triggerProbeNow() {
        if (!connected) return
        lastProbeAt = 0L
        if (!probeCoordinator.isShutdown) {
            probeCoordinator.execute {
                try {
                    probe()
                } catch (_: Exception) {
                }
            }
        }
    }

    internal fun maybeProbe() {
        if (!connected) return
        val currentTag = selected
        val degraded = (currentTag == null && candidates.length() > 0) ||
            (currentTag != null && (health[currentTag] ?: 0) == 0)
        val interval = if (degraded) 5_000L else probeIntervalMs
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - lastProbeAt >= interval) {
            triggerProbeNow()
        }
    }

    internal fun probe() {
        if (!connected) return
        if (!probing.compareAndSet(false, true)) return
        try {
            lastProbeAt = android.os.SystemClock.elapsedRealtime()
            val tags = (0 until candidates.length()).map { candidates.getJSONObject(it).getString("tag") }
            val all = if (hasServerDirect) tags + "server-direct" else tags
            if (all.isEmpty()) return
            val threshold = probeThreshold.coerceIn(1, 10)
            val waitMs = (probeTimeoutMs * 3 + 3000L).coerceAtLeast(8000L)
            val results = probes.invokeAll(all.map { tag ->
                Callable {
                    MobileRuntime.testRouteDetailed(probeUrl, probePort, tag, secret, probeTimeoutMs)
                }
            }, waitMs, TimeUnit.MILLISECONDS)
            if (!connected) return
            all.zip(results).forEach { (tag, result) ->
                val outcome = if (!result.isCancelled) {
                    runCatching { result.get() }.getOrDefault(MobileRuntime.ProbeOutcome(false, 0L, "TCP timeout"))
                } else {
                    MobileRuntime.ProbeOutcome(false, 0L, "TCP timeout")
                }
                if (outcome.ok) {
                    failures[tag] = 0
                    health[tag] = minOf(2, (health[tag] ?: 0) + 1)
                    latencies[tag] = outcome.latencyMs
                    probeErrors.remove(tag)
                } else {
                    val fail = (failures[tag] ?: 0) + 1
                    failures[tag] = fail
                    if (!outcome.error.isNullOrEmpty()) {
                        probeErrors[tag] = outcome.error
                    }
                    val prevHealth = health[tag] ?: 0
                    if (fail >= threshold || prevHealth == 0) {
                        health[tag] = 0
                        latencies.remove(tag)
                    }
                }
            }
            serverDirect = (health["server-direct"] ?: 0) > 0 && (failures["server-direct"] ?: 0) < threshold
            val currentGood = selected?.let { (health[it] ?: 0) > 0 && (failures[it] ?: 0) < threshold } == true
            val minimum = if (currentGood) 2 else 1
            val manualBest = manualSelected?.takeIf { tag ->
                tags.contains(tag) && (health[tag] ?: 0) > 0 && (failures[tag] ?: 0) < threshold
            }
            // Prefer autonomous direct proxy nodes over the home server tunnel when they recover,
            // so proxies work independently of whether the home server is online.
            val recoveredDirect = if (manualSelected == null && selected == "home") {
                tags.firstOrNull { it.startsWith("direct-") && (health[it] ?: 0) >= 2 && (failures[it] ?: 0) == 0 }
            } else {
                null
            }
            val next = manualBest ?: recoveredDirect ?: tags.firstOrNull {
                (it == selected && currentGood) || ((health[it] ?: 0) >= minimum && (failures[it] ?: 0) == 0)
            }
            // Do not flip to hard block ("unavailable") on transient outages: keep the
            // last proxy selected so traffic resumes automatically as soon as connectivity returns.
            if (next != null && next != selected) {
                val hadSelected = selected != null
                try {
                    MobileRuntime.select(controlPort, next, secret)
                    Log.i("HomeProxyVpn", "probe switched route: $selected -> $next")
                    selected = next
                    if (!hadSelected) {
                        showNotification()
                    }
                } catch (err: Exception) {
                    Log.w("HomeProxyVpn", "probe failed to select $next: ${err.message}")
                }
            } else if (next == null && selected == null && tags.isNotEmpty()) {
                val fallbackTag = manualSelected?.takeIf { it in tags } ?: tags.first()
                try {
                    MobileRuntime.select(controlPort, fallbackTag, secret)
                    selected = fallbackTag
                    Log.i("HomeProxyVpn", "probe kept fallback proxy during outage: $fallbackTag")
                } catch (err: Exception) {
                    Log.w("HomeProxyVpn", "probe failed to restore $fallbackTag: ${err.message}")
                }
            }
        } finally {
            probing.set(false)
        }
    }

    internal fun pollConnections() {
        if (!connected) return
        val connections = MobileRuntime.fetchConnections(controlPort, secret)
        val now = System.currentTimeMillis() / 1000L
        synchronized(recentDomains) {
            for (index in 0 until connections.length()) {
                val conn = connections.optJSONObject(index) ?: continue
                val meta = conn.optJSONObject("metadata") ?: continue
                val host = meta.optString("host").trim().lowercase().trimEnd('.')
                if (host.isEmpty() || !host.contains('.') || ipLike.matches(host)) continue
                val rule = conn.optString("rule")
                val chains = conn.optJSONArray("chains")
                val chain = if (chains != null && chains.length() > 0) chains.optString(0) else ""
                val existing = recentDomains.remove(host)
                if (existing != null) {
                    existing.rule = rule
                    existing.chain = chain
                    existing.lastSeen = now
                    existing.count += 1
                    recentDomains[host] = existing
                } else {
                    if (recentDomains.size >= MAX_RECENT_DOMAINS) {
                        val oldest = recentDomains.keys.firstOrNull()
                        if (oldest != null) recentDomains.remove(oldest)
                    }
                    recentDomains[host] = RecentDomain(host, rule, chain, now, 1)
                }
            }
        }
    }

    internal fun recentDomainsJson(): JSONArray {
        val list = synchronized(recentDomains) {
            recentDomains.values.toList().asReversed()
        }
        val out = JSONArray()
        for (item in list) {
            out.put(
                JSONObject()
                    .put("domain", item.domain)
                    .put("rule", item.rule)
                    .put("chain", item.chain)
                    .put("lastSeen", item.lastSeen)
                    .put("count", item.count)
            )
        }
        return out
    }

    internal fun clearRecentDomains() {
        synchronized(recentDomains) { recentDomains.clear() }
    }

    internal fun routeStatus(): JSONObject {
        val list = JSONArray()
        for (index in 0 until candidates.length()) {
            val entry = JSONObject(candidates.getJSONObject(index).toString())
            val tag = entry.getString("tag")
            entry.put("available", (health[tag] ?: 0) > 0)
            latencies[tag]?.let { entry.put("latencyMs", it) }
            probeErrors[tag]?.let { entry.put("probeError", it) }
            list.put(entry)
        }
        val primary = if (candidates.length() > 0) candidates.getJSONObject(0).getString("tag") else null
        val isFallback = selected != null && primary != null && selected != primary
        return JSONObject().put("selected", selected ?: JSONObject.NULL).put("candidates", list)
            .put("fallback", isFallback).put("serverDirectAvailable", serverDirect)
    }

    internal fun close() {
        connected = false
        candidates = JSONArray()
        hasServerDirect = false
        lastOutboundsJson = null
        lastConfigJson = null
        selected = null
        manualSelected = null
        serverDirect = false
        health.clear()
        failures.clear()
        latencies.clear()
        probeErrors.clear()
        val service = core
        core = null
        if (service != null) {
            try { service.closeService() } catch (_: Exception) { }
            try { service.close() } catch (_: Exception) { }
        }
        try { platform.close() } catch (_: Exception) { }
        HomeProxyTileService.requestUpdate(this)
    }

    override fun onDestroy() {
        ticker?.cancel(false)
        MobileRuntime.worker.execute {
            MobileRuntime.stopped(this)
            probeCoordinator.shutdownNow()
            probes.shutdownNow()
        }
        super.onDestroy()
    }

    override fun onRevoke() = stopSelf()
    override fun serviceStop() = stopSelf()
    override fun serviceReload() { throw UnsupportedOperationException("Reload through HomeProxy") }
    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
    override fun setSystemProxyEnabled(enabled: Boolean) { throw UnsupportedOperationException("System proxy unavailable") }
    override fun triggerNativeCrash() { throw UnsupportedOperationException("Crash command unavailable") }
    override fun writeDebugMessage(message: String) {
        if (message.contains("ERROR", ignoreCase = true) || message.contains("WARN", ignoreCase = true) || message.contains("FATAL", ignoreCase = true)) {
            Log.w("HomeProxyVpn", message)
        }
    }
    override fun connectSSHAgent(): Int { throw UnsupportedOperationException("SSH agent unavailable") }
}
