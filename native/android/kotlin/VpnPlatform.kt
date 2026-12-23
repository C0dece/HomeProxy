package app.homeproxy.agent

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.OsConstants
import android.util.Log
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.Func
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.net.InetSocketAddress
import java.net.NetworkInterface as JavaInterface
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal class VpnPlatform(
    private val vpn: VpnService,
    private val onNetworkChanged: ((hasNetwork: Boolean, switched: Boolean) -> Unit)? = null
) : InvocationHandler {
    private val connectivity = vpn.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val dnsExecutor = Executors.newCachedThreadPool()
    private val networkLock = Any()
    private var tunnel: ParcelFileDescriptor? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var lastNetworkKey: String? = null
    @Volatile private var lastInterfaceKey: String? = null
    private val localDns = object : LocalDNSTransport {
        override fun raw(): Boolean = true

        override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
            ctx.errorCode(2)
        }

        private fun queryNetwork(net: Network, message: ByteArray, ctx: ExchangeContext, cancelled: AtomicBoolean): Int {
            if (cancelled.get()) return 2
            val signal = CancellationSignal()
            val latch = CountDownLatch(1)
            var status = 2
            ctx.onCancel(Func {
                cancelled.set(true)
                signal.cancel()
                latch.countDown()
            })
            try {
                DnsResolver.getInstance().rawQuery(
                    net,
                    message,
                    DnsResolver.FLAG_EMPTY,
                    dnsExecutor,
                    signal,
                    object : DnsResolver.Callback<ByteArray> {
                        override fun onAnswer(answer: ByteArray, rcode: Int) {
                            try {
                                if (rcode == 0 && answer.isNotEmpty()) {
                                    ctx.rawSuccess(answer)
                                    status = 0
                                } else {
                                    status = if (rcode != 0) rcode else 2
                                }
                            } finally {
                                latch.countDown()
                            }
                        }

                        override fun onError(error: DnsResolver.DnsException) {
                            try {
                                val cause = error.cause
                                status = if (cause is ErrnoException) -cause.errno else 2
                            } finally {
                                latch.countDown()
                            }
                        }
                    }
                )
                if (!latch.await(6, TimeUnit.SECONDS)) {
                    signal.cancel()
                    return 2
                }
            } catch (_: Exception) {
                return 2
            }
            return status
        }

        override fun exchange(ctx: ExchangeContext, message: ByteArray) {
            val cancelled = AtomicBoolean(false)
            val candidates = physical()
            val primary = activePhysicalNetwork(candidates)
            if (primary == null) {
                ctx.errorCode(2)
                return
            }
            var code = queryNetwork(primary, message, ctx, cancelled)
            if (code == 0 || cancelled.get()) return
            val fallback = candidates.firstOrNull { it != primary }
            if (fallback != null) {
                code = queryNetwork(fallback, message, ctx, cancelled)
                if (code == 0 || cancelled.get()) return
            }
            if (code < 0) ctx.errnoCode(-code) else ctx.errorCode(code)
        }
    }
    val platform: PlatformInterface = Proxy.newProxyInstance(
        PlatformInterface::class.java.classLoader, arrayOf(PlatformInterface::class.java), this
    ) as PlatformInterface

    override fun invoke(proxy: Any, method: Method, values: Array<out Any?>?): Any? {
        val args = values.orEmpty()
        return when (method.name) {
            "openTun" -> openTun(args[0] as TunOptions)
            "usePlatformAutoDetectInterfaceControl" -> true
            "autoDetectInterfaceControl" -> {
                val fd = args[0] as Int
                val ok = vpn.protect(fd)
                if (!ok) {
                    Log.w("HomeProxyVpn", "vpn.protect($fd) returned false")
                }
                check(ok)
                null
            }
            "startDefaultInterfaceMonitor" -> monitor(args[0] as InterfaceUpdateListener)
            "closeDefaultInterfaceMonitor" -> unmonitor()
            "getInterfaces" -> interfaces()
            "findConnectionOwner" -> connectionOwner(args)
            "localDNSTransport" -> localDns
            "readWIFIState", "clearDNSCache", "sendNotification",
            "cancelNotification", "startNeighborMonitor", "closeNeighborMonitor", "registerMyInterface" -> null
            "underNetworkExtension", "includeAllNetworks", "usePlatformShell", "usePlatformBridge" -> false
            "tailscaleHostname" -> "homeproxy-android"
            "equals" -> proxy === args[0]
            "hashCode" -> System.identityHashCode(proxy)
            "toString" -> "HomeProxy Android network"
            else -> throw UnsupportedOperationException(method.name)
        }
    }

    private fun openTun(options: TunOptions): Int {
        check(VpnService.prepare(vpn) == null)
        val builder = vpn.Builder().setSession("HomeProxy").setMtu(options.mtu).setMetered(false)
        val addresses = listOf(options.inet4Address, options.inet6Address)
        for (iterator in addresses) {
            while (iterator.hasNext()) iterator.next().let { builder.addAddress(it.address(), it.prefix()) }
        }
        if (options.autoRoute) {
            val dns = options.dnsServerAddress
            while (dns.hasNext()) builder.addDnsServer(dns.next())
            builder.addRoute("0.0.0.0", 0)
            builder.addRoute("::", 0)
        }
        builder.addDisallowedApplication(vpn.packageName)
        val excluded = options.excludePackage
        while (excluded.hasNext()) {
            val name = excluded.next()
            if (AndroidApps.canExclude(vpn, name)) {
                try {
                    builder.addDisallowedApplication(name)
                } catch (_: PackageManager.NameNotFoundException) {
                    // The application can be uninstalled while the VPN is being established.
                }
            }
        }
        val next = builder.establish() ?: error("Android TUN unavailable")
        tunnel?.close()
        tunnel = next
        return next.fd
    }

    private fun networkScore(network: Network): Int {
        val caps = connectivity.getNetworkCapabilities(network) ?: return -1
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        ) {
            return -1
        }
        val link = connectivity.getLinkProperties(network)
        val iface = link?.interfaceName
        if (iface.isNullOrEmpty()) return -1
        val validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val hasGateway = link.routes.any { it.isDefaultRoute }
        val transportScore = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 30
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 20
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 10
            else -> 5
        }
        return (if (validated) 1000 else 0) + (if (hasGateway) 100 else 0) + transportScore
    }

    private fun physical(): List<Network> = connectivity.allNetworks
        .mapNotNull { network ->
            val score = networkScore(network)
            if (score >= 0) network to score else null
        }
        .sortedByDescending { it.second }
        .map { it.first }

    private fun activePhysicalNetwork(candidates: List<Network> = physical()): Network? {
        if (candidates.isEmpty()) return null
        val active = connectivity.activeNetwork
        if (active != null && active in candidates) {
            val caps = connectivity.getNetworkCapabilities(active)
            if (caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) {
                return active
            }
        }
        return candidates.firstOrNull()
    }

    private fun monitor(listener: InterfaceUpdateListener): Any? {
        unmonitor()
        fun publish() {
            var notifyChanged: Pair<Boolean, Boolean>? = null
            synchronized(networkLock) {
                try {
                    val best = activePhysicalNetwork()
                    val name = best?.let { connectivity.getLinkProperties(it)?.interfaceName }
                    val index = name?.let { runCatching { JavaInterface.getByName(it)?.index }.getOrNull() }
                    if (best != null && name != null && index != null) {
                        val metered = connectivity.getNetworkCapabilities(best)
                            ?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
                        val key = "${best.networkHandle}:$name"
                        val ifaceKey = "$key:$index:$metered"
                        if (lastInterfaceKey != ifaceKey) {
                            lastInterfaceKey = ifaceKey
                            listener.updateDefaultInterface(name, index, metered, false)
                            vpn.setUnderlyingNetworks(arrayOf(best))
                        }
                        if (lastNetworkKey != key) {
                            val switched = lastNetworkKey != null
                            lastNetworkKey = key
                            Log.i("HomeProxyVpn", "network=$key switched=$switched metered=$metered")
                            notifyChanged = true to switched
                        }
                    } else {
                        if (lastInterfaceKey != null) {
                            lastInterfaceKey = null
                            listener.updateDefaultInterface("", -1, false, false)
                            vpn.setUnderlyingNetworks(null)
                        }
                        if (lastNetworkKey != null) {
                            lastNetworkKey = null
                            Log.i("HomeProxyVpn", "network lost")
                            notifyChanged = false to false
                        }
                    }
                } catch (_: Exception) {
                }
            }
            notifyChanged?.let { (hasNet, switched) -> onNetworkChanged?.invoke(hasNet, switched) }
        }
        val monitor = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = publish()
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = publish()
            override fun onLinkPropertiesChanged(network: Network, properties: android.net.LinkProperties) = publish()
            override fun onLost(network: Network) = publish()
        }
        connectivity.registerNetworkCallback(NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), monitor)
        callback = monitor
        publish()
        return null
    }

    private fun unmonitor(): Any? {
        callback?.let {
            try { connectivity.unregisterNetworkCallback(it) } catch (_: Exception) { }
        }
        callback = null
        lastNetworkKey = null
        lastInterfaceKey = null
        return null
    }

    private fun interfaces(): NetworkInterfaceIterator {
        val all = physical().mapNotNull { network ->
            val link = connectivity.getLinkProperties(network) ?: return@mapNotNull null
            val name = link.interfaceName ?: return@mapNotNull null
            val system = JavaInterface.getByName(name) ?: return@mapNotNull null
            val capabilities = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
            NetworkInterface().apply {
                this.name = name
                index = system.index
                mtu = system.mtu
                flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                type = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                addresses = strings(link.linkAddresses.map { it.toString() })
                dnsServer = strings(link.dnsServers.mapNotNull { it.hostAddress })
                gateway = strings(link.routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.hostAddress })
                metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
        }.distinctBy { it.index }.iterator()
        return object : NetworkInterfaceIterator {
            override fun hasNext() = all.hasNext()
            override fun next() = all.next()
        }
    }

    private fun connectionOwner(args: Array<out Any?>): ConnectionOwner {
        val uid = connectivity.getConnectionOwnerUid(
            args[0] as Int,
            InetSocketAddress(args[1] as String, args[2] as Int),
            InetSocketAddress(args[3] as String, args[4] as Int)
        )
        check(uid >= 0) { "Android connection owner unavailable" }
        return ConnectionOwner().apply {
            userId = uid
            setAndroidPackageNames(strings(vpn.packageManager.getPackagesForUid(uid)?.toList().orEmpty()))
        }
    }

    fun close() {
        unmonitor()
        tunnel?.close()
        tunnel = null
    }

    private fun strings(list: List<String>): StringIterator {
        val it = list.iterator()
        return object : StringIterator {
            override fun hasNext() = it.hasNext()
            override fun next() = it.next()
            override fun len() = list.size
        }
    }
}
