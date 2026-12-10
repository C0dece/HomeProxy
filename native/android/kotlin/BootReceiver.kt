package app.homeproxy.agent

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_BOOT_COMPLETED) return
        val pending = goAsync()
        MobileRuntime.worker.execute {
            try {
                val saved = HomeStore(context).read()
                if (saved.optBoolean("autoStart", false) &&
                    MobileRuntime.isReady(saved) &&
                    VpnService.prepare(context) == null
                ) {
                    val intentService = Intent(context, HomeProxyVpnService::class.java)
                    if (saved.optString("routingMode", "off") == "off") {
                        intentService.action = HomeProxyVpnService.ACTION_MODE_RULES
                    }
                    context.startForegroundService(intentService)
                }
            } catch (_: Exception) {
            } finally {
                pending.finish()
            }
        }
    }
}
