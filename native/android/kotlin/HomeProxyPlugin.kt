package app.homeproxy.agent

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.provider.Settings
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import org.json.JSONObject
import java.util.concurrent.Executors

@InvokeArg
class MobileCommand {
    lateinit var command: String
    lateinit var dataJson: String
}

@TauriPlugin
class HomeProxyPlugin(private val activity: Activity) : Plugin(activity) {
    private val waitExecutor = Executors.newCachedThreadPool()
    @Volatile private var pendingPermissionGen = 0L

    @Command
    fun execute(invoke: Invoke) {
        val request = invoke.parseArgs(MobileCommand::class.java)
        val args = if (request.dataJson == "null") JSONObject() else JSONObject(request.dataJson)
        val app = activity.applicationContext
        if (request.command.startsWith("update-")) {
            update(invoke, request.command, args)
            return
        }
        val modeGen = if (request.command == "enable" || request.command == "quick-mode") {
            MobileRuntime.nextGeneration()
        } else {
            0L
        }
        MobileRuntime.worker.execute {
            try {
                if (request.command == "enable" && args.optBoolean("enabled")) {
                    if (modeGen != MobileRuntime.currentGeneration()) {
                        invoke.resolve(JSObject(MobileRuntime.status(app).toString()))
                        return@execute
                    }
                    MobileRuntime.command(app, "enable", args)
                    if (MobileRuntime.isVpnRunning()) {
                        invoke.resolve(JSObject(MobileRuntime.status(app).toString()))
                    } else {
                        activity.runOnUiThread {
                            val approval = VpnService.prepare(activity)
                            if (approval == null) startVpn(invoke, modeGen)
                            else {
                                pendingPermissionGen = modeGen
                                startActivityForResult(invoke, approval, "vpnPermission")
                            }
                        }
                    }
                } else if (request.command == "quick-mode" && args.optString("mode") != "off") {
                    if (modeGen != MobileRuntime.currentGeneration()) {
                        invoke.resolve(JSObject(MobileRuntime.status(app).toString()))
                        return@execute
                    }
                    MobileRuntime.requireReady(app)
                    MobileRuntime.applyQuickMode(app, args)
                    if (MobileRuntime.isVpnRunning()) {
                        invoke.resolve(JSObject(MobileRuntime.status(app).toString()))
                    } else {
                        activity.runOnUiThread {
                            val approval = VpnService.prepare(activity)
                            if (approval == null) startVpn(invoke, modeGen)
                            else {
                                pendingPermissionGen = modeGen
                                startActivityForResult(invoke, approval, "vpnPermission")
                            }
                        }
                    }
                } else if (request.command == "quick-mode" || request.command == "enable") {
                    if (modeGen != MobileRuntime.currentGeneration()) {
                        invoke.resolve(JSObject(MobileRuntime.status(app).toString()))
                        return@execute
                    }
                    invoke.resolve(JSObject(MobileRuntime.command(app, request.command, args).toString()))
                } else if (request.command == "vpn-settings") {
                    activity.runOnUiThread {
                        try {
                            activity.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                            invoke.resolve()
                        } catch (_: Exception) {
                            invoke.reject("Не удалось открыть настройки VPN")
                        }
                    }
                } else if (request.command == "list-apps") {
                    invoke.resolveObject(AndroidApps.list(app))
                } else {
                    invoke.resolve(JSObject(MobileRuntime.command(app, request.command, args).toString()))
                }
            } catch (error: MobileFailure) {
                invoke.reject(error.message ?: "Операция не выполнена")
            } catch (_: Exception) {
                invoke.reject("Операция Android не выполнена")
            }
        }
    }

    private fun update(invoke: Invoke, command: String, args: JSONObject) {
        if (command == "update-permission" || command == "update-confirm") {
            activity.runOnUiThread {
                try {
                    val target = if (command == "update-confirm") AndroidUpdates.confirmation(activity.applicationContext) else Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.fromParts("package", activity.packageName, null)
                    )
                    activity.startActivity(target)
                    invoke.resolve()
                } catch (error: MobileFailure) {
                    invoke.reject(error.message ?: "Действие недоступно")
                } catch (_: Exception) {
                    invoke.reject("Не удалось открыть системный установщик Android")
                }
            }
            return
        }
        val app = activity.applicationContext
        val executor = if (command == "update-status" || command == "update-cancel") AndroidUpdates.statusWorker else AndroidUpdates.worker
        executor.execute {
            try {
                val result = when (command) {
                    "update-status" -> AndroidUpdates.status(app)
                    "update-check" -> AndroidUpdates.check(app, args.getString("channel"))
                    "update-install" -> AndroidUpdates.install(app, args.getString("channel"), args.getString("version"))
                    "update-cancel" -> AndroidUpdates.cancel(app)
                    else -> throw MobileFailure("Неизвестное действие обновления")
                }
                invoke.resolve(JSObject(result.toString()))
            } catch (error: MobileFailure) {
                invoke.reject(error.message ?: "Обновление недоступно")
            } catch (_: Exception) {
                invoke.reject("Не удалось проверить или подготовить обновление")
            }
        }
    }

    @ActivityCallback
    fun vpnPermission(invoke: Invoke, result: ActivityResult) {
        val gen = pendingPermissionGen
        if (result.resultCode == Activity.RESULT_OK) {
            startVpn(invoke, gen)
        } else {
            val app = activity.applicationContext
            MobileRuntime.worker.execute {
                try {
                    if (!MobileRuntime.isAlwaysOnVpn()) {
                        MobileRuntime.applyQuickModeSafe(app, "off")
                    }
                } catch (_: Exception) {
                }
            }
            invoke.reject("Android не разрешил подключение VPN")
        }
    }

    private fun startVpn(invoke: Invoke, expectedGen: Long) {
        val app = activity.applicationContext
        if (expectedGen != MobileRuntime.currentGeneration() || MobileRuntime.isOffDesired(app)) {
            MobileRuntime.worker.execute {
                try {
                    invoke.resolve(JSObject(MobileRuntime.status(app).toString()))
                } catch (_: Exception) {
                    invoke.reject("Не удалось проверить состояние VPN")
                }
            }
            return
        }
        try {
            MobileRuntime.markStarting(true)
            activity.startForegroundService(Intent(activity, HomeProxyVpnService::class.java))
            waitExecutor.execute {
                try {
                    MobileRuntime.awaitEngineReady(app, expectedGen, 4500L)
                    invoke.resolve(JSObject(MobileRuntime.status(app).toString()))
                } catch (_: Exception) {
                    invoke.reject("Не удалось проверить состояние VPN")
                }
            }
        } catch (_: Exception) {
            MobileRuntime.markStarting(false)
            invoke.reject("Не удалось запустить VPN")
        }
    }
}
