<script lang="ts">
  import {
    ChevronDown, ChevronRight, CirclePower, Copy, Download, Eye, EyeOff,
    FolderOpen, Globe, HardDrive, KeyRound, Layers, LayoutDashboard, Monitor, Plus,
    RefreshCw, Router, ScrollText, Server, Settings, Shield, Trash2, X
  } from 'lucide-svelte'
  import { invoke } from '@tauri-apps/api/core'
  import { listen } from '@tauri-apps/api/event'
  import { onMount } from 'svelte'
  import Brand from '../../../packages/ui/Brand.svelte'
  import {
    actionNames, defaultCoreSettings, detectEntryKind, entryBadge, formatEntryDisplay
  } from '../../../packages/shared/models'
  import type {
    Action, AutoBaseRoute, ConfigMode, CoreSettings, CustomProxy, CustomProxyProtocol,
    Profile, RoutingMode, Rule, RuleKind, ServiceGroup, ServiceGroupEntry
  } from '../../../packages/shared/models'
  import AdminApp from '../../admin/src/App.svelte'
  import { linkLocalAgent, openServerFolder, restartDesktopServer, stopDesktopServer } from '../../admin/src/api'
  import type { State as AdminState } from '../../admin/src/api'

  type Candidate = { tag: string; name: string; available: boolean; latencyMs?: number; probeError?: string }
  type Application = { name: string; path: string; icon?: string }
  type ProxyListen = { bind: '127.0.0.1' | '0.0.0.0'; port: number; username: string; hasPassword: boolean }
  type DesktopSettings = {
    appMode: 'agent' | 'server' | null
    autostart: boolean
    autoConnect: boolean
    startMinimized: boolean
    serverAutoRestart: boolean
    tunEnabled?: boolean
    tunTaskInstalled: boolean
    agentServiceInstalled?: boolean
    agentServiceRunning?: boolean
    serverBinaryAvailable: boolean
    appDir: string
  }
  type RecentDomain = { domain: string; rule: string; chain: string; lastSeen: number; count: number }
  type ConnLogItem = { time: string; route: string; outbound: string; target: string; inbound: string; rule?: string }
  type ActiveConnItem = {
    id: string; host: string; destination: string; network: string; route: string;
    outbound: string; chains: string[]; rule: string; process: string; upload: number; download: number
  }
  type LogsPayload = { path: string; lines: string[]; connections: ConnLogItem[]; active: ActiveConnItem[] }

  type Status = {
    platform?: 'android'
    windows?: boolean
    tun?: boolean
    serviceMode?: boolean
    strict?: boolean
    autoStart?: boolean
    alwaysOn?: boolean | null
    lockdown?: boolean | null
    excludedApps?: string[]
    exclusionsAllowed?: boolean
    linked: boolean
    serverUrl?: string | null
    deviceId?: string | null
    online: boolean
    enabled: boolean
    profile: Profile
    custom: Action
    revision: number | null
    ack: number
    proxyPort: number
    proxyListen?: ProxyListen
    canEditGlobal?: boolean
    configMode?: ConfigMode
    customProxy?: CustomProxy | null
    routingMode?: RoutingMode
    autoBaseRoute?: AutoBaseRoute
    browserExtensionDir?: string
    browserExtensionInstalled?: boolean
    browserExtensionCrx?: string | null
    coreSettings?: CoreSettings
    error: string | null
    tunConflict?: string | null
    logPath?: string
    rules: Rule[]
    localGroups?: ServiceGroup[]
    remoteRules: Rule[] | null
    remoteGroups?: ServiceGroup[] | null
    pending: Rule[]
    route: { selected: string | null; fallback: boolean; serverDirectAvailable: boolean; candidates: Candidate[] }
  }

  type Update = {
    configured: boolean
    installed: string
    allowed: boolean
    active: boolean
    confirm: boolean
    paused?: boolean
    notice: string | null
    progress?: UpdateProgress | null
    offer: { channel: string; version: string; size: number | null; notes: string | null } | null
  }

  type UpdateProgress = {
    stage: string
    percent: number | null
    downloaded?: number | null
    total?: number | null
    message: string
  }

  let data = $state<Status>()
  let android = $derived(data?.platform === 'android')
  type TabId = 'home' | 'resources' | 'logs' | 'settings' | 'srv-overview' | 'srv-resources' | 'srv-proxies' | 'srv-access'
  type SettingsTabId = 'general' | 'network' | 'core' | 'updates' | 'server'
  let tab = $state<TabId>('home')
  let settingsTab = $state<SettingsTabId>('general')
  let androidResSub = $state<'groups' | 'live'>('groups')
  let showOnboarding = $state(false)
  let onboardingStep = $state<'choose' | 'sub' | 'custom'>('choose')
  let expandedGroupKey = $state<string | null>(null)
  let inlineEntryInputs = $state<Record<string, string>>({})
  let serverHealthOk = $state<boolean | null>(null)
  let serverProxiesCount = $state<number | null>(null)
  let serverOnlineDevices = $state(0)
  let serverDevicesCount = $state(0)
  let adminRef = $state<{ refresh: () => void; silentRefresh: () => void }>()

  let error = $state('')
  let toast = $state<{ msg: string; kind: 'info' | 'success' | 'warn' } | null>(null)
  let toastTimer: ReturnType<typeof setTimeout> | undefined
  let starting = $state(true)
  let busy = $state(false)
  let busyLabel = $state('')
  let pendingQuick = $state(0)
  let quickChain: Promise<void> = Promise.resolve()
  let quickModeSeq = 0
  let quickModeInFlight = false
  let pendingQuickMode: { seq: number; payload: unknown; successMsg?: string } | null = null
  let quickSelectSeq = 0
  let quickSelectInFlight = false
  let pendingQuickSelect: { seq: number; payload: unknown } | null = null
  let updateBusy = $state(false)
  let updateProgress = $state<UpdateProgress | null>(null)
  let link = $state('')

  // Custom proxy form
  let customProto = $state<CustomProxyProtocol>('HTTP')
  let customHost = $state('')
  let customPort = $state(8443)
  let customUser = $state('')
  let customPass = $state('')
  let customHasPass = $state(false)
  let customTls = $state(false)
  let customShowPass = $state(false)
  let customDirty = $state(false)

  // Desktop proxy listen settings
  let proxyBind = $state<'127.0.0.1' | '0.0.0.0'>('127.0.0.1')
  let proxyPortInput = $state(17770)
  let proxyUser = $state('')
  let proxyPass = $state('')
  let proxyHasPass = $state(false)
  let proxyDirty = $state(false)
  let desktop = $state<DesktopSettings>()
  let coreDraft = $state<CoreSettings>(defaultCoreSettings())
  let coreDirty = $state(false)

  // Resources modal & apps
  let resourceModal = $state<HTMLDialogElement>()
  let resourceBackdropDown = false
  let appMode = $derived<'agent' | 'server' | null>(android ? 'agent' : (desktop?.appMode ?? null))
  let isServerMode = $derived(!android && appMode === 'server')
  let isServerTab = $derived(tab.startsWith('srv-'))
  let adminExternalView = $derived<'overview' | 'resources' | 'proxies' | 'access' | 'settings'>(
    tab === 'srv-resources'
      ? 'resources'
      : tab === 'srv-proxies'
        ? 'proxies'
        : tab === 'srv-access'
          ? 'access'
          : tab === 'settings' && settingsTab === 'server'
            ? 'settings'
            : 'overview'
  )
  let isLocalServerLinked = $derived(Boolean(
    data?.linked
      && data?.serverUrl
      && /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(data.serverUrl)
  ))
  let needsModeChoice = $derived(!android && Boolean(desktop) && desktop?.appMode === null)
  let tabLabel = $derived(
    tab === 'home'
      ? 'Главная'
      : tab === 'resources'
        ? (isServerMode ? 'Ресурсы ПК' : 'Ресурсы')
        : tab === 'logs'
          ? 'Логи и подключения'
          : tab === 'srv-overview'
            ? 'Обзор сервера'
            : tab === 'srv-resources'
              ? 'Общие ресурсы'
              : tab === 'srv-proxies'
                ? 'Прокси-узлы'
                : tab === 'srv-access'
                  ? 'Доступ и ссылки'
                  : 'Настройки'
  )
  let apps = $state<Application[]>([])
  let appSearch = $state('')
  let customExePath = $state('')
  let newResName = $state('')
  let newResAddr = $state('')
  let newResStorage = $state<'local' | 'global'>('local')
  let newResRoute = $state<Action>('PROXY')

  // Android DNS live stream & exclusions
  let recentDomains = $state<RecentDomain[]>([])
  let selectedDomains = $state<string[]>([])
  let exclusionSearch = $state('')
  let exclusionPackage = $state('')

  // Diagnostics & updates
  let testHost = $state('')
  let explanation = $state<{ action: Action; scope: string; groupName?: string | null; rule: Rule | null }>()
  let update = $state<Update>()
  let showSetupUpdates = $state(false)
  let setupUpdatesOpen = $derived(showSetupUpdates || Boolean(update?.offer || update?.confirm || updateBusy))
  let channel = $state('stable')
  let logsData = $state<LogsPayload | null>(null)
  let logsFilter = $state<'all' | 'conn' | 'sync'>('all')
  let logsLoading = $state(false)
  let dismissedUpdateVersion = $state('')
  type ProxyEnvWarning = { name: string; value: string; scope: string; port: number; reason: string }
  let proxyEnvWarnings = $state<ProxyEnvWarning[]>([])
  let clearingProxyEnv = $state(false)

  async function refreshProxyEnvWarnings() {
    if (android) return
    try {
      const list = await invoke<ProxyEnvWarning[]>('check_proxy_env')
      proxyEnvWarnings = Array.isArray(list) ? list : []
    } catch {
      proxyEnvWarnings = []
    }
  }

  async function clearProxyEnvWarnings() {
    if (clearingProxyEnv || proxyEnvWarnings.length === 0) return
    clearingProxyEnv = true
    try {
      const names = [...new Set(proxyEnvWarnings.map(item => item.name))]
      await invoke('clear_proxy_env', { names })
      await refreshProxyEnvWarnings()
    } catch (err) {
      error = String(err)
    } finally {
      clearingProxyEnv = false
    }
  }
  let browserUpdateBusy = $state(false)
  let lastSilentSyncAt = 0
  let lastAutoStartAt = 0
  let agentUnreachable = $derived(/HomeProxy Agent недоступен|Локальный агент недоступен|Запустите HomeProxy Agent/i.test(error))

  let filteredLogLines = $derived((logsData?.lines ?? []).filter(line => {
    if (logsFilter === 'conn') return line.includes(' [CONN] ')
    if (logsFilter === 'sync') return line.includes(' [SYNC] ') || line.includes(' [AGENT] ') || line.includes(' [CORE] ') || line.includes(' [PROBE] ')
    return true
  }))

  let configMode = $derived<ConfigMode>(data?.configMode ?? 'subscription')
  let routingMode = $derived<RoutingMode>(data?.routingMode ?? (!data?.enabled ? 'off' : data.profile === 'DIRECT_INTERNET' ? 'auto' : 'all'))
  let autoBaseRoute = $derived<AutoBaseRoute>(data?.autoBaseRoute ?? 'direct')
  let needsSetup = $derived(Boolean(data) && (
    needsModeChoice
      || (appMode === 'agent' && (showOnboarding || (!data?.linked && configMode !== 'custom')))
  ))

  let activeRouteCandidate = $derived(data?.route.candidates.find(c => c.tag === data?.route.selected) ?? null)
  let selectedCandidate = $derived(activeRouteCandidate ?? data?.route.candidates[0])
  let proxyCandidates = $derived((data?.route.candidates ?? []).filter(c => c.tag !== 'home' || data?.route.selected === 'home' || Boolean(data?.route.fallback)))
  let selectedProxyCandidate = $derived(activeRouteCandidate ?? proxyCandidates[0])
  let filteredApps = $derived(apps.filter(app =>
    (app.name + ' ' + app.path).toLowerCase().includes(appSearch.trim().toLowerCase())
  ))
  let localGroups = $derived(data?.localGroups ?? [])
  let remoteGroups = $derived(data?.remoteGroups ?? [])
  let excludedApps = $derived(data?.excludedApps ?? [])
  let availableExclusions = $derived(apps.filter(app => !excludedApps.includes(app.path) &&
    (app.name + ' ' + app.path).toLowerCase().includes(exclusionSearch.trim().toLowerCase())
  ))
  let canExclude = $derived(!busy && (Boolean(data?.revision) || configMode === 'custom') && Boolean(data?.exclusionsAllowed))

  function notify(msg: string, kind: 'info' | 'success' | 'warn' = 'info') {
    toast = { msg, kind }
    if (toastTimer) clearTimeout(toastTimer)
    toastTimer = setTimeout(() => { toast = null }, 2600)
  }

  function syncForms(result: Status) {
    if (!proxyDirty && result.proxyListen) {
      proxyBind = result.proxyListen.bind
      proxyPortInput = result.proxyListen.port
      proxyUser = result.proxyListen.username
      proxyHasPass = result.proxyListen.hasPassword
      proxyPass = ''
    }
    if (!customDirty && result.customProxy) {
      customProto = result.customProxy.protocol
      customHost = result.customProxy.host
      customPort = result.customProxy.port
      customUser = result.customProxy.username
      customHasPass = Boolean(result.customProxy.hasPassword)
      customTls = Boolean(result.customProxy.tls)
      customPass = ''
    }
    if (!coreDirty && result.coreSettings) {
      coreDraft = {
        ...defaultCoreSettings(result.platform === 'android'),
        ...result.coreSettings
      }
    }
  }

  async function talk<T>(command: string, payload: unknown = null) {
    return invoke<T>('agent_command', { command, data: payload })
  }

  async function loadDesktopSettings() {
    try {
      desktop = await talk<DesktopSettings>('desktop-settings-get')
    } catch { /* non-Windows */ }
  }

  const busyLabels: Record<string, string> = {
    connect: 'Подключение…',
    start: 'Запуск агента…',
    sync: 'Синхронизация…',
    'windows-tun': 'Переключение TUN…',
    'install-tun-task': 'Установка службы HomeProxy…',
    'install-agent-service': 'Установка службы HomeProxy…',
    'uninstall-agent-service': 'Удаление службы HomeProxy…',
    'proxy-settings': 'Применение настроек…',
    'save-core-settings': 'Применение настроек ядра…',
    'save-custom-proxy': 'Сохранение прокси…',
    'set-config-mode': 'Смена источника…',
    disconnect: 'Отключение…',
    explain: 'Проверка маршрута…',
    'list-apps': 'Поиск приложений…'
  }

  function formatMb(bytes?: number | null): string {
    if (bytes == null || bytes < 0) return '0.0 МБ'
    return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`
  }

  function applyUpdateStatus(result: Update) {
    update = result
    if (result.progress && !updateBusy) {
      updateProgress = result.progress
    }
  }

  function dismissUpdateBanner() {
    const version = update?.offer?.version
    if (!version) return
    dismissedUpdateVersion = version
    try { localStorage.setItem('hp_dismissed_update', version) } catch { /* ignore */ }
  }

  async function installBrowserUpdate() {
    if (browserUpdateBusy) return
    browserUpdateBusy = true
    error = ''
    try {
      const res = await talk<{ updated?: boolean; alreadyLatest?: boolean; version?: string; path?: string }>('install-browser-update', {})
      const refreshed = await talk<Status>('status')
      data = refreshed
      syncForms(refreshed)
      if (res.updated) {
        notify(`Расширение v${res.version ?? ''} установлено в папку агента`, 'success')
      } else if (res.alreadyLatest) {
        notify(`В папке агента уже установлена актуальная версия v${res.version ?? ''}`, 'info')
      }
    } catch (failure) {
      error = String(failure)
    } finally {
      browserUpdateBusy = false
    }
  }

  async function openBrowserExtensionFolder() {
    try {
      await invoke('open_browser_extension_folder')
    } catch (failure) {
      error = String(failure)
    }
  }

  async function saveCoreSettingsForm(event: SubmitEvent) {
    event.preventDefault()
    await run('save-core-settings', {
      ...coreDraft,
      tunMtu: Number(coreDraft.tunMtu),
      sniffTimeoutMs: Number(coreDraft.sniffTimeoutMs),
      tcpKeepAliveSec: Number(coreDraft.tcpKeepAliveSec),
      tcpKeepAliveIntervalSec: Number(coreDraft.tcpKeepAliveIntervalSec),
      connectTimeoutSec: Number(coreDraft.connectTimeoutSec),
      dnsCacheCapacity: Number(coreDraft.dnsCacheCapacity),
      probeIntervalSec: Number(coreDraft.probeIntervalSec),
      probeTimeoutMs: Number(coreDraft.probeTimeoutMs),
      probeFailuresThreshold: Number(coreDraft.probeFailuresThreshold),
      syncIntervalSec: Number(coreDraft.syncIntervalSec),
      bootstrapDns: coreDraft.bootstrapDns.trim(),
      probeUrl: coreDraft.probeUrl.trim()
    })
    if (!error) {
      coreDirty = false
      notify('Настройки ядра и агента применены', 'success')
    }
  }

  function resetCoreSettingsForm() {
    coreDraft = defaultCoreSettings(android)
    coreDirty = true
  }

  function copyBrowserExtDir() {
    const dir = data?.browserExtensionDir
    if (!dir) return
    void navigator.clipboard.writeText(dir).then(() => {
      notify('Путь к папке расширения скопирован', 'success')
    }).catch(() => {})
  }

  async function runUpdate(command: string, payload: unknown = null) {
    if (command === 'update-confirm') {
      if (busy || updateBusy) return
      busy = true
      busyLabel = 'Установка обновления…'
      updateBusy = true
      updateProgress = { stage: 'extracting', percent: null, message: 'Подготовка обновления…' }
    } else {
      if (updateBusy) return
      updateBusy = true
      if (command === 'update-check') {
        if (update) update.offer = null
        updateProgress = { stage: 'checking', percent: null, message: 'Проверка обновлений…' }
      } else if (command === 'update-install') {
        updateProgress = {
          stage: 'downloading',
          percent: 0,
          downloaded: 0,
          total: update?.offer?.size ?? null,
          message: 'Загрузка обновления…'
        }
      }
    }
    error = ''
    let pollTimer: ReturnType<typeof setInterval> | null = null
    let resultUpdate: Update | null = null
    if (android && command === 'update-install') {
      pollTimer = setInterval(() => {
        void talk<Update>('update-status').then(applyUpdateStatus).catch(() => {})
      }, 400)
    }
    try {
      if (command === 'update-permission' || command === 'update-confirm') {
        await talk(command)
      } else {
        resultUpdate = await talk<Update>(command, payload)
        applyUpdateStatus(resultUpdate)
      }
    } catch (failure) {
      error = String(failure)
    } finally {
      if (pollTimer) clearInterval(pollTimer)
      updateBusy = false
      updateProgress = null
      if (command === 'update-confirm') {
        busy = false
        busyLabel = ''
      }
    }
    if (android && command === 'update-install' && resultUpdate?.confirm) {
      void runUpdate('update-confirm')
    }
  }

  async function run(command: string, payload: unknown = null) {
    if (command.startsWith('update-')) {
      return runUpdate(command, payload)
    }
    if (busy) return
    busy = true
    busyLabel = busyLabels[command] ?? 'Выполнение…'
    error = ''
    try {
      if (command === 'explain') {
        explanation = await talk('explain', payload)
      } else if (command === 'list-apps') {
        apps = await talk('list-apps')
      } else if (command === 'vpn-settings') {
        await talk('vpn-settings')
      } else if (command === 'recent-domains') {
        recentDomains = (await talk<{ domains: RecentDomain[] }>(command)).domains
      } else if (command === 'clear-recent-domains') {
        recentDomains = (await talk<{ domains: RecentDomain[] }>(command)).domains
        selectedDomains = []
      } else if (command === 'desktop-settings-set') {
        desktop = await talk<DesktopSettings>(command, payload)
      } else if (command === 'install-tun-task' || command === 'install-agent-service') {
        const res = await talk<{ tunTaskInstalled: boolean; agentServiceInstalled?: boolean; agentServiceRunning?: boolean }>(command)
        if (desktop) {
          desktop = {
            ...desktop,
            tunTaskInstalled: res.tunTaskInstalled,
            agentServiceInstalled: res.agentServiceInstalled,
            agentServiceRunning: res.agentServiceRunning
          }
        } else {
          await loadDesktopSettings()
        }
        const fresh = await talk<Status>('status').catch(() => null)
        if (fresh) {
          data = fresh
          syncForms(fresh)
        }
        notify('Служба HomeProxy настроена (ранний старт без UAC)', 'success')
      } else if (command === 'uninstall-agent-service') {
        const res = await talk<{ tunTaskInstalled: boolean; agentServiceInstalled?: boolean; agentServiceRunning?: boolean }>(command)
        if (desktop) {
          desktop = {
            ...desktop,
            tunTaskInstalled: res.tunTaskInstalled,
            agentServiceInstalled: res.agentServiceInstalled,
            agentServiceRunning: res.agentServiceRunning
          }
        } else {
          await loadDesktopSettings()
        }
        const fresh = await talk<Status>('status').catch(() => null)
        if (fresh) {
          data = fresh
          syncForms(fresh)
        }
        notify('Служба HomeProxy удалена', 'info')
      } else {
        if (command === 'start') await invoke('start_agent')
        const result = await talk<Status>(command === 'start' ? 'status' : command, payload)
        data = result
        if (command === 'proxy-settings') proxyDirty = false
        if (command === 'save-custom-proxy') customDirty = false
        if (command === 'save-core-settings') coreDirty = false
        syncForms(result)
        if (result.windows && (!desktop || command === 'windows-tun')) void loadDesktopSettings()
        if (command === 'connect') {
          link = ''
          showOnboarding = false
          tab = 'home'
          notify('Конфигурация получена по подписке', 'success')
        }
      }
    } catch (failure) {
      error = String(failure)
    } finally {
      busy = false
      busyLabel = ''
    }
  }

  function enqueueQuickStatus(
    command: string,
    payload: unknown,
    applyOptimistic: () => void,
    successMsg?: string
  ): Promise<void> {
    if (busy) return Promise.resolve()
    applyOptimistic()
    error = ''

    if (command === 'quick-mode') {
      const seq = ++quickModeSeq
      pendingQuickMode = { seq, payload, successMsg }
      if (quickModeInFlight) return quickChain
      quickModeInFlight = true
      pendingQuick += 1
      const taskPromise = quickChain.then(async () => {
        let result: Status | null = null
        let lastSuccessMsg: string | undefined
        let failed = false
        try {
          while (pendingQuickMode) {
            const nextItem = pendingQuickMode
            pendingQuickMode = null
            lastSuccessMsg = nextItem.successMsg
            result = await talk<Status>('quick-mode', nextItem.payload)
          }
        } catch (failure) {
          failed = true
          error = String(failure)
        } finally {
          quickModeInFlight = false
          pendingQuick = Math.max(0, pendingQuick - 1)
          if (pendingQuick === 0 && !pendingQuickMode) {
            if (failed) {
              try {
                const fresh = await talk<Status>('status')
                data = fresh
                syncForms(fresh)
              } catch { /* ignore */ }
            } else if (result && seq <= quickModeSeq) {
              data = result
              syncForms(result)
              if (lastSuccessMsg) notify(lastSuccessMsg, 'success')
            }
          }
        }
      })
      quickChain = taskPromise.catch(() => {})
      return taskPromise
    }

    if (command === 'select-proxy') {
      const seq = ++quickSelectSeq
      pendingQuickSelect = { seq, payload }
      if (quickSelectInFlight) return quickChain
      quickSelectInFlight = true
      pendingQuick += 1
      const taskPromise = quickChain.then(async () => {
        let result: Status | null = null
        let failed = false
        try {
          while (pendingQuickSelect) {
            const nextItem = pendingQuickSelect
            pendingQuickSelect = null
            await talk('select-proxy', nextItem.payload)
          }
          if (pendingQuick === 1) {
            result = await talk<Status>('status')
          }
        } catch (failure) {
          failed = true
          error = String(failure)
        } finally {
          quickSelectInFlight = false
          pendingQuick = Math.max(0, pendingQuick - 1)
          if (pendingQuick === 0 && !pendingQuickSelect) {
            if (failed) {
              try {
                const fresh = await talk<Status>('status')
                data = fresh
                syncForms(fresh)
              } catch { /* ignore */ }
            } else if (result) {
              data = result
              syncForms(result)
            }
          }
        }
      })
      quickChain = taskPromise.catch(() => {})
      return taskPromise
    }

    pendingQuick += 1
    const taskPromise = quickChain.then(async () => {
      let result: Status | null = null
      let failed = false
      try {
        result = await talk<Status>(command, payload)
      } catch (failure) {
        failed = true
        error = String(failure)
      } finally {
        pendingQuick = Math.max(0, pendingQuick - 1)
        if (pendingQuick === 0) {
          if (failed) {
            try {
              const fresh = await talk<Status>('status')
              data = fresh
              syncForms(fresh)
            } catch { /* ignore */ }
          } else if (result) {
            data = result
            syncForms(result)
            if (successMsg) notify(successMsg, 'success')
          }
        }
      }
    })
    quickChain = taskPromise.catch(() => {})
    return taskPromise
  }

  function enqueueQuickDesktop(
    payload: Record<string, unknown>,
    applyOptimistic: () => void
  ): Promise<void> {
    if (busy) return Promise.resolve()
    applyOptimistic()
    error = ''
    pendingQuick += 1
    const taskPromise = quickChain.then(async () => {
      let result: DesktopSettings | null = null
      let failed = false
      try {
        result = await talk<DesktopSettings>('desktop-settings-set', payload)
      } catch (failure) {
        failed = true
        error = String(failure)
      } finally {
        pendingQuick = Math.max(0, pendingQuick - 1)
        if (pendingQuick === 0) {
          if (failed) {
            await loadDesktopSettings()
          } else if (result) {
            desktop = result
          }
        }
      }
    })
    quickChain = taskPromise.catch(() => {})
    return taskPromise
  }

  function routePillClass(act: Action): string {
    if (act === 'BLOCK') return 'block'
    if (act === 'LOCAL_DIRECT' || act === 'SERVER_DIRECT') return 'direct'
    return 'proxy'
  }

  function routeLabel(act: Action): string {
    if (act === 'PROXY') return 'Прокси'
    if (act === 'LOCAL_DIRECT') return 'Прямой'
    if (act === 'SERVER_DIRECT') return 'Сервер'
    if (act === 'BLOCK') return 'Блок'
    return actionNames[act] ?? act
  }

  function candidateTitle(cand?: Candidate | null): string {
    if (!cand) return 'Поиск узла…'
    if (cand.tag === 'home') {
      return isLocalServerLinked ? 'Туннель этого сервера' : 'Через HomeProxy Server'
    }
    return cand.name
  }

  function candidateSubtitle(cand: Candidate): string {
    if (cand.tag === 'home') {
      return isLocalServerLinked
        ? 'Резервный канал через локальный сервер'
        : 'Зашифрованный туннель · VLESS'
    }
    return 'Прямой прокси-узел · HTTP'
  }

  function applyOptimisticMode(mode: RoutingMode, baseRoute: AutoBaseRoute) {
    if (!data) return
    const nextProfile: Profile = mode === 'auto'
      ? (baseRoute === 'proxy' ? 'AUTO' : 'DIRECT_INTERNET')
      : mode === 'all'
        ? 'AUTO'
        : data.profile
    data = {
      ...data,
      enabled: mode !== 'off',
      routingMode: mode,
      autoBaseRoute: baseRoute,
      profile: nextProfile
    }
  }

  async function togglePower() {
    if (!data || data.alwaysOn) return
    const nextMode: RoutingMode = routingMode === 'off' ? 'auto' : 'off'
    await enqueueQuickStatus(
      'quick-mode',
      { mode: nextMode, baseRoute: autoBaseRoute },
      () => applyOptimisticMode(nextMode, autoBaseRoute),
      nextMode === 'off' ? 'Отключено' : 'Включено (Авто)'
    )
  }

  async function setMode(mode: RoutingMode) {
    await enqueueQuickStatus(
      'quick-mode',
      { mode, baseRoute: autoBaseRoute },
      () => applyOptimisticMode(mode, autoBaseRoute)
    )
  }

  async function setBaseRoute(base: AutoBaseRoute) {
    const label = base === 'auto' ? 'Авто-обход' : base === 'direct' ? 'Прямой' : 'Через прокси'
    await enqueueQuickStatus(
      'quick-mode',
      { mode: 'auto', baseRoute: base },
      () => applyOptimisticMode('auto', base),
      `Основной трафик: ${label}`
    )
  }

  function selectProxyNode(tag: string) {
    void enqueueQuickStatus('select-proxy', { tag }, () => {
      if (data) data = { ...data, route: { ...data.route, selected: tag } }
    })
  }

  async function saveCustomProxyForm(finishOnboardingFlow = false) {
    await run('save-custom-proxy', {
      protocol: customProto,
      host: customHost,
      port: Number(customPort),
      username: customUser,
      password: customPass,
      keepPassword: customHasPass && customPass === '',
      tls: customProto === 'VLESS' ? true : customTls
    })
    if (!error) {
      if (finishOnboardingFlow) {
        showOnboarding = false
        tab = 'home'
      }
      notify('Свой прокси настроен', 'success')
    }
  }

  function copyProxyAddress() {
    const addr = `${data?.proxyListen?.bind ?? '127.0.0.1'}:${data?.proxyPort ?? 17770}`
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(addr).catch(() => {})
    }
    notify(`Скопировано: ${addr}`, 'success')
  }

  function openAddResourceModal() {
    appSearch = ''
    customExePath = ''
    newResName = ''
    newResAddr = ''
    newResStorage = 'local'
    newResRoute = 'PROXY'
    void run('list-apps')
    resourceModal?.showModal()
  }

  function patchGroupsList(list: ServiceGroup[] | null | undefined, group: ServiceGroup): ServiceGroup[] {
    const items = list ?? []
    if (group.id) {
      const idx = items.findIndex(g => g.id === group.id)
      if (idx >= 0) return items.map((g, i) => i === idx ? group : g)
    }
    const filtered = items.filter(g => g.name.toLowerCase() !== group.name.toLowerCase())
    return [group, ...filtered]
  }

  async function saveGroup(group: ServiceGroup, storage: 'local' | 'global', msgText?: string) {
    const cmd = storage === 'local' ? 'save-local-group' : 'save-shared-group'
    await enqueueQuickStatus(cmd, group, () => {
      if (!data) return
      if (storage === 'local') {
        data = { ...data, localGroups: patchGroupsList(data.localGroups, group) }
      } else {
        data = { ...data, remoteGroups: patchGroupsList(data.remoteGroups, group) }
      }
    }, msgText)
  }

  async function addResourceFromApp(app: Application) {
    const entryKind: RuleKind = android ? 'package' : 'process'
    const newGroup: ServiceGroup = {
      name: app.name,
      action: 'PROXY',
      enabled: true,
      entries: [{ kind: entryKind, pattern: app.path, enabled: true }]
    }
    await saveGroup(newGroup, 'local', `Добавлено приложение: ${app.name}`)
    if (!error) {
      resourceModal?.close()
      const created = data?.localGroups?.find(g => g.name.toLowerCase() === app.name.toLowerCase())
      if (created?.id) expandedGroupKey = 'local:' + created.id
    }
  }

  async function addResourceFromExePath() {
    const fullPath = customExePath.trim()
    if (!fullPath) return
    const exe = fullPath.split('\\').pop()?.split('/').pop() || fullPath
    const name = exe.replace(/\.exe$/i, '') || exe
    const newGroup: ServiceGroup = {
      name,
      action: 'PROXY',
      enabled: true,
      entries: [{ kind: 'process', pattern: fullPath, enabled: true }]
    }
    await saveGroup(newGroup, 'local', `Добавлен процесс: ${exe}`)
    if (!error) {
      resourceModal?.close()
      const created = data?.localGroups?.find(g => g.name.toLowerCase() === name.toLowerCase())
      if (created?.id) expandedGroupKey = 'local:' + created.id
    }
  }

  async function confirmCustomResource(event: SubmitEvent) {
    event.preventDefault()
    const name = newResName.trim()
    if (!name) return
    const rawItems = (newResAddr.trim() || name).split(',').map(x => x.trim()).filter(Boolean)
    const seen = new Set<string>()
    const entries: ServiceGroupEntry[] = []
    for (const item of rawItems) {
      const parsed = detectEntryKind(item, { android })
      if (!parsed.pattern) continue
      const key = `${parsed.kind}:${parsed.pattern.toLowerCase()}`
      if (seen.has(key)) continue
      seen.add(key)
      entries.push({ ...parsed, enabled: true })
    }
    if (!entries.length) return
    const storage = newResStorage === 'global' && data?.canEditGlobal ? 'global' : 'local'
    await saveGroup({
      name,
      action: newResRoute,
      enabled: true,
      entries
    }, storage, `Ресурс «${name}» добавлен`)
    if (!error) {
      resourceModal?.close()
    }
  }

  async function moveGroupStorage(group: ServiceGroup, currentStorage: 'local' | 'global') {
    if (!data?.canEditGlobal) return
    const target = currentStorage === 'local' ? 'global' : 'local'
    const clone: ServiceGroup = {
      name: group.name,
      action: group.action,
      enabled: group.enabled,
      entries: group.entries.map(e => ({ kind: e.kind, pattern: e.pattern, enabled: e.enabled !== false }))
    }
    await saveGroup(clone, target)
    if (!error && group.id) {
      await run(currentStorage === 'local' ? 'delete-local-group' : 'delete-shared-group', { id: group.id })
      notify(`«${group.name}» перемещён в ${target === 'global' ? 'Общие' : 'Локальные'}`, 'success')
    }
  }

  async function deleteGroup(group: ServiceGroup, storage: 'local' | 'global') {
    if (!group.id) return
    await enqueueQuickStatus(
      storage === 'local' ? 'delete-local-group' : 'delete-shared-group',
      { id: group.id },
      () => {
        if (!data) return
        if (storage === 'local') {
          data = { ...data, localGroups: (data.localGroups ?? []).filter(g => g.id !== group.id) }
        } else {
          data = { ...data, remoteGroups: (data.remoteGroups ?? []).filter(g => g.id !== group.id) }
        }
      },
      'Ресурс удалён'
    )
  }

  async function addInlineItem(group: ServiceGroup, storage: 'local' | 'global', key: string) {
    const raw = (inlineEntryInputs[key] ?? '').trim()
    if (!raw) return
    const parsed = detectEntryKind(raw, { android })
    if (!parsed.pattern) return
    if (group.entries.some(e => e.kind === parsed.kind && e.pattern.toLowerCase() === parsed.pattern.toLowerCase())) {
      notify('Такой адрес уже есть в группе', 'warn')
      return
    }
    const updated: ServiceGroup = {
      ...group,
      entries: [...group.entries, { kind: parsed.kind, pattern: parsed.pattern, enabled: true }]
    }
    await saveGroup(updated, storage, `Добавлено в «${group.name}»: ${formatEntryDisplay(parsed)}`)
    if (!error) inlineEntryInputs = { ...inlineEntryInputs, [key]: '' }
  }

  async function addSelectedLiveDomains() {
    if (!selectedDomains.length) return
    const group: ServiceGroup = {
      name: selectedDomains[0],
      action: 'PROXY',
      enabled: true,
      entries: selectedDomains.map(d => ({ kind: 'suffix', pattern: d, enabled: true }))
    }
    await saveGroup(group, 'local', `Создан ресурс из ${selectedDomains.length} доменов`)
    if (!error) {
      selectedDomains = []
      androidResSub = 'groups'
    }
  }

  function toggleDomainSelection(domain: string, checked: boolean) {
    if (checked) {
      if (!selectedDomains.includes(domain)) selectedDomains = [...selectedDomains, domain]
    } else {
      selectedDomains = selectedDomains.filter(item => item !== domain)
    }
  }

  function toggleRuleEnabled(rule: Rule) {
    const nextEnabled = rule.enabled === false
    const patch = (list: Rule[] | null | undefined) => (list ?? []).map(r =>
      r.kind === rule.kind && r.pattern === rule.pattern && r.id === rule.id
        ? { ...r, enabled: nextEnabled }
        : r
    )
    if (!rule.id) {
      void enqueueQuickStatus('local-rule', { ...rule, enabled: nextEnabled }, () => {
        if (data) data = { ...data, rules: patch(data.rules) }
      })
    } else if (rule.userId && !rule.locked) {
      void enqueueQuickStatus('personal-rule', { ...rule, enabled: nextEnabled }, () => {
        if (data) data = { ...data, remoteRules: patch(data.remoteRules) }
      })
    }
  }

  function removeRule(rule: Rule) {
    const drop = (list: Rule[] | null | undefined) => (list ?? []).filter(r =>
      !(r.kind === rule.kind && r.pattern === rule.pattern && r.id === rule.id)
    )
    if (!rule.id) {
      void enqueueQuickStatus('local-rule', { ...rule, action: 'INHERIT' }, () => {
        if (data) data = { ...data, rules: drop(data.rules) }
      })
    } else if (rule.userId && !rule.locked) {
      void enqueueQuickStatus('delete-personal-rule', { id: rule.id }, () => {
        if (data) data = { ...data, remoteRules: drop(data.remoteRules) }
      })
    }
  }

  function saveProxySettings(event?: SubmitEvent) {
    event?.preventDefault()
    void run('proxy-settings', {
      bind: proxyBind,
      port: Number(proxyPortInput),
      username: proxyUser,
      password: proxyPass,
      keepPassword: proxyHasPass && proxyPass === ''
    }).then(() => {
      if (!error) notify('Параметры локального прокси сохранены', 'success')
    })
  }

  function updateExclusion(event: SubmitEvent) {
    event.preventDefault()
    const name = exclusionPackage.trim()
    if (!canExclude || !name || excludedApps.includes(name)) return
    void run('vpn-exclusion', { package: name, excluded: true }).then(() => {
      if (excludedApps.includes(name)) exclusionPackage = ''
    })
  }

  async function syncAgentAfterServerChange() {
    if (busy || !isServerMode) return
    try {
      const updated = await talk<Status>('sync')
      data = updated
      syncForms(updated)
    } catch { /* ignore */ }
  }

  async function silentSync() {
    if (busy || pendingQuick > 0 || android || !data?.linked) return
    const now = Date.now()
    if (now - lastSilentSyncAt < 3000) return
    lastSilentSyncAt = now
    try {
      const updated = await talk<Status>('sync')
      if (!busy && pendingQuick === 0) {
        data = updated
        syncForms(updated)
      }
    } catch { /* ignore */ }
  }

  function routeBadgeLabel(route: string): string {
    if (route === 'PROXY') return 'Прокси'
    if (route === 'DIRECT') return 'Прямой'
    if (route === 'SERVER_DIRECT') return 'Сервер'
    if (route === 'BLOCK') return 'Блок'
    return route
  }

  function routeBadgeClass(route: string): string {
    if (route === 'BLOCK') return 'block'
    if (route === 'DIRECT' || route === 'SERVER_DIRECT') return 'direct'
    return 'proxy'
  }

  async function loadLogs(silent = false) {
    if (android) return
    if (!silent) logsLoading = true
    try {
      logsData = await talk<LogsPayload>('logs', { limit: 250 })
    } catch (failure) {
      if (!silent) error = String(failure)
    } finally {
      if (!silent) logsLoading = false
    }
  }

  async function clearLogs() {
    if (android || busy) return
    try {
      await talk('logs-clear')
      await loadLogs(true)
      notify('Логи очищены', 'info')
    } catch (failure) {
      error = String(failure)
    }
  }

  async function copyLogsForAi() {
    await loadLogs(true)
    const activeLines = (logsData?.active ?? []).map(c => {
      const target = c.host ? `${c.host} (${c.destination || '-'})` : (c.destination || '-')
      const proc = c.process ? ` | proc=${c.process}` : ''
      const rule = c.rule ? ` | rule=${c.rule}` : ''
      return `ACTIVE ${c.route} (${c.outbound}) | ${target}${proc}${rule}`
    })
    const tail = (logsData?.lines ?? []).slice(-120)
    const report = [
      `HomeProxy Diagnostics`,
      `mode=${appMode ?? 'unknown'} tun=${Boolean(data?.tun)} routing=${routingMode} base=${autoBaseRoute} rev=${data?.revision ?? 'none'} online=${Boolean(data?.online)} selected=${data?.route?.selected ?? 'none'}`,
      `log_file=${logsData?.path || data?.logPath || 'unavailable'}`,
      data?.error ? `agent_error=${data.error}` : '',
      '',
      `=== ACTIVE CONNECTIONS (${activeLines.length}) ===`,
      ...(activeLines.length ? activeLines : ['(none)']),
      '',
      `=== AGENT LOG TAIL (${tail.length}) ===`,
      ...(tail.length ? tail : ['(empty)'])
    ].filter(Boolean).join('\n')
    try {
      await navigator.clipboard.writeText(report)
      notify('Логи скопированы для AI', 'success')
    } catch {
      notify('Не удалось скопировать в буфер', 'warn')
    }
  }

  async function openLogsFolder() {
    try {
      await invoke('open_logs_folder')
    } catch (failure) {
      error = String(failure)
    }
  }

  async function handleLocalLink(force: boolean) {
    if (busy) return
    busy = true
    busyLabel = 'Подключение к серверу…'
    error = ''
    try {
      const res = await linkLocalAgent(force)
      if (res.agentStatus) {
        data = res.agentStatus as Status
        syncForms(data)
      }
      if (res.status === 'linked_local') {
        notify('Этот ПК подключён к локальному серверу', 'success')
        adminRef?.silentRefresh()
      } else if (res.status === 'already_linked_local') {
        notify('Связь с локальным сервером активна', 'success')
      } else if (res.status === 'linked_remote') {
        notify('Сервер запущен. Этот ПК подключён к внешнему серверу', 'info')
      }
    } catch (failure) {
      error = String(failure)
    } finally {
      busy = false
      busyLabel = ''
    }
  }

  async function switchAppMode(target: 'agent' | 'server') {
    if (busy) return
    if (target === 'server' && !desktop?.serverBinaryAvailable) {
      error = 'Поместите homeproxy-server.exe рядом с homeproxy-desktop.exe'
      return
    }
    busy = true
    busyLabel = 'Переключение режима…'
    error = ''
    try {
      desktop = await talk<DesktopSettings>('desktop-settings-set', { appMode: target })
      if (target === 'server') {
        showOnboarding = false
        tab = 'home'
        const res = await linkLocalAgent(false)
        if (res.agentStatus) {
          data = res.agentStatus as Status
          syncForms(data)
        }
        if (res.status === 'linked_local') {
          notify('Сервер запущен, этот ПК подключён к локальному серверу', 'success')
        } else if (res.status === 'linked_remote') {
          notify('Сервер запущен. Этот ПК пока подключён к внешнему серверу', 'info')
        } else {
          notify('Режим «Сервер + Агент» включён', 'success')
        }
      } else {
        await stopDesktopServer().catch(() => {})
        serverHealthOk = null
        serverProxiesCount = null
        if (isLocalServerLinked) {
          const result = await talk<Status>('disconnect')
          data = result
          syncForms(result)
        }
        if (tab.startsWith('srv-')) tab = 'home'
        if (settingsTab === 'server') settingsTab = 'general'
        notify('Режим «Агент» включён', 'info')
      }
    } catch (failure) {
      error = String(failure)
    } finally {
      busy = false
      busyLabel = ''
    }
  }

  async function restartServerFromDesktop() {
    if (busy) return
    busy = true
    busyLabel = 'Перезапуск сервера…'
    error = ''
    try {
      await restartDesktopServer()
      adminRef?.refresh()
      await syncAgentAfterServerChange()
      notify('Сервер перезапущен', 'success')
    } catch (failure) {
      error = String(failure)
    } finally {
      busy = false
      busyLabel = ''
    }
  }

  async function bootstrapAgent() {
    starting = true
    error = ''
    try {
      await loadDesktopSettings()
      let result: Status | undefined
      try {
        result = await talk<Status>('status')
      } catch (firstErr) {
        if (desktop) {
          await invoke('start_agent')
          result = await talk<Status>('status')
        } else {
          throw firstErr
        }
      }
      if (result) {
        data = result
        syncForms(result)
        if (result.linked && !android) void silentSync()
      }
    } catch (failure) {
      error = String(failure)
    } finally {
      starting = false
    }
  }

  onMount(() => {
    try {
      dismissedUpdateVersion = localStorage.getItem('hp_dismissed_update') || ''
    } catch { /* ignore */ }
    void bootstrapAgent()
    void refreshProxyEnvWarnings()
    void talk<Update>('update-status').then(applyUpdateStatus).catch(() => {})
    const androidInitialCheck = setTimeout(() => {
      if (android) {
        void talk<Update>('update-check', { channel }).then(applyUpdateStatus).catch(() => {})
      }
    }, 5000)
    const periodicUpdateTimer = setInterval(() => {
      if (android || !data?.windows) {
        void talk<Update>('update-check', { channel }).then(applyUpdateStatus).catch(() => {})
      } else {
        void talk<Update>('update-status').then(applyUpdateStatus).catch(() => {})
      }
    }, 4 * 3600 * 1000)
    let stopListen: (() => void) | undefined
    let stopUpdateListen: (() => void) | undefined
    let stopUpdateStatusListen: (() => void) | undefined
    void listen<Status>('agent-updated', event => {
      if (!busy && pendingQuick === 0 && event.payload) {
        if (agentUnreachable) error = ''
        data = event.payload
        syncForms(event.payload)
      }
    }).then(fn => { stopListen = fn }).catch(err => {
      console.warn('agent-updated listen failed', err)
    })
    void listen<UpdateProgress>('update-progress', event => {
      if (!event.payload) return
      if (event.payload.stage === 'idle') {
        if (!updateBusy) updateProgress = null
      } else {
        updateProgress = event.payload
      }
    }).then(fn => { stopUpdateListen = fn }).catch(err => {
      console.warn('update-progress listen failed', err)
    })
    void listen<Update>('update-status-changed', event => {
      if (event.payload) applyUpdateStatus(event.payload)
    }).then(fn => { stopUpdateStatusListen = fn }).catch(err => {
      console.warn('update-status-changed listen failed', err)
    })

    let refreshInFlight = false
    let statusFailures = 0

    function refresh() {
      if (starting) return
      if (!busy && !refreshInFlight && pendingQuick === 0 && (!data || data.linked || android || configMode === 'custom' || isServerMode)) {
        refreshInFlight = true
        void talk<Status>('status').then(value => {
          statusFailures = 0
          if (busy || pendingQuick > 0) return
          if (!data || agentUnreachable) error = ''
          data = value
          syncForms(value)
          if (value.windows && !desktop) void loadDesktopSettings()
        }).catch(() => {
          if (busy || pendingQuick > 0) return
          statusFailures += 1
          if (statusFailures < 2) return
          if (!android && Date.now() - lastAutoStartAt >= 12_000) {
            lastAutoStartAt = Date.now()
            void invoke('start_agent').then(() => talk<Status>('status')).then(value => {
              statusFailures = 0
              if (busy || pendingQuick > 0) return
              error = ''
              data = value
              syncForms(value)
              if (value.windows && !desktop) void loadDesktopSettings()
            }).catch(() => {
              if (data?.linked || isServerMode) error = 'Локальный агент недоступен'
            })
          } else if (data?.linked || android || isServerMode) {
            error = 'Локальный агент недоступен'
          }
        }).finally(() => {
          refreshInFlight = false
        })
      }
      if (!busy && !updateBusy && (tab === 'settings' || needsSetup || update?.active || update?.confirm)) {
        void talk<Update>('update-status').then(applyUpdateStatus).catch(() => {})
      }
      if (!busy && !android && tab === 'logs') {
        void loadLogs(true)
      }
      if (!busy && android && tab === 'resources' && androidResSub === 'live') {
        void talk<{ domains: RecentDomain[] }>('recent-domains').then(value => recentDomains = value.domains).catch(() => {})
      }
    }

    function resumed() {
      if (!document.hidden) {
        refresh()
        if (!android && data?.linked && Date.now() - lastSilentSyncAt >= 10_000) {
          void silentSync()
        }
      }
    }
    const timer = setInterval(refresh, 4000)
    document.addEventListener('visibilitychange', resumed)
    window.addEventListener('focus', resumed)
    return () => {
      clearTimeout(androidInitialCheck)
      clearInterval(periodicUpdateTimer)
      clearInterval(timer)
      document.removeEventListener('visibilitychange', resumed)
      window.removeEventListener('focus', resumed)
      stopListen?.()
      stopUpdateListen?.()
      stopUpdateStatusListen?.()
    }
  })
</script>

{#snippet updateNoticeBanner()}
  {#if update?.offer && !update.paused && update.offer.version !== dismissedUpdateVersion}
    <div class="hp-update-banner between" role="status">
      <div class="flex min-0">
        <Download size={14} />
        <span>Доступно обновление <strong>v{update.offer.version}</strong></span>
      </div>
      <div class="flex">
        {#if update.confirm}
          <button type="button" class="primary small" disabled={updateBusy || busy} onclick={() => runUpdate('update-confirm')}>
            {updateBusy ? 'Установка…' : 'Перезапустить'}
          </button>
        {:else if update.allowed}
          <button type="button" class="primary small" disabled={updateBusy || busy} onclick={() => runUpdate('update-install', { channel: update?.offer?.channel ?? channel, version: update?.offer?.version })}>
            {updateBusy ? 'Загрузка…' : 'Обновить'}
          </button>
        {:else}
          <button type="button" class="small" disabled={updateBusy || busy} onclick={() => runUpdate('update-permission')}>Разрешить</button>
        {/if}
        <button type="button" class="small ghost" aria-label="Скрыть уведомление" onclick={dismissUpdateBanner}>
          <X size={14} />
        </button>
      </div>
    </div>
  {/if}
{/snippet}

{#snippet updatesCard()}
  <section class="hp-card stack">
    <div class="between">
      <div class="card-head">
        <span class="section-title">Обновления</span>
        <small class="mono muted">{update ? `v${update.installed}` : 'Проверка версии'}</small>
      </div>
      <button type="button" class="small" disabled={updateBusy || busy || update?.active} onclick={() => runUpdate('update-check', { channel })}>
        <RefreshCw size={13} /> {updateBusy && updateProgress?.stage === 'checking' ? 'Проверка…' : 'Проверить'}
      </button>
    </div>
    {#if updateBusy || updateProgress}
      <div class="hp-progress-box">
        <div class="hp-progress-meta">
          <span>{updateProgress?.message || 'Выполнение…'}</span>
          {#if updateProgress?.percent != null}
            <span class="mono">
              {updateProgress.percent}%{#if updateProgress.total} · {formatMb(updateProgress.downloaded)} / {formatMb(updateProgress.total)}{/if}
            </span>
          {/if}
        </div>
        <div class="hp-progress-track">
          <div
            class="hp-progress-fill"
            class:indeterminate={updateProgress?.percent == null}
            style:width={updateProgress?.percent != null ? `${updateProgress.percent}%` : undefined}
          ></div>
        </div>
      </div>
    {/if}
    {#if update?.paused}
      <p class="notice warning">Администратор приостановил обновления.</p>
    {:else if update?.notice}
      <p class="muted">{update.notice}</p>
    {/if}
    {#if update?.confirm}
      <div class="flex wrap">
        <button type="button" class="primary small" disabled={updateBusy || busy} onclick={() => runUpdate('update-confirm')}>
          {updateBusy ? 'Установка…' : 'Подтвердить установку'}
        </button>
        {#if android}
          <button type="button" class="small" disabled={updateBusy || busy} onclick={() => runUpdate('update-cancel')}>Отменить</button>
        {/if}
      </div>
    {:else if update?.active && android}
      <button type="button" class="small" disabled={updateBusy || busy} onclick={() => runUpdate('update-cancel')}>Сбросить установку</button>
    {:else if update?.offer?.channel === channel}
      <div class="between">
        <span>Доступна v{update.offer.version}</span>
        {#if update.allowed}
          <button type="button" class="primary small" disabled={updateBusy || busy} onclick={() => runUpdate('update-install', { channel, version: update?.offer?.version })}>
            <Download size={13} /> {updateBusy && updateProgress?.stage === 'downloading' ? 'Загрузка…' : 'Установить'}
          </button>
        {:else}
          <button type="button" class="small" disabled={updateBusy || busy} onclick={() => runUpdate('update-permission')}>Разрешить установку</button>
        {/if}
      </div>
    {/if}
  </section>
{/snippet}

{#if !data}
  <div class="shell-frame desktop-full">
    <main class="stage-center">
      <div class="onboarding-wrap stack">
        <section class="hp-card stack onboarding-card" style="width:100%">
          <div class="center-stack">
            <Brand title="" size={40} />
            {#if starting}
              <h1>Запуск HomeProxy…</h1>
              <p class="muted">Инициализация локального агента и фоновых служб.</p>
            {:else}
              <h1>Локальный агент</h1>
              <p class="muted">Агент продолжает обслуживать прокси после закрытия окна.</p>
            {/if}
          </div>
          {#if !starting}
            {#if error}<p class="notice error" role="alert">{error}</p>{/if}
            <button class="primary" disabled={busy} onclick={() => run('start')}>
              <CirclePower size={17} /> {busy ? 'Запуск…' : 'Повторить запуск'}
            </button>
          {/if}
        </section>
        {#if !starting && !android}
          <div class="flex center-row">
            <button type="button" class="small ghost" disabled={busy} onclick={() => { showSetupUpdates = !setupUpdatesOpen; if (!update) void run('update-status') }}>
              <Download size={14} /> Обновления{update?.offer ? ` (v${update.offer.version})` : update ? ` (v${update.installed})` : ''}
            </button>
          </div>
          {#if setupUpdatesOpen}
            {@render updatesCard()}
          {/if}
        {/if}
      </div>
    </main>
  </div>

{:else if needsSetup}
  <div class="shell-frame" class:desktop-full={!android} class:mobile-frame={android}>
    <header class="app-header between">
      <Brand title="HomeProxy" size={android ? 24 : 26} />
      {#if showOnboarding}
        <button type="button" class="small ghost" onclick={() => showOnboarding = false}>Закрыть</button>
      {/if}
    </header>
    <main class="stage-center">
      <div class="onboarding-wrap stack">
        {#if needsModeChoice && desktop}
          <div class="center-stack">
            <Brand title="" size={40} />
            <h1>Выбор режима работы</h1>
            <p class="muted">Режим можно изменить в любой момент в «Настройках»</p>
          </div>
          {#if error}<p class="notice error" role="alert">{error}</p>{/if}
          <div class="stack">
            <button
              type="button"
              class="hp-card choice-card between"
              disabled={busy || !desktop.serverBinaryAvailable}
              onclick={() => void switchAppMode('server')}
            >
              <span class="card-head">
                <strong>Сервер + Агент</strong>
                <small class="muted">
                  {desktop.serverBinaryAvailable
                    ? 'Запустить сервер на этом ПК для всех устройств и сразу подключить сам этот ПК через прокси'
                    : 'Недоступно: поместите homeproxy-server.exe рядом с приложением'}
                </small>
              </span>
              <ChevronRight size={16} />
            </button>
            <button
              type="button"
              class="hp-card choice-card between"
              disabled={busy}
              onclick={() => void switchAppMode('agent')}
            >
              <span class="card-head">
                <strong>Агент (клиент)</strong>
                <small class="muted">Подключить этот ПК к удалённому серверу по ссылке или к своему прокси</small>
              </span>
              <ChevronRight size={16} />
            </button>
          </div>
        {:else}
          <div class="center-stack">
            <Brand title="" size={40} />
            <h1>Первый запуск</h1>
            <p class="muted">Выберите способ подключения</p>
          </div>

          {@render updateNoticeBanner()}
          {#if error}<p class="notice error" role="alert">{error}</p>{/if}

          {#if onboardingStep === 'choose'}
            <div class="stack">
              <button type="button" class="hp-card choice-card between" onclick={() => onboardingStep = 'sub'}>
                <span class="card-head">
                  <strong>По подписке (ссылка)</strong>
                  <small class="muted">Получить прокси и общие ресурсы с сервера</small>
                </span>
                <ChevronRight size={16} />
              </button>
              <button type="button" class="hp-card choice-card between" onclick={() => onboardingStep = 'custom'}>
                <span class="card-head">
                  <strong>Свой прокси (без сервера)</strong>
                  <small class="muted">Ввести адрес, порт и логин вручную</small>
                </span>
                <ChevronRight size={16} />
              </button>
              {#if !android && desktop?.serverBinaryAvailable && !showOnboarding}
                <button type="button" class="small ghost" disabled={busy} onclick={() => void switchAppMode('server')}>
                  Запустить как «Сервер + Агент»
                </button>
              {/if}
            </div>
          {:else if onboardingStep === 'sub'}
          <form class="hp-card stack" onsubmit={e => { e.preventDefault(); void run('connect', { link }) }}>
            <span class="field-title">Вставьте ссылку подписки</span>
            <input type="password" class="mono" bind:value={link} required autocomplete="off" placeholder="sing-box://import-remote-profile?..." />
            <div class="flex">
              <button type="button" onclick={() => onboardingStep = 'choose'}>Назад</button>
              <button class="primary flex-1" disabled={busy || !link.trim()}>{busy ? 'Подключение…' : 'Подключить'}</button>
            </div>
          </form>
        {:else}
          <form class="hp-card stack" onsubmit={e => { e.preventDefault(); void saveCustomProxyForm(true) }}>
            <span class="field-title">Данные вашего прокси</span>
            <div class="proto-row">
              <select bind:value={customProto} onchange={() => customDirty = true}>
                <option value="HTTP">HTTP</option>
                <option value="SOCKS5">SOCKS5</option>
                <option value="VLESS">VLESS</option>
              </select>
              <input class="mono" bind:value={customHost} oninput={() => customDirty = true} placeholder="Сервер" required />
            </div>
            <div class="field-row">
              <input type="number" min="1" max="65535" class="mono" bind:value={customPort} oninput={() => customDirty = true} placeholder="Порт" required />
              <input class="mono" bind:value={customUser} oninput={() => customDirty = true} placeholder={customProto === 'VLESS' ? 'UUID' : 'Логин'} />
            </div>
            {#if customProto !== 'VLESS'}
              <input type="password" class="mono" bind:value={customPass} oninput={() => customDirty = true} placeholder={customHasPass ? 'Сохранён (оставьте пустым)' : 'Пароль'} />
            {/if}
            {#if customProto === 'HTTP'}
              <label class="check"><input type="checkbox" bind:checked={customTls} onchange={() => customDirty = true} /> TLS</label>
            {/if}
              <div class="flex">
                <button type="button" onclick={() => onboardingStep = 'choose'}>Назад</button>
                <button class="primary flex-1" disabled={busy}>Готово</button>
              </div>
            </form>
          {/if}
        {/if}

        <div class="flex center-row">
          {#if android}
            <button type="button" class="small ghost" disabled={busy} onclick={() => run('vpn-settings')}>
              <Settings size={14} /> Настройки VPN
            </button>
          {/if}
          <button type="button" class="small ghost" disabled={busy} onclick={() => { showSetupUpdates = !setupUpdatesOpen; if (!update) void run('update-status') }}>
            <Download size={14} /> Обновления{update?.offer ? ` (v${update.offer.version})` : update ? ` (v${update.installed})` : ''}
          </button>
        </div>
        {#if setupUpdatesOpen}
          {@render updatesCard()}
        {/if}
      </div>
    </main>
  </div>

{:else}
  <div class="shell-frame" class:desktop-shell={!android} class:mobile-frame={android}>
    {#if !android}
      <aside class="agent-aside">
        <div class="aside-brand">
          <Brand title="HomeProxy" caption={isServerMode ? 'Сервер + Агент' : 'Агент'} size={24} />
        </div>
        <nav class="aside-nav" aria-label="Разделы">
          {#if isServerMode}
            <span class="aside-group-label">Этот ПК</span>
            <button type="button" class:current={tab === 'home'} aria-current={tab === 'home' ? 'page' : undefined} onclick={() => tab = 'home'}>
              <Shield size={15} /> Главная
            </button>
            <button type="button" class:current={tab === 'resources'} aria-current={tab === 'resources' ? 'page' : undefined} onclick={() => tab = 'resources'}>
              <Layers size={15} /> Ресурсы ПК
            </button>

            <span class="aside-group-label">Сервер</span>
            <button type="button" class:current={tab === 'srv-overview'} aria-current={tab === 'srv-overview' ? 'page' : undefined} onclick={() => tab = 'srv-overview'}>
              <LayoutDashboard size={15} /> Обзор
            </button>
            <button type="button" class:current={tab === 'srv-resources'} aria-current={tab === 'srv-resources' ? 'page' : undefined} onclick={() => tab = 'srv-resources'}>
              <Globe size={15} /> Общие ресурсы
            </button>
            <button type="button" class:current={tab === 'srv-proxies'} aria-current={tab === 'srv-proxies' ? 'page' : undefined} onclick={() => tab = 'srv-proxies'}>
              <Router size={15} /> Прокси-узлы
            </button>
            <button type="button" class:current={tab === 'srv-access'} aria-current={tab === 'srv-access' ? 'page' : undefined} onclick={() => tab = 'srv-access'}>
              <KeyRound size={15} /> Доступ и ссылки
            </button>

            <span class="aside-group-label">Система</span>
            <button type="button" class:current={tab === 'logs'} aria-current={tab === 'logs' ? 'page' : undefined} onclick={() => { tab = 'logs'; void loadLogs() }}>
              <ScrollText size={15} /> Логи
            </button>
            <button type="button" class:current={tab === 'settings'} aria-current={tab === 'settings' ? 'page' : undefined} onclick={() => { tab = 'settings'; void run('update-status') }}>
              <Settings size={15} /> Настройки
              {#if update?.offer && !update.paused}<span class="nav-upd-dot" aria-label="Доступно обновление"></span>{/if}
            </button>
          {:else}
            <button type="button" class:current={tab === 'home'} aria-current={tab === 'home' ? 'page' : undefined} onclick={() => tab = 'home'}>
              <Shield size={15} /> Главная
            </button>
            <button type="button" class:current={tab === 'resources'} aria-current={tab === 'resources' ? 'page' : undefined} onclick={() => tab = 'resources'}>
              <Layers size={15} /> Ресурсы
            </button>
            <button type="button" class:current={tab === 'logs'} aria-current={tab === 'logs' ? 'page' : undefined} onclick={() => { tab = 'logs'; void loadLogs() }}>
              <ScrollText size={15} /> Логи
            </button>
            <button type="button" class:current={tab === 'settings'} aria-current={tab === 'settings' ? 'page' : undefined} onclick={() => { tab = 'settings'; void run('update-status') }}>
              <Settings size={15} /> Настройки
              {#if update?.offer && !update.paused}<span class="nav-upd-dot" aria-label="Доступно обновление"></span>{/if}
            </button>
          {/if}
        </nav>
        <div class="aside-footer stack">
          {#if isServerMode}
            <button
              type="button"
              class="tun-pill aside-tun"
              onclick={() => tab = 'srv-overview'}
              title="Открыть обзор сервера"
            >
              <span class="tun-dot" class:on={serverHealthOk === true}></span>
              <span>{serverHealthOk ? 'Сервер онлайн' : 'Запуск сервера…'}</span>
            </button>
          {/if}
          <button
            type="button"
            class="tun-pill aside-tun"
            disabled={busy || data.strict || (!data.revision && configMode !== 'custom')}
            onclick={() => run('windows-tun', { tun: !data?.tun })}
          >
            <span class="tun-dot" class:on={data.tun}></span>
            <span>TUN: {data.tun ? 'Вкл' : 'Выкл'}</span>
          </button>
          <button type="button" class="addr-copy aside-addr mono" title="Скопировать адрес прокси" onclick={copyProxyAddress}>
            <span>{data.proxyListen?.bind ?? '127.0.0.1'}:{data.proxyPort}</span>
            <Copy size={12} />
          </button>
        </div>
      </aside>
    {/if}

    <div class:agent-workspace={!android} class:mobile-workspace={android}>
      <header class="app-header between">
        {#if android}
          <Brand title="HomeProxy" size={24} />
        {:else}
          <div class="flex header-context">
            {#if isServerTab}
              <Server size={15} />
              <span>HomeProxy Server</span>
            {:else}
              <Shield size={15} />
              <span>{isServerMode ? 'Этот ПК · Агент' : 'HomeProxy Agent'}</span>
            {/if}
          </div>
        {/if}
        <div class="flex header-statuses">
          {#if busy && busyLabel}
            <span class="status-chip busy-chip">{busyLabel}</span>
          {/if}
          {#if isServerMode}
            <span class="status-chip">
              <span class="signal-bars" class:online={serverHealthOk === true} class:offline={serverHealthOk !== true}>
                {#if serverHealthOk}
                  <span class="signal-bars-graph"><span></span><span></span><span></span></span>
                  <span>Сервер онлайн</span>
                {:else}
                  <span class="signal-dot"></span>
                  <span>Сервер…</span>
                {/if}
              </span>
            </span>
          {/if}
          <span class="status-chip">
            {#if agentUnreachable}
              <span class="signal-bars offline">
                <span class="signal-dot"></span>
                <span>Агент недоступен</span>
              </span>
            {:else if configMode === 'custom'}
              <span class="signal-bars online">
                <span class="signal-bars-graph"><span></span><span></span><span></span></span>
                <span class="mono">{selectedCandidate?.latencyMs ? `Свой · ${selectedCandidate.latencyMs} ms` : 'Свой прокси'}</span>
              </span>
            {:else if data.online}
              <span class="signal-bars online">
                <span class="signal-bars-graph"><span></span><span></span><span></span></span>
                <span class="mono">{selectedProxyCandidate?.latencyMs ? `Агент · ${selectedProxyCandidate.latencyMs} ms` : 'Агент онлайн'}</span>
              </span>
            {:else}
              <span class="signal-bars offline">
                <span class="signal-dot"></span>
                <span>Агент автономно</span>
              </span>
            {/if}
          </span>
          {#if !android && isServerTab}
            <button type="button" class="small ghost" aria-label="Обновить данные сервера" title="Обновить данные сервера" onclick={() => adminRef?.refresh()}>
              <RefreshCw size={14} />
            </button>
          {/if}
        </div>
      </header>
      {#if busy || pendingQuick > 0 || updateBusy || updateProgress || starting}
        <div class="hp-top-progress" role="progressbar" aria-label="Выполнение операции">
          <div
            class="hp-top-progress-bar"
            class:indeterminate={updateProgress?.percent == null}
            style:width={updateProgress?.percent != null ? `${updateProgress.percent}%` : undefined}
          ></div>
        </div>
      {/if}

      <main class="stage-body stack" class:agent-content={!android}>
        {@render updateNoticeBanner()}
        {#if !android && !isServerTab}
          <div class="between page-title">
            <h1>{tabLabel}</h1>
            {#if tab === 'resources'}
              <button type="button" class="primary small" onclick={openAddResourceModal}>
                <Plus size={14} /> Добавить ресурс
              </button>
            {:else if tab === 'logs'}
              <div class="flex logs-actions">
                <button type="button" class="primary small" onclick={() => void copyLogsForAi()}>
                  <Copy size={14} /> Копировать для AI
                </button>
                {#if data.windows}
                  <button type="button" class="small" onclick={() => void openLogsFolder()}>
                    <FolderOpen size={14} /> Открыть папку
                  </button>
                {/if}
                <button type="button" class="small" disabled={logsLoading} onclick={() => void loadLogs()}>
                  <RefreshCw size={14} /> Обновить
                </button>
                <button type="button" class="small ghost danger" onclick={() => void clearLogs()}>
                  <Trash2 size={14} /> Очистить
                </button>
              </div>
            {/if}
          </div>
        {/if}
        {#if !isServerTab}
          {#if error}
            {#if !android && agentUnreachable}
              <div class="notice error between" role="alert">
                <span>{error}</span>
                <button type="button" class="small" disabled={busy || starting} onclick={() => void run('start')}>
                  Запустить агент
                </button>
              </div>
            {:else}
              <p class="notice error" role="alert">{error}</p>
            {/if}
          {/if}
          {#if data.error}<p class="notice warning" role="status">{data.error}</p>{/if}
          {#if data.tun && data.tunConflict}
            <p class="notice warning" role="status">
              Обнаружен другой активный TUN-адаптер ({data.tunConflict}). Отключите его, чтобы избежать конфликта DNS и маршрутов.
            </p>
          {/if}
          {#if !android && proxyEnvWarnings.length > 0}
            <div class="notice warning between" role="status">
              <span>
                Обнаружены локальные переменные прокси ({proxyEnvWarnings.map(w => `${w.name}=${w.value}`).join(', ')}).
                {#if proxyEnvWarnings.some(w => w.reason === 'conflicts')}
                  Они указывают на порт HomeProxy и могут конфликтовать с TUN.
                {:else}
                  Указанный локальный порт сейчас не отвечает.
                {/if}
              </span>
              <button type="button" class="small" disabled={clearingProxyEnv} onclick={() => void clearProxyEnvWarnings()}>
                Очистить переменные
              </button>
            </div>
          {/if}
        {/if}

        {#if tab === 'home'}
          {#if android}
            <div class="home-panel">
              <div class="hp-card stack home-card">
                <div class="power-zone">
                  <button
                    type="button"
                    class="power-btn mobile"
                    class:active={routingMode !== 'off'}
                    class:hp-glow-active={routingMode !== 'off'}
                    disabled={busy || data.alwaysOn === true || (configMode === 'subscription' && !data.revision)}
                    aria-label={routingMode === 'off' ? 'Включить' : 'Выключить'}
                    onclick={togglePower}
                  >
                    <CirclePower size={34} />
                  </button>
                  <div class="power-status">
                    <div class="status-title">
                      {routingMode === 'off' ? (data.alwaysOn ? 'Ожидание VPN' : 'Отключено') : 'Защищено'}
                    </div>
                    <div class="status-sub">
                      {#if routingMode === 'off'}
                        Нажмите для подключения
                      {:else if configMode === 'custom' && data.customProxy}
                        <span>{data.customProxy.host}:{data.customProxy.port}</span>
                        {#if selectedCandidate?.latencyMs} · <span class="mono telemetry-txt">{selectedCandidate.latencyMs} ms</span>{/if}
                      {:else if proxyCandidates.length === 0}
                        <span class="warn-txt">Нет прокси-узлов</span>
                      {:else if data.enabled && data.route.selected == null}
                        <span class="warn-txt">Нет доступных узлов · проверка…</span>
                      {:else}
                        <span>{candidateTitle(selectedProxyCandidate)}</span>
                        {#if selectedProxyCandidate?.latencyMs} · <span class="mono telemetry-txt">{selectedProxyCandidate.latencyMs} ms</span>{/if}
                        {#if data.route.fallback} · <span class="warn-txt">Резервный</span>{/if}
                      {/if}
                    </div>
                  </div>
                </div>

                <div class="stack mode-box">
                  <div class="hp-segmented three-cols" role="group" aria-label="Режим маршрутизации">
                    <button
                      type="button"
                      class:active-muted={routingMode === 'off'}
                      disabled={busy || data.alwaysOn === true}
                      onclick={() => setMode('off')}
                    >Выкл</button>
                    <button
                      type="button"
                      class:active={routingMode === 'auto'}
                      disabled={busy || (configMode === 'subscription' && !data.revision)}
                      onclick={() => setMode('auto')}
                    >Авто</button>
                    <button
                      type="button"
                      class:active={routingMode === 'all'}
                      disabled={busy || (configMode === 'subscription' && !data.revision)}
                      onclick={() => setMode('all')}
                    >Весь трафик</button>
                  </div>

                  {#if routingMode === 'auto'}
                    <div class="base-route-bar between">
                      <span class="muted">Основной трафик:</span>
                      <div class="hp-segmented three-cols mini">
                        <button type="button" class:active={autoBaseRoute === 'auto'} disabled={busy} onclick={() => setBaseRoute('auto')}>Авто-обход</button>
                        <button type="button" class:active-muted={autoBaseRoute === 'direct'} disabled={busy} onclick={() => setBaseRoute('direct')}>Прямой</button>
                        <button type="button" class:active-soft={autoBaseRoute === 'proxy'} disabled={busy} onclick={() => setBaseRoute('proxy')}>Прокси</button>
                      </div>
                    </div>
                  {/if}
                </div>
              </div>

              {#if configMode === 'custom' && data.customProxy}
                <section class="hp-card stack">
                  <span class="node-label">Текущий прокси</span>
                  <div class="proxy-pick selected between">
                    <div class="card-head">
                      <strong class="mono">{data.customProxy.host}:{data.customProxy.port}</strong>
                      <small class="mono muted">{data.customProxy.protocol} · Свой прокси</small>
                    </div>
                    <span class="signal-bars" class:online={Boolean(selectedCandidate?.available)} class:offline={!selectedCandidate?.available}>
                      <span class="signal-dot"></span>
                      <span class="mono">{selectedCandidate?.latencyMs ? `${selectedCandidate.latencyMs} ms` : (selectedCandidate?.available ? 'Онлайн' : 'Ожидание')}</span>
                    </span>
                  </div>
                </section>
              {:else if proxyCandidates.length > 0}
                <section class="hp-card stack node-list">
                  <div class="between">
                    <span class="node-label">Выходной узел</span>
                    <button type="button" class="small ghost" disabled={busy || !data.enabled} onclick={() => run('probe')}>
                      Проверить
                    </button>
                  </div>
                  {#each proxyCandidates as cand (cand.tag)}
                    {@const isSelected = data.route.selected === cand.tag}
                    <button
                      type="button"
                      class="proxy-pick between"
                      class:selected={isSelected}
                      disabled={busy || !data.enabled}
                      onclick={() => selectProxyNode(cand.tag)}
                    >
                      <span class="flex">
                        <span class="node-dot" class:on={isSelected}></span>
                        <span class="card-head">
                          <strong>{candidateTitle(cand)}</strong>
                          <small class="muted">{candidateSubtitle(cand)}</small>
                        </span>
                      </span>
                      {#if cand.available}
                        <span class="signal-bars online">
                          <span class="signal-bars-graph"><span></span><span></span><span></span></span>
                          <span class="mono">{cand.latencyMs ? `${cand.latencyMs} ms` : 'Онлайн'}</span>
                        </span>
                      {:else}
                        <span class="signal-bars offline">
                          <span class="signal-dot"></span>
                          <span>{cand.probeError ? `Офлайн · ${cand.probeError}` : 'Офлайн'}</span>
                        </span>
                      {/if}
                    </button>
                  {/each}
                </section>
              {/if}
            </div>
          {:else}
            {@const totalResources = localGroups.length + remoteGroups.length + data.rules.length + (data.remoteRules?.length ?? 0)}
            {@const homeGroups = [...localGroups, ...remoteGroups]}
            <div class="home-list">
              <section class="hp-card stack power-hero">
                <div class="power-hero-top">
                  <div class="power-hero-main">
                    <button
                      type="button"
                      class="power-btn compact"
                      class:active={routingMode !== 'off'}
                      class:hp-glow-active={routingMode !== 'off'}
                      disabled={busy || data.alwaysOn === true || (configMode === 'subscription' && !data.revision)}
                      aria-label={routingMode === 'off' ? 'Включить' : 'Выключить'}
                      onclick={togglePower}
                    >
                      <CirclePower size={26} />
                    </button>
                    <div class="power-status left">
                      <div class="status-title">
                        {routingMode === 'off' ? 'Подключение остановлено' : routingMode === 'auto' ? 'Авто-маршрутизация' : 'Весь трафик через прокси'}
                      </div>
                      <div class="status-sub">
                        {#if routingMode === 'off'}
                          Прямое соединение
                        {:else if configMode === 'custom' && data.customProxy}
                          <span>{data.customProxy.host}:{data.customProxy.port}</span>
                          {#if selectedCandidate?.latencyMs} · <span class="mono telemetry-txt">{selectedCandidate.latencyMs} ms</span>{/if}
                        {:else if proxyCandidates.length === 0}
                          <span class="warn-txt">{isServerMode ? 'Добавьте прокси-узел на сервере' : 'Нет прокси-узлов'}</span>
                        {:else if data.enabled && data.route.selected == null}
                          <span class="warn-txt">Нет доступных узлов · проверка…</span>
                        {:else}
                          <span>{candidateTitle(selectedProxyCandidate)}</span>
                          {#if selectedProxyCandidate?.latencyMs} · <span class="mono telemetry-txt">{selectedProxyCandidate.latencyMs} ms</span>{/if}
                          {#if data.route.fallback} · <span class="warn-txt">Резервный</span>{/if}
                        {/if}
                      </div>
                    </div>
                  </div>

                  <div class="hp-segmented three-cols hero-mode" role="group" aria-label="Режим маршрутизации">
                    <button
                      type="button"
                      class:active-muted={routingMode === 'off'}
                      disabled={busy || data.alwaysOn === true}
                      onclick={() => setMode('off')}
                    >Выкл</button>
                    <button
                      type="button"
                      class:active={routingMode === 'auto'}
                      disabled={busy || (configMode === 'subscription' && !data.revision)}
                      onclick={() => setMode('auto')}
                    >Авто</button>
                    <button
                      type="button"
                      class:active={routingMode === 'all'}
                      disabled={busy || (configMode === 'subscription' && !data.revision)}
                      onclick={() => setMode('all')}
                    >Весь трафик</button>
                  </div>
                </div>

                {#if routingMode === 'auto'}
                  <div class="base-route-bar between">
                    <span class="muted">Основной трафик:</span>
                    <div class="hp-segmented three-cols mini">
                      <button type="button" class:active={autoBaseRoute === 'auto'} disabled={busy} onclick={() => setBaseRoute('auto')}>Авто-обход</button>
                      <button type="button" class:active-muted={autoBaseRoute === 'direct'} disabled={busy} onclick={() => setBaseRoute('direct')}>Прямой</button>
                      <button type="button" class:active-soft={autoBaseRoute === 'proxy'} disabled={busy} onclick={() => setBaseRoute('proxy')}>Прокси</button>
                    </div>
                  </div>
                {/if}
              </section>

              {#if isServerMode && !data.linked && configMode !== 'custom'}
                <section class="hp-card stack banner-card banner-warn">
                  <span class="node-label">Подключение этого ПК</span>
                  <small class="muted">Подключите локальный агент к вашему серверу, чтобы этот ПК работал через прокси.</small>
                  <button type="button" class="primary small banner-btn" disabled={busy} onclick={() => void handleLocalLink(true)}>
                    Подключить к этому серверу
                  </button>
                </section>
              {:else if isServerMode && data.linked && !isLocalServerLinked}
                <section class="hp-card stack banner-card banner-warn">
                  <span class="node-label">Внешний сервер</span>
                  <small class="muted">Этот ПК сейчас подключён к внешнему серверу ({data.serverUrl}).</small>
                  <button type="button" class="small banner-btn" disabled={busy} onclick={() => void handleLocalLink(true)}>
                    Переключить на этот сервер
                  </button>
                </section>
              {/if}

              {#if isServerMode && serverProxiesCount === 0}
                <section class="hp-card stack banner-card banner-warn">
                  <span class="node-label">Прокси-узлы не настроены</span>
                  <small class="muted">На сервере пока нет внешних прокси-узлов. Добавьте прокси, чтобы этот ПК и другие устройства работали через него.</small>
                  <button type="button" class="primary small banner-btn" onclick={() => tab = 'srv-proxies'}>
                    <Plus size={14} /> Добавить прокси-узел
                  </button>
                </section>
              {:else if configMode === 'custom' && data.customProxy}
                <section class="hp-card stack">
                  <span class="node-label">Текущий прокси</span>
                  <div class="proxy-pick selected between">
                    <div class="card-head">
                      <strong class="mono">{data.customProxy.host}:{data.customProxy.port}</strong>
                      <small class="mono muted">{data.customProxy.protocol} · Свой прокси</small>
                    </div>
                    <span class="signal-bars" class:online={Boolean(selectedCandidate?.available)} class:offline={!selectedCandidate?.available}>
                      <span class="signal-dot"></span>
                      <span class="mono">{selectedCandidate?.latencyMs ? `${selectedCandidate.latencyMs} ms` : (selectedCandidate?.available ? 'Онлайн' : 'Ожидание')}</span>
                    </span>
                  </div>
                </section>
              {:else if proxyCandidates.length > 0}
                <section class="hp-card stack node-list">
                  <div class="between">
                    <span class="node-label">Выходной узел</span>
                    <button type="button" class="small ghost" disabled={busy || !data.enabled} onclick={() => run('probe')}>
                      Проверить
                    </button>
                  </div>
                  {#each proxyCandidates as cand (cand.tag)}
                    {@const isSelected = data.route.selected === cand.tag}
                    <button
                      type="button"
                      class="proxy-pick between"
                      class:selected={isSelected}
                      disabled={busy || !data.enabled}
                      onclick={() => selectProxyNode(cand.tag)}
                    >
                      <span class="flex">
                        <span class="node-dot" class:on={isSelected}></span>
                        <span class="card-head">
                          <strong>{candidateTitle(cand)}</strong>
                          <small class="muted">{candidateSubtitle(cand)}</small>
                        </span>
                      </span>
                      {#if cand.available}
                        <span class="signal-bars online">
                          <span class="signal-bars-graph"><span></span><span></span><span></span></span>
                          <span class="mono">{cand.latencyMs ? `${cand.latencyMs} ms` : 'Онлайн'}</span>
                        </span>
                      {:else}
                        <span class="signal-bars offline">
                          <span class="signal-dot"></span>
                          <span>{cand.probeError ? `Офлайн · ${cand.probeError}` : 'Офлайн'}</span>
                        </span>
                      {/if}
                    </button>
                  {/each}
                </section>
              {:else if !(isServerMode && serverProxiesCount === 0)}
                <section class="hp-card stack">
                  <span class="node-label">Выходной узел</span>
                  <small class="muted">
                    {data.revision ? 'На сервере ещё нет назначенных прокси-узлов.' : 'Ожидание конфигурации сервера.'}
                  </small>
                </section>
              {/if}

              <section class="hp-card flush">
                <div class="list-divide">
                  <div class="home-row between">
                    <div class="card-head">
                      <span class="home-row-title">Локальный прокси</span>
                      <small class="muted">
                        <span class="mono">{data.proxyListen?.bind ?? '127.0.0.1'}:{data.proxyPort}</span>
                        · {configMode === 'custom' ? 'Свой прокси' : isLocalServerLinked ? 'Локальный сервер' : data.linked ? 'Подписка' : 'Не подключено'}
                      </small>
                    </div>
                    <button type="button" class="small" onclick={copyProxyAddress}>
                      <Copy size={12} /> Копировать
                    </button>
                  </div>
                  <div class="home-row between">
                    <div class="card-head">
                      <span class="home-row-title">Системный TUN</span>
                      <small class="muted">Перехват всего сетевого трафика Windows без ручных настроек</small>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={Boolean(data.tun)}
                      aria-label="Системный TUN"
                      class="hp-toggle"
                      disabled={busy || data.strict || (!data.revision && configMode !== 'custom')}
                      onclick={() => run('windows-tun', { tun: !data?.tun })}
                    ><span class="hp-toggle-thumb"></span></button>
                  </div>
                  <div class="home-row between">
                    <div class="card-head">
                      <span class="home-row-title">Ресурсы ПК ({totalResources})</span>
                      <small class="muted">{localGroups.length} лок. · {remoteGroups.length} общ.</small>
                    </div>
                    <button type="button" class="small" onclick={() => tab = 'resources'}>Открыть</button>
                  </div>
                  {#if isServerMode}
                    <div class="home-row between">
                      <div class="card-head">
                        <span class="home-row-title">Сервер ({serverOnlineDevices} онлайн)</span>
                        <small class="muted">{serverProxiesCount ?? 0} прокси · {serverDevicesCount} ссылок</small>
                      </div>
                      <button type="button" class="small" onclick={() => tab = 'srv-overview'}>Обзор</button>
                    </div>
                  {:else if configMode === 'subscription'}
                    <div class="home-row between">
                      <div class="card-head">
                        <span class="home-row-title">Подключение к серверу</span>
                        <small class="muted">{data.online ? 'Связь с сервером активна' : 'Работа из автономного кэша'}</small>
                      </div>
                      <button type="button" class="small" disabled={busy || !data.linked} onclick={() => run('sync')}>Обновить</button>
                    </div>
                  {/if}
                </div>
              </section>

              <section class="hp-card flush">
                <div class="card-bar between">
                  <span class="section-title">Активные ресурсы ({homeGroups.length})</span>
                  <button type="button" class="small ghost" onclick={() => tab = 'resources'}>Все ресурсы</button>
                </div>
                {#if !homeGroups.length}
                  <div class="pad stack compact-empty">
                    <small class="muted">Добавьте сайты, домены или приложения в ресурсы, чтобы направлять их через прокси или напрямую.</small>
                    <button type="button" class="small banner-btn" onclick={openAddResourceModal}>
                      <Plus size={13} /> Добавить ресурс
                    </button>
                  </div>
                {:else}
                  <div class="list-divide">
                    {#each homeGroups.slice(0, 5) as grp (grp.id ?? grp.name)}
                      <div class="mini-res-row between">
                        <span class="card-head">
                          <strong>{grp.name}</strong>
                          <small class="muted">{grp.entries.length} зап.</small>
                        </span>
                        <span class="route-pill {routePillClass(grp.action)}">{routeLabel(grp.action)}</span>
                      </div>
                    {/each}
                  </div>
                {/if}
              </section>

              <section class="hp-card stack">
                <span class="node-label">Проверка маршрута домена</span>
                <form class="inline-add" onsubmit={e => { e.preventDefault(); void run('explain', { host: testHost }) }}>
                  <input class="mono" bind:value={testHost} placeholder="openai.com" required />
                  <button type="submit" class="small" disabled={busy}>Проверить</button>
                </form>
                {#if explanation}
                  <div class="diag-res">
                    {actionNames[explanation.action]} · {explanation.groupName ? `Группа «${explanation.groupName}»` : explanation.scope}
                  </div>
                {/if}
              </section>
            </div>
          {/if}

      {:else if tab === 'resources'}
        <div class="stack">
          {#if android}
            <div class="hp-segmented two-cols">
              <button type="button" class:active-soft={androidResSub === 'groups'} onclick={() => androidResSub = 'groups'}>Ресурсы и группы</button>
              <button type="button" class:active-soft={androidResSub === 'live'} onclick={() => { androidResSub = 'live'; void run('recent-domains') }}>Поток DNS</button>
            </div>
          {/if}

          {#if android && androidResSub === 'live'}
            <section class="hp-card stack">
              <div class="between">
                <span class="section-title">Поток DNS ({recentDomains.length})</span>
                <div class="flex">
                  <button type="button" class="small" disabled={busy} onclick={() => run('recent-domains')}><RefreshCw size={13} /></button>
                  <button type="button" class="small ghost" disabled={busy || !recentDomains.length} onclick={() => run('clear-recent-domains')}>Очистить</button>
                </div>
              </div>
              {#if !data.enabled}
                <p class="notice">Включите VPN, чтобы видеть домены в реальном времени.</p>
              {/if}
              {#if recentDomains.length}
                <div class="list-divide">
                  {#each recentDomains as item (item.domain)}
                    <label class="live-row">
                      <input
                        type="checkbox"
                        checked={selectedDomains.includes(item.domain)}
                        onchange={e => toggleDomainSelection(item.domain, e.currentTarget.checked)}
                      />
                      <span class="card-head">
                        <strong class="mono">{item.domain}</strong>
                        <small class="muted">{item.count} зап. · {item.chain || 'direct'}</small>
                      </span>
                    </label>
                  {/each}
                </div>
                <button type="button" class="primary" disabled={busy || !selectedDomains.length} onclick={addSelectedLiveDomains}>
                  Создать ресурс из выбранных ({selectedDomains.length})
                </button>
              {:else}
                <p class="empty">Запросов пока нет.</p>
              {/if}
            </section>
          {:else}
            {#if android}
              <div class="between">
                <span></span>
                <button type="button" class="primary small" onclick={openAddResourceModal}>
                  <Plus size={14} /> Добавить ресурс
                </button>
              </div>
            {/if}

            <div class="resources-grid">
            <!-- Локальные ресурсы -->
            <section class="hp-card flush">
              <div class="card-bar between">
                <span class="flex"><HardDrive size={14} /> <span class="section-title">Локальные ресурсы</span></span>
                <small class="muted">Хранятся на устройстве</small>
              </div>
              {#if !localGroups.length && !data.rules.length}
                <p class="empty pad">Нет локальных ресурсов</p>
              {:else}
                <div class="list-divide">
                  {#each localGroups as group (group.id ?? group.name)}
                    {@const gKey = 'local:' + (group.id ?? group.name)}
                    {@const expanded = expandedGroupKey === gKey}
                    {@const activeEntries = group.entries.filter(e => e.enabled !== false).length}
                    <div>
                      <div class="res-header between">
                        <button type="button" class="res-trigger" onclick={() => expandedGroupKey = expanded ? null : gKey}>
                          {#if expanded}<ChevronDown size={14} />{:else}<ChevronRight size={14} />{/if}
                          <span class="res-icon"><Layers size={14} /></span>
                          <span class="card-head">
                            <span class="flex">
                              <strong>{group.name}</strong>
                              <span class="mono count-tag">{activeEntries}/{group.entries.length}</span>
                            </span>
                            <span class="route-pill {routePillClass(group.action)}">{routeLabel(group.action)}</span>
                          </span>
                        </button>
                        <button
                          type="button"
                          class="hp-toggle"
                          role="switch"
                          aria-checked={group.enabled}
                          aria-label={`Переключить ${group.name}`}
                          disabled={busy}
                          onclick={() => saveGroup({ ...group, enabled: !group.enabled }, 'local')}
                        >
                          <span class="hp-toggle-thumb"></span>
                        </button>
                      </div>

                      {#if expanded}
                        <div class="res-body stack">
                          <div class="between">
                            <div class="flex">
                              {#each [{ id: 'PROXY', label: 'Прокси' }, { id: 'LOCAL_DIRECT', label: 'Прямой' }, { id: 'BLOCK', label: 'Блок' }] as rt}
                                <button
                                  type="button"
                                  class="small route-choice"
                                  class:selected={group.action === rt.id}
                                  disabled={busy}
                                  onclick={() => saveGroup({ ...group, action: rt.id as Action }, 'local', `${group.name}: ${rt.label}`)}
                                >{rt.label}</button>
                              {/each}
                            </div>
                            <div class="flex">
                              {#if data.canEditGlobal}
                                <button type="button" class="small ghost" disabled={busy} onclick={() => moveGroupStorage(group, 'local')}>На сервер</button>
                              {/if}
                              <button type="button" class="small ghost danger" disabled={busy} onclick={() => deleteGroup(group, 'local')}>Удалить</button>
                            </div>
                          </div>

                          {#if group.entries.length}
                            <div class="entries-box-card list-divide">
                              {#each group.entries as entry, idx (entry.kind + ':' + entry.pattern)}
                                {@const enabled = entry.enabled !== false}
                                <div class="entry-item between">
                                  <div class="flex entry-left">
                                    <span class="type-chip mono">{entryBadge(entry.kind)}</span>
                                    <span class="mono entry-val" class:disabled={!enabled} title={formatEntryDisplay(entry)}>{formatEntryDisplay(entry)}</span>
                                  </div>
                                  <div class="flex">
                                    <button
                                      type="button"
                                      class="inline-toggle"
                                      class:on={enabled}
                                      disabled={busy}
                                      onclick={() => saveGroup({
                                        ...group,
                                        entries: group.entries.map((it, i) => i === idx ? { ...it, enabled: !enabled } : it)
                                      }, 'local')}
                                    >{enabled ? 'Вкл' : 'Выкл'}</button>
                                    <button
                                      type="button"
                                      class="icon-x"
                                      aria-label={`Удалить ${entry.pattern}`}
                                      disabled={busy}
                                      onclick={() => saveGroup({
                                        ...group,
                                        entries: group.entries.filter((_, i) => i !== idx)
                                      }, 'local')}
                                    ><X size={13} /></button>
                                  </div>
                                </div>
                              {/each}
                            </div>
                          {/if}

                          <div class="inline-add">
                            <input
                              type="text"
                              class="mono"
                              placeholder={android ? 'Домен, *.домен или пакет…' : 'Домен, *.домен или .exe…'}
                              value={inlineEntryInputs[gKey] ?? ''}
                              oninput={e => inlineEntryInputs = { ...inlineEntryInputs, [gKey]: e.currentTarget.value }}
                              onkeydown={e => { if (e.key === 'Enter') { e.preventDefault(); void addInlineItem(group, 'local', gKey) } }}
                            />
                            <button type="button" class="small" disabled={busy} onclick={() => addInlineItem(group, 'local', gKey)}>+</button>
                          </div>
                        </div>
                      {/if}
                    </div>
                  {/each}

                  {#each data.rules as rule (rule.kind + ':' + rule.pattern)}
                    {@const activeRule = rule.enabled !== false}
                    <div class="res-header between">
                      <div class="card-head">
                        <span class="mono rule-pat" class:disabled={!activeRule} title={formatEntryDisplay(rule)}>{formatEntryDisplay(rule)}</span>
                        <span class="route-pill {routePillClass(rule.action)}">{routeLabel(rule.action)}</span>
                      </div>
                      <div class="flex">
                        <button type="button" class="inline-toggle" class:on={activeRule} disabled={busy} onclick={() => toggleRuleEnabled(rule)}>
                          {activeRule ? 'Вкл' : 'Выкл'}
                        </button>
                        <button type="button" class="icon-x" aria-label={`Удалить ${rule.pattern}`} disabled={busy} onclick={() => removeRule(rule)}>
                          <X size={14} />
                        </button>
                      </div>
                    </div>
                  {/each}
                </div>
              {/if}
            </section>

            <!-- Общие ресурсы -->
            {#if configMode === 'subscription' || remoteGroups.length || (data.remoteRules ?? []).length}
              <section class="hp-card flush">
                <div class="card-bar between">
                  <span class="flex"><Globe size={14} /> <span class="section-title">Общие ресурсы</span></span>
                  {#if data.canEditGlobal}
                    <small class="muted">На сервере · Все устройства</small>
                  {:else}
                    <span class="ro-badge">Только чтение</span>
                  {/if}
                </div>
                {#if !remoteGroups.length && !(data.remoteRules ?? []).length}
                  <p class="empty pad">Нет общих ресурсов</p>
                {:else}
                  <div class="list-divide">
                    {#each remoteGroups as group (group.id ?? group.name)}
                      {@const gKey = 'global:' + (group.id ?? group.name)}
                      {@const expanded = expandedGroupKey === gKey}
                      {@const locked = !data.canEditGlobal || Boolean(group.locked)}
                      {@const activeEntries = group.entries.filter(e => e.enabled !== false).length}
                      <div>
                        <div class="res-header between">
                          <button type="button" class="res-trigger" onclick={() => expandedGroupKey = expanded ? null : gKey}>
                            {#if expanded}<ChevronDown size={14} />{:else}<ChevronRight size={14} />{/if}
                            <span class="res-icon"><Globe size={14} /></span>
                            <span class="card-head">
                              <span class="flex">
                                <strong>{group.name}</strong>
                                <span class="mono count-tag">{activeEntries}/{group.entries.length}</span>
                              </span>
                              <span class="route-pill {routePillClass(group.action)}">{routeLabel(group.action)}</span>
                            </span>
                          </button>
                          <button
                            type="button"
                            class="hp-toggle"
                            role="switch"
                            aria-checked={group.enabled}
                            aria-label={`Переключить ${group.name}`}
                            disabled={busy || locked}
                            onclick={() => saveGroup({ ...group, enabled: !group.enabled }, 'global')}
                          >
                            <span class="hp-toggle-thumb"></span>
                          </button>
                        </div>

                        {#if expanded}
                          <div class="res-body stack">
                            <div class="between">
                              <div class="flex">
                                {#each [{ id: 'PROXY', label: 'Прокси' }, { id: 'LOCAL_DIRECT', label: 'Прямой' }, { id: 'BLOCK', label: 'Блок' }] as rt}
                                  <button
                                    type="button"
                                    class="small route-choice"
                                    class:selected={group.action === rt.id}
                                    disabled={busy || locked}
                                    onclick={() => saveGroup({ ...group, action: rt.id as Action }, 'global', `${group.name}: ${rt.label}`)}
                                  >{rt.label}</button>
                                {/each}
                              </div>
                              {#if !locked}
                                <div class="flex">
                                  <button type="button" class="small ghost" disabled={busy} onclick={() => moveGroupStorage(group, 'global')}>Локально</button>
                                  <button type="button" class="small ghost danger" disabled={busy} onclick={() => deleteGroup(group, 'global')}>Удалить</button>
                                </div>
                              {/if}
                            </div>

                            {#if group.entries.length}
                              <div class="entries-box-card list-divide">
                                {#each group.entries as entry, idx (entry.kind + ':' + entry.pattern)}
                                  {@const enabled = entry.enabled !== false}
                                  <div class="entry-item between">
                                    <div class="flex entry-left">
                                      <span class="type-chip mono">{entryBadge(entry.kind)}</span>
                                      <span class="mono entry-val" class:disabled={!enabled} title={formatEntryDisplay(entry)}>{formatEntryDisplay(entry)}</span>
                                    </div>
                                    {#if !locked}
                                      <div class="flex">
                                        <button
                                          type="button"
                                          class="inline-toggle"
                                          class:on={enabled}
                                          disabled={busy}
                                          onclick={() => saveGroup({
                                            ...group,
                                            entries: group.entries.map((it, i) => i === idx ? { ...it, enabled: !enabled } : it)
                                          }, 'global')}
                                        >{enabled ? 'Вкл' : 'Выкл'}</button>
                                        <button
                                          type="button"
                                          class="icon-x"
                                          aria-label={`Удалить ${entry.pattern}`}
                                          disabled={busy}
                                          onclick={() => saveGroup({
                                            ...group,
                                            entries: group.entries.filter((_, i) => i !== idx)
                                          }, 'global')}
                                        ><X size={13} /></button>
                                      </div>
                                    {/if}
                                  </div>
                                {/each}
                              </div>
                            {/if}

                            {#if !locked}
                              <div class="inline-add">
                                <input
                                  type="text"
                                  class="mono"
                                  placeholder={android ? 'Домен, *.домен или пакет…' : 'Домен, *.домен или .exe…'}
                                  value={inlineEntryInputs[gKey] ?? ''}
                                  oninput={e => inlineEntryInputs = { ...inlineEntryInputs, [gKey]: e.currentTarget.value }}
                                  onkeydown={e => { if (e.key === 'Enter') { e.preventDefault(); void addInlineItem(group, 'global', gKey) } }}
                                />
                                <button type="button" class="small" disabled={busy} onclick={() => addInlineItem(group, 'global', gKey)}>+</button>
                              </div>
                            {/if}
                          </div>
                        {/if}
                      </div>
                    {/each}

                    {#each data.remoteRules ?? [] as rule (rule.id ?? rule.pattern)}
                      {@const editable = Boolean(rule.userId) && !rule.locked}
                      {@const activeRule = rule.enabled !== false}
                      <div class="res-header between">
                        <div class="card-head">
                          <span class="mono rule-pat" class:disabled={!activeRule} title={formatEntryDisplay(rule)}>{formatEntryDisplay(rule)}</span>
                          <span class="route-pill {routePillClass(rule.action)}">{routeLabel(rule.action)}</span>
                        </div>
                        {#if editable}
                          <div class="flex">
                            <button type="button" class="inline-toggle" class:on={activeRule} disabled={busy} onclick={() => toggleRuleEnabled(rule)}>
                              {activeRule ? 'Вкл' : 'Выкл'}
                            </button>
                            <button type="button" class="icon-x" aria-label={`Удалить ${rule.pattern}`} disabled={busy} onclick={() => removeRule(rule)}>
                              <X size={14} />
                            </button>
                          </div>
                        {/if}
                      </div>
                    {/each}
                  </div>
                {/if}
              </section>
            {/if}
            </div>
          {/if}
        </div>

      {:else if tab === 'logs' && !android}
        <div class="stack logs-panel">
          <section class="hp-card logs-meta-bar">
            <div class="card-head">
              <span class="section-title">Файл журнала для AI и диагностики</span>
              <small class="mono muted log-path-text" title={logsData?.path || data.logPath || ''}>
                {logsData?.path || data.logPath || 'Файл будет создан при запуске агента'}
              </small>
            </div>
            <span class="count-tag mono">{logsData?.lines?.length ?? 0} строк</span>
          </section>

          <section class="hp-card flush">
            <div class="card-bar between">
              <span class="section-title">Подключения в реальном времени</span>
              <span class="count-tag mono">
                {(logsData?.active?.length ?? 0)} активн. · {(logsData?.connections?.length ?? 0)} в истории
              </span>
            </div>
            <div class="list-divide conn-list">
              {#each (logsData?.active ?? []).slice(0, 30) as conn (conn.id || `${conn.host}-${conn.destination}`)}
                <div class="conn-row between">
                  <div class="flex conn-left">
                    <span class="route-pill {routeBadgeClass(conn.route)}">{routeBadgeLabel(conn.route)}</span>
                    <span class="mono conn-target" title={conn.host || conn.destination}>
                      {conn.host || conn.destination || '—'}
                    </span>
                    <span class="type-chip mono">{conn.outbound}</span>
                  </div>
                  <div class="flex conn-right">
                    {#if conn.process}
                      <small class="mono muted conn-meta" title={conn.process}>{conn.process.split('\\').pop()?.split('/').pop() || conn.process}</small>
                    {/if}
                    {#if conn.rule}
                      <small class="mono muted conn-meta" title={conn.rule}>{conn.rule}</small>
                    {/if}
                    <span class="type-chip live-chip">live</span>
                  </div>
                </div>
              {/each}
              {#each (logsData?.connections ?? []).slice(0, 80) as item, idx (`${item.time}-${item.target}-${idx}`)}
                <div class="conn-row between">
                  <div class="flex conn-left">
                    <span class="route-pill {routeBadgeClass(item.route)}">{routeBadgeLabel(item.route)}</span>
                    <span class="mono conn-target" title={item.target}>{item.target}</span>
                    <span class="type-chip mono">{item.outbound}</span>
                  </div>
                  <div class="flex conn-right">
                    {#if item.rule}
                      <small class="mono muted conn-meta" title={item.rule}>{item.rule}</small>
                    {/if}
                    <small class="mono muted">{item.time.slice(11)}</small>
                  </div>
                </div>
              {:else}
                {#if !(logsData?.active?.length)}
                  <p class="empty pad">Пока нет зафиксированных подключений. Откройте сайт или включите прокси.</p>
                {/if}
              {/each}
            </div>
          </section>

          <section class="hp-card flush">
            <div class="card-bar between">
              <span class="section-title">Журнал агента (agent.log)</span>
              <div class="hp-segmented mini logs-filter-seg">
                <button type="button" class:active={logsFilter === 'all'} onclick={() => logsFilter = 'all'}>Все</button>
                <button type="button" class:active={logsFilter === 'conn'} onclick={() => logsFilter = 'conn'}>Подключения</button>
                <button type="button" class:active={logsFilter === 'sync'} onclick={() => logsFilter = 'sync'}>Синк и ошибки</button>
              </div>
            </div>
            {#if filteredLogLines.length}
              <pre class="log-viewer mono">{filteredLogLines.join('\n')}</pre>
            {:else}
              <p class="empty pad">Записи по выбранному фильтру отсутствуют.</p>
            {/if}
          </section>
        </div>

      {:else if tab === 'settings'}
        <div class="stack settings-panel">
          <div class="settings-tabs" role="tablist" aria-label="Разделы настроек">
            <button
              type="button"
              role="tab"
              aria-selected={settingsTab === 'general'}
              class:active={settingsTab === 'general'}
              onclick={() => settingsTab = 'general'}
            >Общие</button>
            {#if !android}
              <button
                type="button"
                role="tab"
                aria-selected={settingsTab === 'network'}
                class:active={settingsTab === 'network'}
                onclick={() => settingsTab = 'network'}
              >Сеть и браузер</button>
            {/if}
            <button
              type="button"
              role="tab"
              aria-selected={settingsTab === 'core'}
              class:active={settingsTab === 'core'}
              onclick={() => settingsTab = 'core'}
            >
              Ядро sing-box
              {#if coreDirty}<span class="tab-dot warn" title="Есть несохранённые изменения"></span>{/if}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={settingsTab === 'updates'}
              class:active={settingsTab === 'updates'}
              onclick={() => settingsTab = 'updates'}
            >
              Обновления
              {#if update?.offer || update?.confirm}<span class="tab-dot ok" title="Доступно обновление"></span>{/if}
            </button>
            {#if isServerMode}
              <button
                type="button"
                role="tab"
                aria-selected={settingsTab === 'server'}
                class:active={settingsTab === 'server'}
                onclick={() => settingsTab = 'server'}
              >Сервер</button>
            {/if}
          </div>

          {#snippet sourceSection()}
            {#if isServerMode}
              <div class="settings-section stack">
                <div class="between">
                  <div class="card-head">
                    <span class="section-title">Подключение этого ПК</span>
                    <small class="muted">
                      {#if isLocalServerLinked}
                        Подключён к локальному серверу
                      {:else if data?.linked}
                        Подключён к внешнему серверу
                      {:else}
                        Не подключено
                      {/if}
                    </small>
                  </div>
                  <div class="flex">
                    <button type="button" class="small primary" disabled={busy} onclick={() => void handleLocalLink(!isLocalServerLinked)}>
                      {isLocalServerLinked ? 'Синхронизировать с сервером' : 'Подключить к этому серверу'}
                    </button>
                    {#if data?.linked}
                      <button type="button" class="small" disabled={busy} onclick={() => run('sync').then(() => { if (!error) notify('Конфигурация обновлена', 'success') })}>
                        Обновить
                      </button>
                    {/if}
                  </div>
                </div>
              </div>
            {:else}
              <div class="settings-section stack">
                <div class="between">
                  <span class="section-title">Источник подключения</span>
                </div>
                <div class="hp-segmented two-cols">
                  <button
                    type="button"
                    class:active={configMode === 'subscription'}
                    disabled={busy}
                    onclick={() => run('set-config-mode', { mode: 'subscription' })}
                  >По подписке</button>
                  <button
                    type="button"
                    class:active={configMode === 'custom'}
                    disabled={busy}
                    onclick={() => run('set-config-mode', { mode: 'custom' })}
                  >Свой прокси</button>
                </div>

                {#if configMode === 'subscription'}
                  <div class="stack sub-box">
                    <div class="between row-sm">
                      <span class="muted">Кэш конфигурации <code class="mono">v{data?.revision ?? '—'}</code></span>
                      <span class="telemetry-txt">Работает автономно</span>
                    </div>
                    <div class="flex">
                      <button type="button" class="flex-1" disabled={busy || !data?.linked} onclick={() => run('sync').then(() => { if (!error) notify('Конфигурация обновлена', 'success') })}>
                        Обновить с сервера
                      </button>
                      {#if !data?.linked}
                        <button type="button" onclick={() => { showOnboarding = true; onboardingStep = 'sub' }}>Ссылка</button>
                      {/if}
                      {#if data?.linked}
                        <button
                          type="button"
                          class="ghost danger"
                          disabled={busy || data?.alwaysOn === true}
                          onclick={() => { if (window.confirm('Удалить данные подписки с устройства?')) void run('disconnect') }}
                        >Отвязать</button>
                      {/if}
                    </div>
                  </div>
                {:else}
                  <form class="stack sub-box" onsubmit={e => { e.preventDefault(); void saveCustomProxyForm(false) }}>
                    <div class="proto-row">
                      <select bind:value={customProto} onchange={() => customDirty = true}>
                        <option value="HTTP">HTTP</option>
                        <option value="SOCKS5">SOCKS5</option>
                        <option value="VLESS">VLESS</option>
                      </select>
                      <input class="mono" bind:value={customHost} oninput={() => customDirty = true} placeholder="Сервер" required />
                    </div>
                    <div class="field-row">
                      <input type="number" min="1" max="65535" class="mono" bind:value={customPort} oninput={() => customDirty = true} placeholder="Порт" required />
                      <input class="mono" bind:value={customUser} oninput={() => customDirty = true} placeholder={customProto === 'VLESS' ? 'UUID' : 'Логин'} />
                    </div>
                    {#if customProto !== 'VLESS'}
                      <div class="pass-wrap">
                        <input
                          type={customShowPass ? 'text' : 'password'}
                          class="mono"
                          bind:value={customPass}
                          oninput={() => customDirty = true}
                          placeholder={customHasPass ? 'Сохранён (оставьте пустым)' : 'Пароль'}
                        />
                        <button type="button" class="eye-btn" aria-label="Показать пароль" onclick={() => customShowPass = !customShowPass}>
                          {#if customShowPass}<EyeOff size={14} />{:else}<Eye size={14} />{/if}
                        </button>
                      </div>
                    {/if}
                    <button class="primary" disabled={busy}>Сохранить прокси</button>
                  </form>
                {/if}
              </div>
            {/if}
          {/snippet}

          {#if settingsTab === 'general'}
            <div class="settings-pane stack">
              <section class="hp-card flush">
                <div class="list-divide">
                  {#if data.windows && desktop}
                    <div class="settings-section stack">
                      <div class="mode-switch-row">
                        <div class="card-head">
                          <span class="section-title">Режим работы</span>
                          <small class="muted">
                            {isServerMode
                              ? 'Этот ПК работает как сервер HomeProxy и одновременно как клиент-агент'
                              : 'Этот ПК работает только как клиент-агент'}
                          </small>
                        </div>
                        <div class="hp-segmented two-cols mode-switch-seg">
                          <button
                            type="button"
                            class:active={!isServerMode}
                            disabled={busy}
                            onclick={() => { if (isServerMode) void switchAppMode('agent') }}
                          >Агент</button>
                          <button
                            type="button"
                            class:active={isServerMode}
                            disabled={busy || !desktop.serverBinaryAvailable}
                            onclick={() => { if (!isServerMode) void switchAppMode('server') }}
                          >Сервер + Агент</button>
                        </div>
                      </div>
                      {#if !desktop.serverBinaryAvailable}
                        <small class="muted">Для режима сервера поместите homeproxy-server.exe рядом с приложением.</small>
                      {/if}
                    </div>

                    <div class="card-bar between">
                      <div class="flex">
                        <Monitor size={14} />
                        <span class="section-title">Приложение Windows</span>
                      </div>
                      {#if desktop.appDir}
                        <small class="mono muted path-chip" title={desktop.appDir}>{desktop.appDir}</small>
                      {/if}
                    </div>
                    <div class="setting-row between">
                      <span>Запускать при входе в Windows</span>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={desktop.autostart}
                        aria-label="Запускать при входе в Windows"
                        disabled={busy}
                        onclick={() => enqueueQuickDesktop({ autostart: !desktop?.autostart }, () => { if (desktop) desktop = { ...desktop, autostart: !desktop.autostart } })}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>
                    <div class="setting-row between">
                      <div class="card-head">
                        <span>Системная служба (ранний старт)</span>
                        <small class="muted">
                          {desktop.agentServiceInstalled
                            ? (desktop.agentServiceRunning ? 'Служба активна · запускается до входа в Windows' : 'Установлена · запускается до входа в Windows')
                            : 'Запускает VPN самым первым при загрузке ПК без UAC'}
                        </small>
                      </div>
                      <button
                        type="button"
                        class={desktop.agentServiceInstalled ? 'small ghost' : 'small'}
                        disabled={busy}
                        onclick={() => run(desktop?.agentServiceInstalled ? 'uninstall-agent-service' : 'install-agent-service')}
                      >{desktop.agentServiceInstalled ? 'Удалить службу' : 'Установить'}</button>
                    </div>
                    <div class="setting-row between">
                      <span>Запускать свёрнутым в трей</span>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={desktop.startMinimized}
                        aria-label="Запускать свёрнутым в трей"
                        disabled={busy}
                        onclick={() => enqueueQuickDesktop({ startMinimized: !desktop?.startMinimized }, () => { if (desktop) desktop = { ...desktop, startMinimized: !desktop.startMinimized } })}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>
                    <div class="setting-row between">
                      <span>Включать прокси при запуске</span>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={desktop.autoConnect}
                        aria-label="Включать прокси при запуске"
                        disabled={busy}
                        onclick={() => enqueueQuickDesktop({ autoConnect: !desktop?.autoConnect }, () => { if (desktop) desktop = { ...desktop, autoConnect: !desktop.autoConnect } })}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>
                    {#if isServerMode}
                      <div class="setting-row between">
                        <span>Автовосстановление сервера при сбое</span>
                        <button
                          type="button"
                          class="hp-toggle"
                          role="switch"
                          aria-checked={desktop.serverAutoRestart}
                          aria-label="Автовосстановление сервера"
                          disabled={busy}
                          onclick={() => enqueueQuickDesktop({ serverAutoRestart: !desktop?.serverAutoRestart }, () => { if (desktop) desktop = { ...desktop, serverAutoRestart: !desktop.serverAutoRestart } })}
                        ><span class="hp-toggle-thumb"></span></button>
                      </div>
                      <div class="setting-row between">
                        <div class="card-head">
                          <span>Управление сервером и перенос</span>
                          <small class="muted">Закройте через трей перед переносом папки</small>
                        </div>
                        <div class="flex">
                          <button type="button" class="small" disabled={busy} onclick={() => void restartServerFromDesktop()}>
                            <RefreshCw size={13} /> Перезапустить
                          </button>
                          <button type="button" class="small ghost" onclick={() => void openServerFolder()}>
                            Папка
                          </button>
                        </div>
                      </div>
                    {/if}
                  {/if}

                  {@render sourceSection()}

                  {#if android}
                    <div class="setting-row between">
                      <span>Автозапуск после перезагрузки</span>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={Boolean(data.autoStart)}
                        aria-label="Автозапуск после перезагрузки"
                        disabled={busy}
                        onclick={() => run('android-autostart', { autoStart: !data?.autoStart })}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>
                    {#if data.alwaysOn != null}
                      <div class="setting-row between">
                        <span>Always-on VPN</span>
                        <span class="badge" class:ok={data.alwaysOn}>{data.alwaysOn ? 'Включено' : 'Выключено'}</span>
                      </div>
                      <div class="setting-row between">
                        <span>Блокировать без VPN</span>
                        <span class="badge" class:ok={data.lockdown}>{data.lockdown ? 'Включено' : 'Выключено'}</span>
                      </div>
                    {/if}
                    <div class="setting-row">
                      <button type="button" class="small full-w" disabled={busy} onclick={() => run('vpn-settings')}>
                        <Settings size={14} /> Настройки VPN Android
                      </button>
                    </div>
                    <details class="adv-details" ontoggle={e => { if (e.currentTarget.open && !apps.length) void run('list-apps') }}>
                      <summary>Исключения из VPN ({excludedApps.length})</summary>
                      <div class="stack adv-form">
                        {#each excludedApps as name (name)}
                          <div class="between row-sm">
                            <span class="mono">{name}</span>
                            <button type="button" class="small" disabled={busy} onclick={() => run('vpn-exclusion', { package: name, excluded: false })}>Вернуть</button>
                          </div>
                        {/each}
                        <input type="search" placeholder="Поиск приложения для исключения" bind:value={exclusionSearch} />
                        <div class="app-scroll">
                          {#each availableExclusions.slice(0, 12) as item (item.path)}
                            <div class="between row-sm">
                              <span class="card-head">
                                <strong>{item.name}</strong>
                                <small class="mono muted">{item.path}</small>
                              </span>
                              <button type="button" class="small" disabled={!canExclude} onclick={() => run('vpn-exclusion', { package: item.path, excluded: true })}>Исключить</button>
                            </div>
                          {/each}
                        </div>
                        <form class="inline-add" onsubmit={updateExclusion}>
                          <input class="mono" placeholder="com.example.app" bind:value={exclusionPackage} />
                          <button type="submit" class="small" disabled={!canExclude || !exclusionPackage.trim()}>+</button>
                        </form>
                      </div>
                    </details>
                  {/if}
                </div>
              </section>
            </div>

          {:else if settingsTab === 'network' && !android}
            <div class="settings-pane stack">
              <section class="hp-card flush">
                <div class="list-divide">
                  <div class="setting-row between">
                    <div class="card-head">
                      <strong>Системный TUN</strong>
                      <small class="muted">
                        {#if desktop?.agentServiceInstalled}
                          {#if data.tun && data.serviceMode}
                            Служба Windows активна — стартует первой при запуске ПК (без UAC)
                          {:else if data.tun}
                            Включён · служба Windows настроена для раннего старта
                          {:else}
                            Служба Windows настроена — включение TUN без UAC
                          {/if}
                        {:else if desktop?.tunEnabled && desktop?.tunTaskInstalled}
                          Сохраняется после перезапуска ПК (без UAC)
                        {:else if data.tun && !desktop?.tunTaskInstalled}
                          Включён; установите службу для раннего старта без UAC
                        {:else}
                          Установите службу Windows для самого первого запуска без UAC
                        {/if}
                      </small>
                    </div>
                    <div class="flex">
                      {#if desktop && !desktop.agentServiceInstalled && !data.strict}
                        <button type="button" class="small" disabled={busy} onclick={() => run('install-agent-service')}>В службу</button>
                      {:else if desktop?.agentServiceInstalled && !data.strict}
                        <button type="button" class="small ghost" disabled={busy} onclick={() => run('uninstall-agent-service')}>Убрать службу</button>
                      {/if}
                      {#if !data.strict}
                        <button
                          type="button"
                          class="hp-toggle"
                          role="switch"
                          aria-checked={Boolean(data.tun)}
                          aria-label="Системный TUN"
                          disabled={busy || (configMode === 'subscription' && !data.revision)}
                          onclick={() => run('windows-tun', { tun: !data?.tun })}
                        ><span class="hp-toggle-thumb"></span></button>
                      {/if}
                    </div>
                  </div>

                  <form class="settings-section stack" onsubmit={saveProxySettings}>
                    <div class="between">
                      <span class="section-title">Локальный прокси</span>
                      {#if proxyDirty}<span class="count-tag">Не сохранено</span>{/if}
                    </div>
                    <div class="field-row">
                      <label>Порт
                        <input
                          type="number"
                          min="1024"
                          max="65531"
                          class="mono"
                          bind:value={proxyPortInput}
                          oninput={() => proxyDirty = true}
                        />
                      </label>
                      <label>Адрес
                        <select bind:value={proxyBind} onchange={() => proxyDirty = true}>
                          <option value="127.0.0.1">Только этот ПК (127.0.0.1)</option>
                          <option value="0.0.0.0">Локальная сеть (0.0.0.0)</option>
                        </select>
                      </label>
                    </div>
                    <div class="field-row">
                      <label>Логин
                        <input autocomplete="off" placeholder="Без авторизации" bind:value={proxyUser} oninput={() => proxyDirty = true} />
                      </label>
                      <label>Пароль
                        <input type="password" autocomplete="new-password" placeholder={proxyHasPass ? 'Сохранён' : 'Не задан'} bind:value={proxyPass} oninput={() => proxyDirty = true} />
                      </label>
                    </div>
                    <div class="flex between">
                      <small class="muted">HTTP / SOCKS5 порт для программ и браузера</small>
                      <button type="submit" class="small primary" disabled={busy}>Сохранить</button>
                    </div>
                  </form>

                  {#if data.browserExtensionDir}
                    <div class="settings-section stack">
                      <div class="between">
                        <div class="card-head min-0">
                          <span class="section-title">Расширение браузера</span>
                          <small class="muted">
                            {data.browserExtensionInstalled ? 'Папка автообновления готова' : 'Распакуйте один раз в папку агента для обновления в 1 клик'}
                          </small>
                        </div>
                        <button type="button" class="small" disabled={busy || browserUpdateBusy} onclick={() => void installBrowserUpdate()}>
                          <Download size={13} /> {browserUpdateBusy ? 'Установка…' : (data.browserExtensionInstalled ? 'Обновить' : 'Установить')}
                        </button>
                      </div>
                      <div class="ext-path-box between">
                        <span class="mono muted log-path-text" title={data.browserExtensionDir}>{data.browserExtensionDir}</span>
                        <div class="flex">
                          <button type="button" class="small ghost" onclick={copyBrowserExtDir}>
                            <Copy size={13} /> Копировать
                          </button>
                          <button type="button" class="small ghost" onclick={() => void openBrowserExtensionFolder()}>
                            <FolderOpen size={13} /> Открыть папку
                          </button>
                        </div>
                      </div>
                      <small class="muted">
                        Для Яндекс Браузера и Chrome откройте <code class="mono">browser://extensions</code> (или <code class="mono">chrome://extensions</code>), включите «Режим разработчика», удалите старый <code class="mono">.crx</code> (браузер отключает сторонний <code class="mono">.crx</code> при перезапуске) и нажмите «Загрузить распакованное расширение» → выберите эту папку.
                      </small>
                    </div>
                  {/if}
                </div>
              </section>
            </div>

          {:else if settingsTab === 'core'}
            <div class="settings-pane stack">
              <form class="hp-card flush" onsubmit={saveCoreSettingsForm}>
                <div class="card-bar between">
                  <div class="card-head min-0">
                    <span class="section-title">Параметры ядра (sing-box) и агента</span>
                    <small class="muted">TUN, DNS, TCP-тайминги и стабильность проверки узлов</small>
                  </div>
                  {#if coreDirty}
                    <span class="count-tag">Не сохранено</span>
                  {/if}
                </div>
                <div class="list-divide">
                  <div class="settings-section stack">
                    <span class="section-label">TUN и сеть</span>
                    <div class="field-row">
                      <label>Стек TUN
                        <select bind:value={coreDraft.tunStack} onchange={() => coreDirty = true}>
                          <option value="mixed">Mixed (рекомендуется для ПК)</option>
                          <option value="system">System</option>
                          <option value="gvisor">gVisor (стандарт для Android)</option>
                        </select>
                      </label>
                      <label>MTU TUN (1280–1500)
                        <input type="number" min="1280" max="1500" class="mono" bind:value={coreDraft.tunMtu} oninput={() => coreDirty = true} />
                      </label>
                    </div>
                    <div class="field-row">
                      <label>Sniff timeout (мс)
                        <input type="number" min="50" max="1000" class="mono" bind:value={coreDraft.sniffTimeoutMs} oninput={() => coreDirty = true} />
                      </label>
                      <label>Connect timeout (с)
                        <input type="number" min="2" max="30" class="mono" bind:value={coreDraft.connectTimeoutSec} oninput={() => coreDirty = true} />
                      </label>
                    </div>
                    <div class="field-row">
                      <label>TCP Keep-Alive (с)
                        <input type="number" min="5" max="120" class="mono" bind:value={coreDraft.tcpKeepAliveSec} oninput={() => coreDirty = true} />
                      </label>
                      <label>Интервал Keep-Alive (с)
                        <input type="number" min="5" max="60" class="mono" bind:value={coreDraft.tcpKeepAliveIntervalSec} oninput={() => coreDirty = true} />
                      </label>
                    </div>
                    <div class="setting-row-inline between">
                      <span>Блокировать QUIC / UDP</span>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={coreDraft.blockQuic}
                        aria-label="Блокировать QUIC / UDP"
                        disabled={busy}
                        onclick={() => { coreDraft.blockQuic = !coreDraft.blockQuic; coreDirty = true }}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>
                    <div class="setting-row-inline between">
                      <span>TCP Fast Open</span>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={coreDraft.tcpFastOpen}
                        aria-label="TCP Fast Open"
                        disabled={busy}
                        onclick={() => { coreDraft.tcpFastOpen = !coreDraft.tcpFastOpen; coreDirty = true }}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>
                  </div>

                  <div class="settings-section stack">
                    <span class="section-label">DNS</span>
                    <div class="field-row">
                      <label>Стратегия DNS
                        <select bind:value={coreDraft.dnsStrategy} onchange={() => coreDirty = true}>
                          <option value="ipv4_only">Только IPv4 (ipv4_only)</option>
                          <option value="prefer_ipv4">Приоритет IPv4</option>
                          <option value="prefer_ipv6">Приоритет IPv6</option>
                          <option value="auto">Авто (по умолчанию)</option>
                        </select>
                      </label>
                      <label>Прокси-DNS (DoH)
                        <select bind:value={coreDraft.proxyDnsPreset} onchange={() => coreDirty = true}>
                          <option value="cloudflare">Cloudflare (1.1.1.1)</option>
                          <option value="quad9">Quad9 (9.9.9.9)</option>
                          <option value="google">Google (8.8.8.8)</option>
                        </select>
                      </label>
                    </div>
                    <div class="field-row">
                      <label>Bootstrap DNS (IP)
                        <input class="mono" bind:value={coreDraft.bootstrapDns} oninput={() => coreDirty = true} placeholder="8.8.8.8" />
                      </label>
                      <label>Размер DNS-кэша
                        <input type="number" min="512" max="16384" class="mono" bind:value={coreDraft.dnsCacheCapacity} oninput={() => coreDirty = true} />
                      </label>
                    </div>
                    {#if !android}
                      <div class="setting-row-inline between">
                        <span>Блокировать DoH браузеров в TUN</span>
                        <button
                          type="button"
                          class="hp-toggle"
                          role="switch"
                          aria-checked={coreDraft.blockBrowserDoh}
                          aria-label="Блокировать DoH браузеров в TUN"
                          disabled={busy}
                          onclick={() => { coreDraft.blockBrowserDoh = !coreDraft.blockBrowserDoh; coreDirty = true }}
                        ><span class="hp-toggle-thumb"></span></button>
                      </div>
                      <div class="setting-row-inline between">
                        <span>Подавлять HTTPS / SVCB / AAAA</span>
                        <button
                          type="button"
                          class="hp-toggle"
                          role="switch"
                          aria-checked={coreDraft.stripHttpsDns}
                          aria-label="Подавлять HTTPS SVCB AAAA"
                          disabled={busy}
                          onclick={() => { coreDraft.stripHttpsDns = !coreDraft.stripHttpsDns; coreDirty = true }}
                        ><span class="hp-toggle-thumb"></span></button>
                      </div>
                    {/if}
                  </div>

                  <div class="settings-section stack">
                    <span class="section-label">Стабильность и проверки</span>
                    <div class="field-row">
                      <label>Интервал пробы узлов (с)
                        <input type="number" min="5" max="120" class="mono" bind:value={coreDraft.probeIntervalSec} oninput={() => coreDirty = true} />
                      </label>
                      <label>Таймаут пробы (мс)
                        <input type="number" min="1000" max="15000" class="mono" bind:value={coreDraft.probeTimeoutMs} oninput={() => coreDirty = true} />
                      </label>
                    </div>
                    <div class="field-row">
                      <label>Порог отказов (1–10)
                        <input type="number" min="1" max="10" class="mono" bind:value={coreDraft.probeFailuresThreshold} oninput={() => coreDirty = true} />
                      </label>
                      <label>Интервал синхронизации (с)
                        <input type="number" min="5" max="300" class="mono" bind:value={coreDraft.syncIntervalSec} oninput={() => coreDirty = true} />
                      </label>
                    </div>
                    <div class="field-row">
                      <label>Уровень логов ядра
                        <select bind:value={coreDraft.logLevel} onchange={() => coreDirty = true}>
                          <option value="error">error</option>
                          <option value="warn">warn</option>
                          <option value="info">info</option>
                          <option value="debug">debug</option>
                        </select>
                      </label>
                      <label>URL проверки (опционально)
                        <input class="mono" bind:value={coreDraft.probeUrl} oninput={() => coreDirty = true} placeholder="URL сервера по умолчанию" />
                      </label>
                    </div>
                    <div class="setting-row-inline between">
                      <span>Рвать активные соединения при смене узла</span>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={coreDraft.interruptOnSwitch}
                        aria-label="Рвать соединения при смене узла"
                        disabled={busy}
                        onclick={() => { coreDraft.interruptOnSwitch = !coreDraft.interruptOnSwitch; coreDirty = true }}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>
                  </div>

                  <div class="settings-section flex between">
                    <button type="button" class="small ghost" disabled={busy} onclick={resetCoreSettingsForm}>По умолчанию</button>
                    <button type="submit" class="small primary" disabled={busy}>Сохранить и применить</button>
                  </div>
                </div>
              </form>
            </div>

          {:else if settingsTab === 'updates'}
            <div class="settings-pane stack">
              {@render updatesCard()}
            </div>
          {/if}
        </div>
      {/if}
      {#if isServerMode}
        <div class="server-embed-wrap" hidden={!(isServerTab || (tab === 'settings' && settingsTab === 'server'))}>
          <AdminApp
            bind:this={adminRef}
            embedded
            externalView={adminExternalView}
            hideDesktopAppSettings
            onHealthChange={(ok: boolean) => { serverHealthOk = ok }}
            onDataLoaded={(state: AdminState) => {
              serverProxiesCount = state.proxies.length
              const active = state.devices.filter(d => d.status !== 'revoked' && !d.expired)
              serverDevicesCount = active.length
              serverOnlineDevices = active.filter(d => d.online).length
            }}
            onNavigate={(next) => {
              if (next === 'settings') {
                tab = 'settings'
                settingsTab = 'server'
              } else {
                tab = `srv-${next}`
              }
            }}
            onStateMutated={() => { void syncAgentAfterServerChange() }}
          />
        </div>
      {/if}
    </main>

    {#if android}
      <nav class="bottom-nav" aria-label="Разделы">
        <button type="button" class:current={tab === 'home'} onclick={() => tab = 'home'}>
          <Shield size={16} />
          <span>Главная</span>
        </button>
        <button type="button" class:current={tab === 'resources'} onclick={() => tab = 'resources'}>
          <Layers size={16} />
          <span>Ресурсы</span>
        </button>
        <button type="button" class:current={tab === 'settings'} onclick={() => { tab = 'settings'; void run('update-status') }}>
          <Settings size={16} />
          <span>Настройки</span>
          {#if update?.offer && !update.paused}<span class="nav-upd-dot mobile" aria-label="Доступно обновление"></span>{/if}
        </button>
      </nav>
    {/if}
    </div>
  </div>
{/if}

<dialog
  bind:this={resourceModal}
  onpointerdown={e => { resourceBackdropDown = e.target === resourceModal }}
  onclick={e => { if (resourceBackdropDown && e.target === resourceModal) resourceModal?.close(); resourceBackdropDown = false }}
  onclose={() => { resourceBackdropDown = false }}
>
  <div class="stack">
    <div class="between">
      <h2>Добавить ресурс</h2>
      <button type="button" class="small ghost" aria-label="Закрыть" onclick={() => resourceModal?.close()}><X size={16} /></button>
    </div>

    <div class="stack modal-section">
      <div class="between">
        <span class="modal-label">{android ? 'Установленные приложения' : 'Открытые приложения'}</span>
        <button type="button" class="small ghost" disabled={busy} onclick={() => run('list-apps')}><RefreshCw size={12} /></button>
      </div>
      <input type="search" placeholder={android ? 'Поиск приложения…' : 'Поиск процесса (.exe)…'} bind:value={appSearch} />
      <div class="app-scroll bordered">
        {#each filteredApps as item (item.path)}
          <button type="button" class="app-pick between" disabled={busy} onclick={() => addResourceFromApp(item)}>
            <span class="flex app-pick-left">
              {#if item.icon}<img src={item.icon} alt="" width="24" height="24" />{:else}<Monitor size={18} />{/if}
              <span class="card-head">
                <strong>{item.name}</strong>
                <small class="mono muted app-path">{item.path}</small>
              </span>
            </span>
            <span class="pick-cta">Выбрать</span>
          </button>
        {:else}
          <p class="empty pad">{busy ? 'Загрузка…' : 'Приложения не найдены'}</p>
        {/each}
      </div>
    </div>

    {#if !android}
      <div class="stack modal-section">
        <span class="modal-label">Или путь к программе (.exe)</span>
        <div class="inline-add">
          <input
            type="text"
            class="mono"
            placeholder="C:\Program Files\App\app.exe"
            bind:value={customExePath}
            onkeydown={e => { if (e.key === 'Enter') { e.preventDefault(); void addResourceFromExePath() } }}
          />
          <button type="button" class="small" disabled={busy || !customExePath.trim()} onclick={addResourceFromExePath}>Добавить</button>
        </div>
      </div>
    {/if}

    <form class="stack modal-section bordered-top" onsubmit={confirmCustomResource}>
      <span class="modal-label">Сайт или группа</span>
      <input required placeholder="Название (YouTube, dev.local)" bind:value={newResName} />
      <input class="mono" placeholder="Домены через запятую (например *.ozon.ru, *.ozone.ru)" bind:value={newResAddr} />
      <div class="field-row">
        <select bind:value={newResStorage}>
          <option value="local">Локально</option>
          {#if data?.canEditGlobal}
            <option value="global">На сервер</option>
          {/if}
        </select>
        <select bind:value={newResRoute}>
          <option value="PROXY">Прокси</option>
          <option value="LOCAL_DIRECT">Прямой</option>
          <option value="BLOCK">Блок</option>
        </select>
      </div>
      <button class="primary" disabled={busy}>Создать</button>
    </form>
  </div>
</dialog>

{#if toast}
  <div class="toast-float" role="status">
    <span class="toast-dot {toast.kind}"></span>
    <span>{toast.msg}</span>
  </div>
{/if}

<style>
  .shell-frame {
    min-height: 100vh;
    width: 100%;
    display: flex;
    flex-direction: column;
    background: #0E0E11;
  }
  .shell-frame.desktop-full { max-width: none; margin: 0; border: 0; }
  .shell-frame.desktop-shell {
    max-width: none;
    margin: 0;
    border: 0;
    display: grid;
    grid-template-columns: 230px minmax(0, 1fr);
    min-height: 100vh;
    background: var(--hp-bg);
  }
  .shell-frame.mobile-frame { max-width: 480px; margin: 0 auto; background: var(--hp-bg); border: 0; }

  .agent-aside {
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
    padding: 16px 12px;
    border-right: 1px solid var(--hp-border);
    background: #09090B;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .aside-brand { padding: 4px 8px 6px; }
  .aside-nav { display: grid; gap: 3px; }
  .aside-nav button {
    justify-content: flex-start;
    background: transparent;
    border-color: transparent;
    color: #A1A1AA;
    width: 100%;
    font-size: .82rem;
    font-weight: 500;
    border-radius: 10px;
    padding: 8px 12px;
  }
  .aside-nav button:hover { color: #FFFFFF; background: rgba(255, 255, 255, 0.04); border-color: transparent; }
  .aside-nav button.current {
    background: rgba(255, 255, 255, 0.09);
    color: #FFFFFF;
    border-color: rgba(255, 255, 255, 0.08);
  }
  .aside-group-label {
    font-size: .65rem;
    font-weight: 600;
    letter-spacing: .07em;
    text-transform: uppercase;
    color: #71717A;
    padding: 4px 12px 2px;
  }
  .aside-group-label:not(:first-child) { margin-top: 10px; }
  .aside-footer {
    margin-top: auto;
    padding: 6px;
    border-radius: 12px;
    border: 1px solid rgba(255, 255, 255, 0.06);
    background: rgba(255, 255, 255, 0.02);
    gap: 2px;
  }
  .aside-tun, .aside-addr { width: 100%; justify-content: flex-start; padding: 6px 8px; border-radius: 8px; }
  .aside-addr { justify-content: space-between; }

  .agent-workspace { min-width: 0; min-height: 100vh; display: flex; flex-direction: column; background: #0E0E11; }
  .mobile-workspace { flex: 1; display: flex; flex-direction: column; min-width: 0; }

  .app-header {
    min-height: 54px;
    padding: max(10px, env(safe-area-inset-top)) clamp(18px, 3vw, 28px) 10px;
    border-bottom: 1px solid var(--hp-border);
    background: #09090B;
    color: #A1A1AA;
    font-size: .8rem;
    gap: 10px;
  }
  .header-context { color: #D4D4D8; font-weight: 500; }
  .header-statuses { gap: 8px; }
  .status-chip {
    display: inline-flex;
    align-items: center;
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid rgba(255, 255, 255, 0.08);
    background: rgba(255, 255, 255, 0.035);
  }
  .busy-chip { color: #E4E4E7; font-size: .72rem; }
  .mobile-frame .app-header { background: var(--hp-surface); padding-inline: 14px; }
  .desktop-full .app-header { background: #09090B; }
  .stage-center { flex: 1; display: grid; place-items: center; padding: 24px; }
  .stage-body { flex: 1; padding: 18px; overflow-y: auto; align-content: start; }
  .agent-content {
    width: 100%;
    max-width: 1120px;
    margin: 0 auto;
    padding: 20px clamp(18px, 3vw, 28px) 32px;
    gap: 16px;
    align-content: start;
  }
  .page-title { min-height: 34px; flex-wrap: wrap; gap: 12px; }
  .page-title h1 { font-size: 1.3rem; font-weight: 600; color: #FFFFFF; margin: 0; }
  .mobile-frame .stage-body { padding: 14px; padding-bottom: 84px; }

  .banner-card { padding: 16px 18px; gap: 10px; }
  .banner-warn {
    border-color: rgba(245, 158, 11, 0.25);
    background: linear-gradient(180deg, rgba(245, 158, 11, 0.06), rgba(18, 18, 21, 0.96));
  }
  .banner-btn { align-self: flex-start; }
  .server-embed-wrap[hidden] { display: none; }

  .mode-switch-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
  }
  .mode-switch-seg { min-width: 260px; }

  .onboarding-card { width: min(100%, 420px); padding: 24px; gap: 18px; }
  .onboarding-wrap { width: min(100%, 460px); margin: 0 auto; }
  .center-stack { display: grid; gap: 8px; justify-items: center; text-align: center; }
  .center-row { justify-content: center; }
  .choice-card { width: 100%; text-align: left; padding: 14px 16px; border-radius: 14px; }
  .choice-card:hover { border-color: rgba(255, 255, 255, 0.25); }
  .field-title { font-size: .82rem; font-weight: 600; color: #FFFFFF; }
  .flex-1 { flex: 1; }

  .home-list {
    max-width: 760px;
    margin: 0 auto;
    width: 100%;
    display: grid;
    gap: 12px;
    align-content: start;
  }
  .home-panel { max-width: 460px; margin: 4px auto; width: 100%; display: grid; gap: 18px; }
  .home-card { padding: 22px; gap: 18px; }
  .power-hero { padding: 18px 20px; gap: 12px; }
  .power-hero-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
  }
  .power-hero-main {
    display: flex;
    align-items: center;
    gap: 14px;
    min-width: 0;
  }
  .power-btn.compact {
    width: 54px;
    height: 54px;
    border-radius: 15px;
    flex: none;
  }
  .power-status.left { text-align: left; min-width: 0; }
  .hero-mode { min-width: 280px; flex: 0 1 320px; }
  .home-row { padding: 12px 16px; gap: 12px; }
  .home-row-title { font-size: .84rem; font-weight: 500; color: #F4F4F5; }
  .mini-res-row { padding: 10px 16px; font-size: .8rem; }
  .compact-empty { gap: 10px; }
  .resources-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 16px; align-content: start; }
  .settings-tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    padding-bottom: 12px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
  }
  .settings-tabs button {
    min-height: 36px;
    padding: 8px 14px;
    border-radius: 10px;
    font-size: .82rem;
    font-weight: 500;
    color: #A1A1AA;
    background: transparent;
    border: 1px solid transparent;
    gap: 8px;
  }
  .settings-tabs button:hover {
    color: #FFFFFF;
    background: rgba(255, 255, 255, 0.05);
  }
  .settings-tabs button.active {
    color: #FFFFFF;
    background: rgba(255, 255, 255, 0.1);
    border-color: rgba(255, 255, 255, 0.14);
  }
  .settings-pane { width: min(100%, 760px); gap: 16px; }
  .settings-section { padding: 14px 16px; gap: 12px; }
  .tab-dot { width: 7px; height: 7px; border-radius: 999px; flex: none; }
  .tab-dot.ok { background: #10B981; }
  .tab-dot.warn { background: #F59E0B; }
  .path-chip {
    max-width: 210px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .power-zone { display: grid; gap: 12px; justify-items: center; text-align: center; padding: 4px 0; }
  .power-btn {
    width: 68px;
    height: 68px;
    border-radius: 18px;
    border: 1px solid rgba(255, 255, 255, 0.12);
    background: rgba(255, 255, 255, 0.04);
    color: #A1A1AA;
    padding: 0;
  }
  .power-btn.mobile { width: 92px; height: 92px; border-radius: 999px; border-width: 2px; }
  .power-btn:hover:not(:disabled) { color: #FFFFFF; background: rgba(255, 255, 255, 0.07); }
  .power-btn.active {
    background: rgba(16, 185, 129, 0.1);
    border-color: rgba(16, 185, 129, 0.48);
    color: #6EE7B7;
  }
  .status-title { font-size: 1.05rem; font-weight: 600; color: #FFFFFF; }
  .status-sub { font-size: .78rem; color: #A1A1AA; margin-top: 2px; }
  .telemetry-txt { color: #6EE7B7; font-size: .74rem; }
  .warn-txt { color: #FCD34D; }

  .mode-box { gap: 8px; }
  .three-cols { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .two-cols { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .base-route-bar {
    padding: 8px 12px;
    border-radius: 12px;
    background: rgba(255, 255, 255, 0.025);
    border: 1px solid rgba(255, 255, 255, 0.06);
    font-size: .76rem;
  }
  .mini { padding: 2px; border-radius: 9px; }
  .mini > button { min-height: 24px; padding: 2px 9px; font-size: .74rem; border-radius: 7px; }

  .node-list { gap: 10px; }
  .node-label {
    font-size: .72rem;
    font-weight: 600;
    letter-spacing: .04em;
    text-transform: uppercase;
    color: #A1A1AA;
  }
  .proxy-pick {
    width: 100%;
    padding: 10px 14px;
    border-radius: 12px;
    border: 1px solid rgba(255, 255, 255, 0.07);
    background: rgba(9, 9, 11, 0.6);
    text-align: left;
    justify-content: space-between;
  }
  .proxy-pick.selected { background: rgba(255, 255, 255, 0.06); border-color: rgba(255, 255, 255, 0.25); }
  .node-dot { width: 8px; height: 8px; border-radius: 999px; background: #52525B; flex: none; }
  .node-dot.on { background: #F4F4F5; }

  .tun-pill {
    background: transparent;
    border-color: transparent;
    min-height: 28px;
    padding: 4px 6px;
    color: #A1A1AA;
    font-size: .76rem;
  }
  .tun-pill:hover:not(:disabled) {
    background: rgba(255, 255, 255, 0.05);
    border-color: transparent;
    color: #FFFFFF;
  }
  .tun-dot { width: 8px; height: 8px; border-radius: 999px; background: #52525B; }
  .tun-dot.on { background: #34D399; }

  .hp-card.flush { padding: 0; overflow: hidden; }
  .card-bar { padding: 10px 14px; border-bottom: 1px solid rgba(255, 255, 255, 0.06); background: rgba(255, 255, 255, 0.02); }
  .section-title { font-size: .8rem; font-weight: 600; color: #E4E4E7; }
  .section-label { font-size: .72rem; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; color: #A1A1AA; }
  .ro-badge { font-size: .7rem; color: #FCD34D; }
  .list-divide > div { border-bottom: 1px solid rgba(255, 255, 255, 0.06); }
  .list-divide > div:last-child { border-bottom: 0; }
  .pad { padding: 14px; }

  .res-header { padding: 10px 14px; }
  .res-header:hover { background: rgba(255, 255, 255, 0.02); }
  .res-trigger {
    flex: 1;
    min-width: 0;
    justify-content: flex-start;
    background: transparent;
    border-color: transparent;
    padding: 0;
    min-height: 0;
    text-align: left;
    gap: 10px;
  }
  .res-trigger:hover { background: transparent; border-color: transparent; }
  .res-icon {
    width: 28px;
    height: 28px;
    border-radius: 8px;
    background: rgba(255, 255, 255, 0.05);
    border: 1px solid rgba(255, 255, 255, 0.1);
    display: grid;
    place-items: center;
    color: #D4D4D8;
    flex: none;
  }
  .count-tag { font-size: .68rem; color: #71717A; }
  .res-body {
    background: rgba(9, 9, 11, 0.72);
    border-top: 1px solid rgba(255, 255, 255, 0.05);
    padding: 12px 14px;
    gap: 10px;
  }
  .route-choice { min-height: 26px; padding: 3px 9px; font-size: .72rem; background: transparent; color: #A1A1AA; }
  .route-choice.selected { background: #F4F4F5; color: #09090B; border-color: #F4F4F5; font-weight: 600; }

  .entries-box-card {
    border-radius: 12px;
    border: 1px solid rgba(255, 255, 255, 0.06);
    background: rgba(18, 18, 21, 0.72);
  }
  .entry-item { padding: 8px 10px; font-size: .76rem; }
  .entry-left { min-width: 0; flex: 1; flex-wrap: nowrap; }
  .type-chip {
    flex: none;
    font-size: .6rem;
    text-transform: uppercase;
    padding: 2px 6px;
    border-radius: 5px;
    background: rgba(255, 255, 255, 0.06);
    color: #A1A1AA;
  }
  .entry-val, .rule-pat {
    font-size: .74rem;
    color: #E4E4E7;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    display: block;
  }
  .entry-val.disabled, .rule-pat.disabled { color: #71717A; text-decoration: line-through; }
  .inline-toggle {
    min-height: 22px;
    padding: 2px 7px;
    font-size: .68rem;
    background: transparent;
    border-color: transparent;
    color: #71717A;
  }
  .inline-toggle.on { color: #34D399; }
  .icon-x { min-height: 24px; padding: 3px; background: transparent; border-color: transparent; color: #71717A; }
  .icon-x:hover:not(:disabled) { color: #FB7185; background: transparent; border-color: transparent; }

  .inline-add { display: flex; gap: 6px; }
  .inline-add input { min-height: 32px; padding: 5px 10px; font-size: .75rem; border-radius: 8px; }
  .inline-add button { min-height: 32px; padding: 4px 11px; border-radius: 8px; }

  .live-row { display: flex; align-items: center; gap: 10px; padding: 9px 2px; cursor: pointer; }
  .settings-panel { gap: 16px; }
  .sub-box { gap: 10px; padding-top: 4px; }
  .row-sm { font-size: .78rem; }
  .proto-row { display: grid; grid-template-columns: 112px minmax(0, 1fr); gap: 8px; }
  .pass-wrap { position: relative; }
  .pass-wrap input { padding-right: 36px; }
  .eye-btn {
    position: absolute;
    right: 4px;
    top: 4px;
    min-height: 30px;
    padding: 4px 8px;
    background: transparent;
    border-color: transparent;
    color: #A1A1AA;
  }
  .eye-btn:hover { color: #FFFFFF; background: transparent; border-color: transparent; }

  .setting-row { padding: 12px 16px; font-size: .8rem; }
  .setting-row-inline { padding: 8px 0; font-size: .8rem; gap: 12px; }
  .adv-details { border-top: 1px solid rgba(255, 255, 255, 0.06); padding: 12px 16px; font-size: .78rem; }
  .adv-details summary { cursor: pointer; color: #A1A1AA; }
  .adv-form { margin-top: 10px; gap: 10px; }
  .full-w { width: 100%; }
  .diag-res { font-size: .8rem; color: #E4E4E7; font-weight: 500; }

  .logs-panel { gap: 16px; }
  .logs-actions { gap: 8px; flex-wrap: wrap; }
  .logs-meta-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 16px;
  }
  .logs-meta-bar .card-head { min-width: 0; flex: 1; }
  .log-path-text {
    display: block;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: .74rem;
  }
  .conn-list { max-height: 320px; overflow-y: auto; }
  .conn-row { padding: 8px 16px; gap: 12px; font-size: .78rem; }
  .conn-left { min-width: 0; flex: 1; gap: 8px; flex-wrap: nowrap; }
  .conn-right { flex: none; gap: 8px; max-width: 45%; flex-wrap: nowrap; }
  .logs-filter-seg { grid-auto-flow: column; grid-auto-columns: max-content; }
  .conn-target {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: #F4F4F5;
  }
  .conn-meta {
    max-width: 190px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: .7rem;
  }
  .live-chip { background: rgba(16, 185, 129, 0.14); color: #6EE7B7; }
  .log-viewer {
    margin: 0;
    padding: 12px 16px;
    max-height: 360px;
    overflow: auto;
    font-size: .74rem;
    line-height: 1.5;
    color: #E4E4E7;
    background: #09090B;
    white-space: pre-wrap;
    word-break: break-word;
  }

  .bottom-nav {
    position: sticky;
    bottom: 0;
    z-index: 20;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 4px;
    padding: 8px 10px max(10px, env(safe-area-inset-bottom));
    background: var(--hp-surface);
    border-top: 1px solid rgba(255, 255, 255, 0.07);
  }
  .bottom-nav button {
    flex-direction: column;
    gap: 3px;
    min-height: 44px;
    padding: 6px 4px;
    border-radius: 12px;
    border-color: transparent;
    background: transparent;
    color: #A1A1AA;
    font-size: .68rem;
  }
  .bottom-nav button.current { background: rgba(255, 255, 255, 0.1); color: #FFFFFF; }

  .modal-section { gap: 8px; }
  .modal-label { font-size: .74rem; font-weight: 500; color: #A1A1AA; }
  .bordered-top { padding-top: 12px; border-top: 1px solid rgba(255, 255, 255, 0.08); }
  .app-scroll { display: flex; flex-direction: column; max-height: 210px; overflow-y: auto; gap: 2px; }
  .app-scroll.bordered { border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 12px; background: #09090B; }
  .app-pick {
    width: 100%;
    flex-shrink: 0;
    flex-wrap: nowrap;
    align-items: center;
    gap: 10px;
    min-height: 48px;
    padding: 8px 10px;
    border-radius: 0;
    border: 0;
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
    background: transparent;
    text-align: left;
  }
  .app-pick:last-child { border-bottom: 0; }
  .app-pick:hover:not(:disabled) { background: rgba(255, 255, 255, 0.05); border-color: rgba(255, 255, 255, 0.06); }
  .app-pick-left { min-width: 0; flex: 1; flex-wrap: nowrap; align-items: center; gap: 10px; overflow: hidden; }
  .app-pick-left img { flex: none; width: 24px; height: 24px; border-radius: 6px; object-fit: contain; }
  .app-pick-left .card-head { min-width: 0; flex: 1; }
  .app-pick-left strong { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .app-path { display: block; font-size: .68rem; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pick-cta { font-size: .7rem; color: #E4E4E7; flex: none; }

  .toast-float {
    position: fixed;
    right: 16px;
    bottom: 16px;
    z-index: 60;
    padding: 9px 14px;
    border-radius: 12px;
    border: 1px solid rgba(255, 255, 255, 0.1);
    background: var(--hp-surface);
    color: #F4F4F5;
    font-size: .76rem;
    font-weight: 500;
    display: flex;
    align-items: center;
    gap: 8px;
    box-shadow: 0 18px 40px -10px rgba(0, 0, 0, 0.85);
  }
  .toast-dot { width: 6px; height: 6px; border-radius: 999px; background: #E4E4E7; }
  .toast-dot.success { background: #34D399; }
  .toast-dot.warn { background: #FBBF24; }
  .hp-update-banner {
    padding: 8px 12px;
    border-radius: 12px;
    border: 1px solid rgba(16, 185, 129, 0.3);
    background: rgba(16, 185, 129, 0.1);
    color: #D1FAE5;
    font-size: .8rem;
    gap: 12px;
  }
  .nav-upd-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    background: #10B981;
    margin-left: auto;
    flex: none;
  }
  .nav-upd-dot.mobile {
    position: absolute;
    top: 6px;
    right: 18px;
    margin-left: 0;
  }
  .bottom-nav button { position: relative; }
  .ext-path-box {
    padding: 8px 12px;
    border-radius: 8px;
    border: 1px solid rgba(255, 255, 255, 0.08);
    background: #09090B;
    gap: 8px;
    flex-wrap: wrap;
  }
  .ext-path-box .log-path-text { min-width: 0; flex: 1 1 160px; }

  @media (max-width: 800px) {
    .shell-frame.desktop-shell { display: flex; flex-direction: column; }
    .agent-aside {
      position: static;
      height: auto;
      gap: 10px;
      padding: 12px;
      border-right: 0;
      border-bottom: 1px solid var(--hp-border);
    }
    .aside-nav { display: flex; flex-wrap: wrap; }
    .aside-nav button { width: auto; min-height: 34px; }
    .aside-group-label { display: none; }
    .aside-footer { display: none; }
  }
  @media (max-width: 640px) {
    .hero-mode { width: 100%; flex: 1 1 100%; min-width: 0; }
  }
  @media (max-width: 420px) {
    .app-header { padding: 10px 12px; }
  }
</style>
