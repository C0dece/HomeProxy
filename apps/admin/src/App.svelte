<script lang="ts">
  import {
    Activity, ArrowRight, ChevronDown, ChevronRight, Copy, DatabaseBackup,
    Download, FolderOpen, Globe, HardDrive, KeyRound, Layers, LayoutDashboard,
    Link2, LogOut, Monitor, Plus, RefreshCw, Router, Settings, Shield, Trash2,
    Upload, X
  } from 'lucide-svelte'
  import { onMount } from 'svelte'
  import Brand from '../../../packages/ui/Brand.svelte'
  import { actionNames, detectEntryKind, entryBadge, formatEntryDisplay, scopeOf } from '../../../packages/shared/models'
  import type { Action, Rule, RuleKind, ServiceGroup, ServiceGroupEntry } from '../../../packages/shared/models'
  import {
    admin, allowServerFirewall, applyPublicServerUpdate, checkPublicServerUpdate,
    ensureDesktopServer, exportServerBundle, fetchHealth, getCoreSettings,
    getServerFirewallStatus, getServerGuiSettings, isDesktopGui, openServerFolder,
    pickBackupFile, pickFolder, restartDesktopServer, restoreServerBundle,
    saveBackupFile, saveCoreSettings, setServerGuiSettings
  } from './api'
  import type {
    AutoBackupConfig, BackupBundleResult, Device, NetworkConfig,
    NetworkDiagnosis, Proxy, ServerCoreSettings, ServerFirewallStatus,
    ServerGuiSettings, ServerUpdateCheck, State, UpdateEntry, UpdatePolicy, User
  } from './api'

  const TOKEN_KEY = 'homeproxy_admin_token'

  let {
    embedded = false,
    externalView = undefined,
    hideDesktopAppSettings = false,
    onStateMutated = undefined,
    onHealthChange = undefined,
    onDataLoaded = undefined,
    onNavigate = undefined
  }: {
    embedded?: boolean
    externalView?: 'overview' | 'resources' | 'proxies' | 'access' | 'settings'
    hideDesktopAppSettings?: boolean
    onStateMutated?: () => void
    onHealthChange?: (healthy: boolean, version?: string) => void
    onDataLoaded?: (state: State) => void
    onNavigate?: (view: 'overview' | 'resources' | 'proxies' | 'access' | 'settings') => void
  } = $props()

  const views = [
    { id: 'overview', label: 'Обзор', icon: LayoutDashboard },
    { id: 'resources', label: 'Ресурсы', icon: Layers },
    { id: 'proxies', label: 'Прокси-узлы', icon: Router },
    { id: 'access', label: 'Доступ и ссылки', icon: KeyRound },
    { id: 'settings', label: 'Система', icon: Settings }
  ] as const

  const eventNames: Record<string, string> = {
    'user.created': 'Создан профиль',
    'user.updated': 'Изменён профиль',
    'user.permissions': 'Обновлены права профиля',
    'user.deleted': 'Удалён профиль',
    'proxy.saved': 'Сохранён прокси',
    'proxy.deleted': 'Удалён прокси',
    'device.invited': 'Создана ссылка',
    'device.sub_link': 'Выпущена ссылка подключения',
    'device.sub_activated': 'Устройство подключено по подписке',
    'device.connected': 'Устройство подключено',
    'device.updated': 'Обновлены параметры устройства',
    'device.access_updated': 'Изменён доступ устройства',
    'device.revoked': 'Ссылка закрыта',
    'device.history_cleared': 'Очищена история устройств',
    'rule.saved': 'Сохранено правило',
    'rule.deleted': 'Удалено правило',
    'group.saved': 'Сохранён ресурс',
    'group.deleted': 'Удалён ресурс',
    'routes.saved': 'Назначены прокси',
    'client-update-policy.saved': 'Изменена политика обновлений клиентов'
  }

  const routeOptions: { id: Action; label: string }[] = [
    { id: 'PROXY', label: 'Прокси' },
    { id: 'LOCAL_DIRECT', label: 'Напрямую' }
  ]

  type EntrySelectKind = 'site' | 'ip_cidr' | 'process' | 'package'
  const entrySelectNames: Record<EntrySelectKind, string> = {
    site: 'Сайт / домен',
    ip_cidr: 'IP / подсеть',
    process: 'Приложение Windows (.exe)',
    package: 'Приложение Android (ID пакета)'
  }

  const releasePlatforms: Record<string, string> = {
    windows: 'Windows',
    android: 'Android',
    browser: 'Расширение',
    ios: 'sing-box'
  }

  const updateOutcomes: Record<UpdateEntry['outcome'], string> = {
    installed: 'Установлено',
    'no-update': 'Нет совместимого обновления',
    completed: 'Проверка завершена',
    failed: 'Ошибка',
    paused: 'Пропущено по политике'
  }

  const updatePhases: Record<UpdateEntry['phase'], string> = {
    prerequisites: 'Подготовка',
    recovery: 'Восстановление',
    apply: 'Проверка и установка',
    policy: 'Чтение политики'
  }

  type Dialog = 'invite' | 'device' | 'proxy' | 'user' | 'routes' | 'rule' | 'group' | 'bulk-text'
  const dialogNames: Record<Dialog, string> = {
    invite: 'Новая ссылка',
    device: 'Параметры устройства',
    proxy: 'Прокси-узел',
    user: 'Профиль',
    routes: 'Очередь прокси',
    rule: 'Точечное правило',
    group: 'Группа ресурсов',
    'bulk-text': 'Текстовый редактор ресурсов'
  }

  let view = $state<typeof views[number]['id']>('overview')
  let serverSettingsTab = $state<'general' | 'network' | 'core' | 'backup'>('general')
  let accessSub = $state<'active' | 'history'>('active')
  let expandedGroupId = $state<string | null>(null)
  let expandedClusterKey = $state<string | null>(null)
  let inlineEntryInputs = $state<Record<string, string>>({})
  let resFilter = $state<'all' | 'PROXY' | 'LOCAL_DIRECT' | 'duplicates'>('all')
  let quickInput = $state('')
  let quickAction = $state<Action>('PROXY')
  let quickTarget = $state<string>('__rule__')
  let bulkText = $state('')
  const desktopGui = isDesktopGui()
  let desktopConnecting = $state(desktopGui)
  let guiSettings = $state<ServerGuiSettings | null>(null)

  let data = $state<State>()
  let token = $state('')
  let keyInput = $state('')
  let search = $state('')
  let error = $state('')
  let message = $state('')
  let connected = $state(false)
  let busy = $state(false)
  let busyLabel = $state('')
  let pendingQuick = $state(0)
  let quickChain: Promise<void> = Promise.resolve()
  let modal = $state<HTMLDialogElement>()
  let modalBackdropDown = false
  let dialog = $state<Dialog>('invite')

  let userId = $state('')
  let label = $state('')
  let inviteLinkType = $state<'permanent' | 'temp'>('permanent')
  let inviteDurationVal = $state(24)
  let inviteDurationUnit = $state<'h' | 'd' | 'm'>('h')
  let inviteCanEditGlobal = $state(false)
  let link = $state('')

  let editingDevice = $state<Device>()
  let deviceLabel = $state('')
  let deviceAccessEnabled = $state(true)
  let deviceCanEditGlobal = $state(false)
  let deviceLinkType = $state<'permanent' | 'temp'>('permanent')
  let deviceDurationVal = $state(24)
  let deviceDurationUnit = $state<'h' | 'd' | 'm'>('h')
  let deviceUserId = $state('')
  let deviceShareLink = $state('')
  let loadingDeviceLink = $state(false)

  let editingProxy = $state<Proxy>()
  let proxyHeadersText = $state('')
  let editingUser = $state<User>()
  let editingRule = $state<Rule>()
  let editingGroup = $state<ServiceGroup>()
  let groupName = $state('')
  let groupAction = $state<Action>('PROXY')
  let groupEnabled = $state(true)
  let groupLocked = $state(false)
  let groupEntries = $state<ServiceGroupEntry[]>([])
  let newEntryKind = $state<EntrySelectKind>('site')
  let newEntryPattern = $state('')
  let ruleSelectKind = $state<'site' | 'process' | 'package'>('site')
  let selected = $state<string[]>([])
  let candidate = $state('')
  let systemHealth = $state<boolean | null>(null)
  let serverRelease = $state<{ version: string; api: number; dbSchema: number } | null>(null)
  let updateHistory = $state<Promise<UpdateEntry[] | null>>()
  let updatePolicy = $state<Promise<UpdatePolicy | null>>()
  let clientUpdatePolicy = $state<Promise<{ paused: boolean } | null>>()
  let serverUpdate = $state<ServerUpdateCheck | null>(null)
  let checkingUpdate = $state(false)
  let updatingServer = $state(false)
  let publicUpdateNote = $state('')
  let publicUpdateRemoteOnly = $state(false)
  let dismissedServerUpdate = $state('')

  // Network & backup state
  let networkConfig = $state<NetworkConfig | null>(null)
  let netTab = $state<'lan' | 'remote'>('remote')
  let netPublicUrl = $state('')
  let netApiPort = $state(8443)
  let netTunnelHost = $state('')
  let netTunnelPort = $state(8444)
  let netUpnpEnabled = $state(false)
  let netDdnsUrl = $state('')
  let netRestartRequired = $state(false)
  let diagnosingNetwork = $state(false)
  let firewallStatus = $state<ServerFirewallStatus | null>(null)

  let autoBackup = $state<AutoBackupConfig | null>(null)
  let abEnabled = $state(false)
  let abDir = $state('')
  let abIntervalHours = $state(24)
  let abKeepCount = $state(7)
  let runningAutoBackup = $state(false)
  let exportingBundle = $state(false)
  let restoringBundle = $state(false)

  // Server sing-box core settings
  let serverCore = $state<ServerCoreSettings | null>(null)
  let coreLogLevel = $state<'disabled' | 'error' | 'warn' | 'info' | 'debug'>('disabled')
  let coreAllowUdp = $state(false)
  let coreDnsCache = $state(4096)
  let coreKeepAlive = $state(20)
  let coreKeepAliveInterval = $state(10)
  let coreConnectTimeout = $state(5)
  let coreTcpFastOpen = $state(true)
  let coreDnsPreset = $state<'system' | 'cloudflare' | 'quad9' | 'google' | 'custom'>('system')
  let coreDnsAddress = $state('')
  let coreDnsServerName = $state('')
  let coreServerName = $state('')
  let coreHandshakeHost = $state('')
  let coreHandshakePort = $state(443)
  let coreProbeUrl = $state('')

  let title = $derived(views.find(item => item.id === view)?.label ?? 'Обзор')
  let activeDevices = $derived(
    (data?.devices ?? [])
      .filter(d => d.status !== 'revoked' && !d.expired)
      .slice()
      .sort((a, b) => a.label.localeCompare(b.label, 'ru', { sensitivity: 'base' }) || a.id.localeCompare(b.id))
  )
  let historyDevices = $derived(
    (data?.devices ?? [])
      .filter(d => d.status === 'revoked' || Boolean(d.expired))
      .slice()
      .sort((a, b) => (b.closedAt ?? b.seen ?? 0) - (a.closedAt ?? a.seen ?? 0) || a.id.localeCompare(b.id))
  )
  let onlineCount = $derived(activeDevices.filter(d => d.online).length)

  function matches(...fields: string[]) {
    return fields.join(' ').toLowerCase().includes(search.trim().toLowerCase())
  }

  const stamp = (value?: number) => value
    ? new Intl.DateTimeFormat('ru', { dateStyle: 'short', timeStyle: 'short' }).format(value * 1000)
    : 'Нет данных'

  const username = (id?: string) => data?.users.find(user => user.id === id)?.name ?? 'Общий профиль'

  function platformLabel(device: Device): string {
    if (device.platform) return releasePlatforms[device.platform] ?? device.platform
    if (device.universal && device.status === 'invited') return 'Автоопределение'
    return device.transport === 'browser' ? 'Расширение' : 'ПК / Android'
  }

  function formatLinkBadge(device: Device): string {
    if (device.linkType === 'permanent' || device.expires === 0) return 'Бессрочная'
    const sec = device.linkDurationSec || 0
    if (sec > 0) {
      if (sec % 86400 === 0) return `Временная · ${sec / 86400}д`
      if (sec % 3600 === 0) return `Временная · ${sec / 3600}ч`
      return `Временная · ${Math.max(1, Math.round(sec / 60))}мин`
    }
    return 'Временная'
  }

  function routePillClass(act: Action): string {
    if (act === 'BLOCK') return 'block'
    if (act === 'LOCAL_DIRECT' || act === 'SERVER_DIRECT') return 'direct'
    return 'proxy'
  }

  function routeLabel(act: Action): string {
    if (act === 'PROXY') return 'Прокси'
    if (act === 'LOCAL_DIRECT') return 'Напрямую'
    if (act === 'SERVER_DIRECT') return 'Через сервер'
    if (act === 'BLOCK') return 'Блок'
    return actionNames[act] ?? act
  }

  function baseDomainKey(pattern: string, kind: RuleKind): string {
    if (kind !== 'domain' && kind !== 'suffix') return `${kind}:${pattern.toLowerCase()}`
    const clean = pattern.trim().toLowerCase().replace(/^\*\./, '')
    const parts = clean.split('.').filter(Boolean)
    if (parts.length <= 2) return clean
    const lastTwo = parts.slice(-2).join('.')
    if (parts.length >= 3 && /^(co|com|org|net|gov|edu)\.[a-z]{2}$/.test(lastTwo)) {
      return parts.slice(-3).join('.')
    }
    return lastTwo
  }

  type DuplicateOccurrence = {
    source: 'group' | 'rule'
    label: string
    action: Action
    group?: ServiceGroup
    rule?: Rule
  }

  type DuplicateEntryItem = {
    key: string
    kind: RuleKind
    pattern: string
    occurrences: DuplicateOccurrence[]
  }

  let duplicateEntries = $derived.by((): DuplicateEntryItem[] => {
    const map = new Map<string, DuplicateEntryItem>()
    for (const group of data?.groups ?? []) {
      for (const entry of group.entries) {
        const key = `${entry.kind}:${entry.pattern.trim().toLowerCase()}`
        let item = map.get(key)
        if (!item) {
          item = { key, kind: entry.kind, pattern: entry.pattern, occurrences: [] }
          map.set(key, item)
        }
        item.occurrences.push({
          source: 'group',
          label: group.name,
          action: group.action,
          group
        })
      }
    }
    for (const rule of data?.rules ?? []) {
      const key = `${rule.kind}:${rule.pattern.trim().toLowerCase()}`
      let item = map.get(key)
      if (!item) {
        item = { key, kind: rule.kind, pattern: rule.pattern, occurrences: [] }
        map.set(key, item)
      }
      item.occurrences.push({
        source: 'rule',
        label: 'Отдельное правило',
        action: rule.action,
        rule
      })
    }
    return [...map.values()].filter(item => item.occurrences.length > 1)
  })

  let duplicateKeySet = $derived(new Set(duplicateEntries.map(d => d.key)))

  type RuleCluster = {
    key: string
    label: string
    userId: string
    rules: Rule[]
  }

  let ruleClusters = $derived.by((): RuleCluster[] => {
    const filtered = (data?.rules ?? []).filter(r => {
      if (resFilter === 'duplicates') {
        return duplicateKeySet.has(`${r.kind}:${r.pattern.trim().toLowerCase()}`)
      }
      if (resFilter !== 'all' && r.action !== resFilter) return false
      return matches(r.pattern, username(r.userId), baseDomainKey(r.pattern, r.kind))
    })
    const groups = new Map<string, RuleCluster>()
    for (const r of filtered) {
      const base = baseDomainKey(r.pattern, r.kind)
      const key = `${r.userId ?? ''}::${base}`
      let cluster = groups.get(key)
      if (!cluster) {
        cluster = { key, label: base, userId: r.userId ?? '', rules: [] }
        groups.set(key, cluster)
      }
      cluster.rules.push(r)
    }
    return [...groups.values()]
  })

  let filteredGroups = $derived((data?.groups ?? []).filter(g => {
    if (resFilter === 'duplicates') {
      return g.entries.some(e => duplicateKeySet.has(`${e.kind}:${e.pattern.trim().toLowerCase()}`))
    }
    if (resFilter !== 'all' && g.action !== resFilter) return false
    return matches(g.name, username(g.userId), ...g.entries.map(e => e.pattern))
  }))

  async function load() {
    data = await admin<State>(token, 'state')
    connected = true
    if (expandedGroupId === null && data.groups.length > 0) {
      expandedGroupId = data.groups[0].id ?? null
    }
    try {
      const health = await fetchHealth()
      serverRelease = health.body
      systemHealth = health.ok
    } catch {
      serverRelease = null
      systemHealth = false
    }
    onHealthChange?.(Boolean(systemHealth), serverRelease?.version)
    if (data) onDataLoaded?.(data)
    if (view === 'settings') loadUpdates()
  }

  let silentPending = false
  async function silentLoad() {
    if (!connected || !token || busy || pendingQuick > 0 || modal?.open || silentPending) return
    silentPending = true
    try {
      const next = await admin<State>(token, 'state')
      if (!connected || !token) return
      data = next
      onDataLoaded?.(next)
      try {
        const health = await fetchHealth()
        serverRelease = health.body
        systemHealth = health.ok
        onHealthChange?.(Boolean(systemHealth), serverRelease?.version)
      } catch {
        // Keep last state on transient health timeout during polling.
      }
    } catch {
      // Ignore background poll error to preserve current view.
    } finally {
      silentPending = false
    }
  }

  function applyNetworkForm(cfg: NetworkConfig) {
    networkConfig = cfg
    netTab = cfg.mode === 'lan' ? 'lan' : 'remote'
    netPublicUrl = cfg.publicUrl || ''
    netApiPort = cfg.apiPort || cfg.diagnosis?.apiPort || 8443
    netTunnelHost = cfg.tunnelHost || ''
    netTunnelPort = cfg.tunnelPort || 8444
    netUpnpEnabled = Boolean(cfg.upnpEnabled || cfg.mode === 'upnp')
    netDdnsUrl = cfg.ddnsUrl || ''
    if (cfg.restartRequired !== undefined) {
      netRestartRequired = Boolean(cfg.restartRequired)
    }
  }

  function applyAutoBackupForm(cfg: AutoBackupConfig) {
    autoBackup = cfg
    abEnabled = Boolean(cfg.enabled)
    abDir = cfg.dir || ''
    abIntervalHours = cfg.intervalHours || 24
    abKeepCount = cfg.keepCount || 7
  }

  function applyCoreForm(cfg: ServerCoreSettings) {
    serverCore = cfg
    coreLogLevel = cfg.logLevel || 'disabled'
    coreAllowUdp = Boolean(cfg.allowUdp)
    coreDnsCache = cfg.dnsCacheCapacity || 4096
    coreKeepAlive = cfg.tcpKeepAliveSec || 20
    coreKeepAliveInterval = cfg.tcpKeepAliveIntervalSec || 10
    coreConnectTimeout = cfg.connectTimeoutSec || 5
    coreTcpFastOpen = cfg.tcpFastOpen !== false
    coreServerName = cfg.serverName || ''
    coreHandshakeHost = cfg.handshakeHost || ''
    coreHandshakePort = cfg.handshakePort || 443
    coreProbeUrl = cfg.probeUrl || ''
    const dns = cfg.destinationDns
    if (!dns || !dns.address) {
      coreDnsPreset = 'system'
      coreDnsAddress = ''
      coreDnsServerName = ''
    } else if (dns.address === '1.1.1.1' && dns.serverName === 'cloudflare-dns.com') {
      coreDnsPreset = 'cloudflare'
      coreDnsAddress = dns.address
      coreDnsServerName = dns.serverName
    } else if (dns.address === '9.9.9.9' && dns.serverName === 'dns.quad9.net') {
      coreDnsPreset = 'quad9'
      coreDnsAddress = dns.address
      coreDnsServerName = dns.serverName
    } else if (dns.address === '8.8.8.8' && dns.serverName === 'dns.google') {
      coreDnsPreset = 'google'
      coreDnsAddress = dns.address
      coreDnsServerName = dns.serverName
    } else {
      coreDnsPreset = 'custom'
      coreDnsAddress = dns.address
      coreDnsServerName = dns.serverName
    }
  }

  function selectCoreDnsPreset(preset: typeof coreDnsPreset) {
    coreDnsPreset = preset
    if (preset === 'system') {
      coreDnsAddress = ''
      coreDnsServerName = ''
    } else if (preset === 'cloudflare') {
      coreDnsAddress = '1.1.1.1'
      coreDnsServerName = 'cloudflare-dns.com'
    } else if (preset === 'quad9') {
      coreDnsAddress = '9.9.9.9'
      coreDnsServerName = 'dns.quad9.net'
    } else if (preset === 'google') {
      coreDnsAddress = '8.8.8.8'
      coreDnsServerName = 'dns.google'
    }
  }

  function saveServerCoreSettings() {
    void task(async () => {
      const dns = coreDnsPreset === 'system' || !coreDnsAddress.trim()
        ? null
        : { address: coreDnsAddress.trim(), serverName: coreDnsServerName.trim() }
      const updated = await saveCoreSettings(token, {
        logLevel: coreLogLevel,
        allowUdp: coreAllowUdp,
        dnsCacheCapacity: Number(coreDnsCache) || 4096,
        tcpKeepAliveSec: Number(coreKeepAlive) || 20,
        tcpKeepAliveIntervalSec: Number(coreKeepAliveInterval) || 10,
        connectTimeoutSec: Number(coreConnectTimeout) || 5,
        tcpFastOpen: coreTcpFastOpen,
        destinationDns: dns,
        serverName: coreServerName.trim(),
        handshakeHost: coreHandshakeHost.trim(),
        handshakePort: Number(coreHandshakePort) || 443,
        probeUrl: coreProbeUrl.trim()
      })
      applyCoreForm(updated)
      onStateMutated?.()
      message = 'Параметры ядра сервера применены без перезапуска панели'
    }, 'Применение настроек ядра…')
  }

  function resetServerCoreDefaults() {
    coreLogLevel = 'disabled'
    coreAllowUdp = false
    coreDnsCache = 4096
    coreKeepAlive = 20
    coreKeepAliveInterval = 10
    coreConnectTimeout = 5
    coreTcpFastOpen = true
    selectCoreDnsPreset('system')
  }

  function loadUpdates() {
    updateHistory = admin<UpdateEntry[]>(token, 'update-history').catch(() => null)
    updatePolicy = admin<UpdatePolicy>(token, 'update-policy').catch(() => null)
    clientUpdatePolicy = admin<{ paused: boolean }>(token, 'client-update-policy').catch(() => null)
    void admin<NetworkConfig>(token, 'network').then(applyNetworkForm).catch(() => {})
    void getCoreSettings(token).then(applyCoreForm).catch(() => {})
    void admin<AutoBackupConfig>(token, 'auto-backup').then(applyAutoBackupForm).catch(() => {})
    if (desktopGui) {
      void getServerGuiSettings().then(v => { guiSettings = v }).catch(() => {})
      void getServerFirewallStatus().then(v => { firewallStatus = v }).catch(() => {})
    }
    void checkServerUpdate(true)
  }

  function selectNetTab(next: 'lan' | 'remote') {
    netTab = next
    const port = String(Number(netApiPort) || 8443)
    if (next === 'lan') {
      const lan = networkConfig?.diagnosis.lanIps?.[0] || 'localhost'
      netUpnpEnabled = false
      netPublicUrl = `https://${lan}:${port}`
      netTunnelHost = lan
    } else {
      const diag = networkConfig?.diagnosis
      if (diag?.natType === 'public' && diag?.upnpAvailable) netUpnpEnabled = true
      if (diag?.publicIp && (!netPublicUrl || /:\/\/(localhost|127\.0\.0\.1|192\.168\.|10\.|172\.)/.test(netPublicUrl))) {
        netPublicUrl = `https://${diag.publicIp}:${port}`
        netTunnelHost = diag.publicIp
      }
    }
  }

  function fillExternalIp() {
    const pub = networkConfig?.diagnosis.publicIp
    if (!pub) return
    const port = String(Number(netApiPort) || 8443)
    netTab = 'remote'
    netPublicUrl = `https://${pub}:${port}`
    netTunnelHost = pub
  }

  async function diagnoseNetworkNow() {
    diagnosingNetwork = true
    error = ''
    try {
      const diag = await admin<NetworkDiagnosis>(token, 'network/diagnose', 'POST')
      if (networkConfig) {
        networkConfig = { ...networkConfig, diagnosis: diag }
      }
      if (desktopGui) {
        void getServerFirewallStatus().then(v => { firewallStatus = v }).catch(() => {})
      }
    } catch (e) {
      error = e instanceof Error ? e.message : 'Не удалось проверить сеть'
    } finally {
      diagnosingNetwork = false
    }
  }

  function saveNetworkSettings() {
    void task(async () => {
      const mode = netTab === 'remote' ? (netUpnpEnabled ? 'upnp' : 'direct') : 'lan'
      const updated = await admin<NetworkConfig>(token, 'network', 'PUT', {
        mode,
        upnpEnabled: netTab === 'remote' && netUpnpEnabled,
        publicUrl: netPublicUrl.trim(),
        apiPort: Number(netApiPort) || 8443,
        tunnelHost: netTunnelHost.trim(),
        tunnelPort: Number(netTunnelPort) || 8444,
        ddnsUrl: netTab === 'remote' ? netDdnsUrl.trim() : ''
      })
      applyNetworkForm(updated)
      if (desktopGui) {
        void getServerFirewallStatus().then(v => { firewallStatus = v }).catch(() => {})
      }
      message = updated.restartRequired
        ? 'Сетевые настройки сохранены. Перезапустите сервер для применения новых портов.'
        : 'Сетевые настройки сохранены'
    }, 'Сохранение сети…')
  }

  function allowFirewallNow() {
    void task(async () => {
      await allowServerFirewall()
      firewallStatus = await getServerFirewallStatus()
      message = 'Правила брандмауэра Windows добавлены'
    })
  }

  function exportFullBundle() {
    void task(async () => {
      exportingBundle = true
      try {
        const stampName = `homeproxy-backup-${new Date().toISOString().slice(0, 10)}.hpbackup`
        if (desktopGui) {
          const dest = await saveBackupFile(stampName)
          if (!dest) return
          const res = await exportServerBundle(dest)
          message = `Полный бэкап сохранён: ${res.file}`
          return
        }
        const created = await admin<BackupBundleResult>(token, 'backup-bundle', 'POST')
        const resp = await fetch(`/api/v1/admin/backup-bundle/download?file=${encodeURIComponent(created.file)}`, {
          headers: { Authorization: 'Bearer ' + token }
        })
        if (!resp.ok) throw new Error('Не удалось скачать архив бэкапа')
        const blob = await resp.blob()
        const urlObj = URL.createObjectURL(blob)
        const a = document.createElement('a')
        a.href = urlObj
        a.download = created.file
        document.body.appendChild(a)
        a.click()
        a.remove()
        URL.revokeObjectURL(urlObj)
        message = `Полный бэкап подготовлен: ${created.file}`
      } finally {
        exportingBundle = false
      }
    }, 'Экспорт бэкапа…')
  }

  function restoreFullBundle() {
    if (!desktopGui) return
    void task(async () => {
      restoringBundle = true
      try {
        const picked = await pickBackupFile()
        if (!picked) return
        if (!window.confirm('Текущая база и ключи будут заменены данными из выбранного бэкапа (предыдущая копия сохранится в data/pre-restore-*). Продолжить?')) {
          return
        }
        const res = await restoreServerBundle(picked)
        if (res.token) {
          token = res.token
          try { sessionStorage.setItem(TOKEN_KEY, token) } catch { /* ignore */ }
        }
        await load()
        onStateMutated?.()
        message = res.linkError
          ? `Бэкап восстановлен (предупреждение локального агента: ${res.linkError})`
          : 'Резервная копия полностью восстановлена'
      } finally {
        restoringBundle = false
      }
    }, 'Восстановление бэкапа…')
  }

  async function chooseAutoBackupDir() {
    if (!desktopGui) return
    try {
      const picked = await pickFolder()
      if (picked) abDir = picked
    } catch (e) {
      error = e instanceof Error ? e.message : 'Не удалось выбрать папку'
    }
  }

  function saveAutoBackupSettings() {
    void task(async () => {
      const updated = await admin<AutoBackupConfig>(token, 'auto-backup', 'PUT', {
        enabled: abEnabled,
        dir: abDir.trim(),
        intervalHours: Number(abIntervalHours) || 24,
        keepCount: Number(abKeepCount) || 7
      })
      applyAutoBackupForm(updated)
      message = abEnabled ? 'Автобэкап настроен и включён' : 'Настройки автобэкапа сохранены'
    })
  }

  function runAutoBackupNow() {
    void task(async () => {
      runningAutoBackup = true
      try {
        if (abDir.trim() && abDir.trim() !== autoBackup?.dir) {
          await admin<AutoBackupConfig>(token, 'auto-backup', 'PUT', {
            enabled: abEnabled,
            dir: abDir.trim(),
            intervalHours: Number(abIntervalHours) || 24,
            keepCount: Number(abKeepCount) || 7
          })
        }
        const res = await admin<{ file: string; lastBackupAt: number; lastFile: string }>(token, 'auto-backup/run', 'POST')
        autoBackup = {
          enabled: abEnabled,
          dir: abDir.trim(),
          intervalHours: Number(abIntervalHours) || 24,
          keepCount: Number(abKeepCount) || 7,
          lastBackupAt: res.lastBackupAt,
          lastFile: res.lastFile
        }
        message = `Автобэкап создан: ${res.file}`
      } finally {
        runningAutoBackup = false
      }
    }, 'Создание бэкапа…')
  }

  function updateGuiSettings(patch: Partial<Pick<ServerGuiSettings, 'autostart' | 'startMinimized' | 'autoRestart'>>) {
    void task(async () => {
      guiSettings = await setServerGuiSettings(patch)
      message = 'Настройки сервера обновлены'
    })
  }

  function restartServerNow() {
    void task(async () => {
      message = 'Перезапуск HomeProxy Server…'
      const res = await restartDesktopServer()
      if (res.token) token = res.token
      await load()
      message = 'Сервер перезапущен'
    }, 'Перезапуск сервера…')
  }

  function connectDesktop() {
    desktopConnecting = true
    error = ''
    void task(async () => {
      try {
        const res = await ensureDesktopServer()
        if (res.token) {
          token = res.token
          await load()
          try { sessionStorage.setItem(TOKEN_KEY, token) } catch { /* ignore */ }
        }
      } catch (err) {
        onHealthChange?.(false)
        throw err
      } finally {
        desktopConnecting = false
      }
    })
  }

  async function checkServerUpdate(silent = false) {
    if (!silent) {
      error = ''
      message = ''
    }
    checkingUpdate = true
    try {
      const info = await admin<ServerUpdateCheck>(token, 'updates/check')
      serverUpdate = info
      if (!silent) {
        message = info.available && info.latest
          ? `Доступна новая версия сервера v${info.latest}`
          : (info.reason === 'not_installed_release'
            ? 'Локальная сборка без release-public.pem и homeproxy-verify-release.exe'
            : info.reason === 'check_failed'
              ? 'Не удалось проверить обновления на GitHub'
              : `Установлена актуальная версия v${info.current}`)
      }
    } catch (e) {
      if (!silent) error = e instanceof Error ? e.message : 'Не удалось проверить обновление'
    } finally {
      checkingUpdate = false
    }
  }

  function applyServerUpdate() {
    void task(async () => {
      updatingServer = true
      try {
        const res = await admin<{ started: boolean; target?: string }>(token, 'updates/apply', 'POST')
        const targetVer = res.target ?? serverUpdate?.latest ?? ''
        message = targetVer
          ? `Обновление до v${targetVer} запущено, ожидание перезапуска сервера…`
          : 'Обновление сервера запущено…'
        const deadline = Date.now() + 45_000
        while (Date.now() < deadline) {
          await new Promise(resolve => setTimeout(resolve, 1500))
          try {
            const h = await fetchHealth()
            if (h.ok && h.body) {
              const info = h.body
              if (!targetVer || info.version === targetVer) {
                serverUpdate = null
                await load()
                message = `Сервер обновлён до v${info.version}`
                return
              }
            }
          } catch { /* server is restarting */ }
        }
        await load()
      } finally {
        updatingServer = false
      }
    }, 'Обновление сервера…')
  }

  async function checkPreLoginUpdate(silent = false) {
    if (!silent) publicUpdateNote = ''
    checkingUpdate = true
    try {
      const info = await checkPublicServerUpdate()
      serverUpdate = info
      publicUpdateRemoteOnly = false
      if (!silent) {
        publicUpdateNote = info.available && info.latest
          ? `Доступна новая версия сервера v${info.latest}`
          : (info.reason === 'not_installed_release'
            ? 'Локальная сборка без release-public.pem и homeproxy-verify-release.exe'
            : info.reason === 'check_failed'
              ? 'Не удалось проверить обновления на GitHub'
              : `Установлена актуальная версия v${info.current}`)
      }
    } catch (e) {
      const status = (e as { status?: number } | null)?.status
      if (status === 401) {
        publicUpdateRemoteOnly = true
        if (!silent) {
          publicUpdateNote = 'Для проверки и установки обновлений с удалённого адреса войдите с ключом доступа.'
        }
      } else if (!silent) {
        publicUpdateNote = e instanceof Error ? e.message : 'Не удалось проверить обновление'
      }
    } finally {
      checkingUpdate = false
    }
  }

  async function applyPreLoginUpdate() {
    updatingServer = true
    publicUpdateNote = ''
    try {
      const res = await applyPublicServerUpdate()
      const targetVer = res.target ?? serverUpdate?.latest ?? ''
      publicUpdateNote = targetVer
        ? `Обновление до v${targetVer} запущено, ожидание перезапуска сервера…`
        : 'Обновление сервера запущено…'
      const deadline = Date.now() + 45_000
      while (Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 1500))
        try {
          const h = await fetchHealth()
          if (h.ok && h.body) {
            serverRelease = h.body
            if (!targetVer || h.body.version === targetVer) {
              serverUpdate = null
              publicUpdateNote = `Сервер обновлён до v${h.body.version}`
              return
            }
          }
        } catch { /* server is restarting */ }
      }
    } catch (e) {
      publicUpdateNote = e instanceof Error ? e.message : 'Не удалось запустить обновление'
    } finally {
      updatingServer = false
    }
  }

  function setUpdatesPaused(paused: boolean) {
    void task(async () => {
      const key = token
      const policy = await admin<UpdatePolicy>(key, 'update-policy', 'PUT', { paused })
      if (token === key && view === 'settings') updatePolicy = Promise.resolve(policy)
    })
  }

  function setClientUpdatesPaused(paused: boolean) {
    void task(async () => {
      const key = token
      const policy = await admin<{ paused: boolean }>(key, 'client-update-policy', 'PUT', { paused })
      if (token === key && view === 'settings') clientUpdatePolicy = Promise.resolve(policy)
      onStateMutated?.()
    })
  }

  async function task(work: () => Promise<void>, label = 'Выполнение…') {
    busy = true; busyLabel = label; error = ''; message = ''
    try { await work() }
    catch (e) { error = e instanceof Error ? e.message : 'Операция прервана' }
    finally { busy = false; busyLabel = '' }
  }

  function enqueueQuick(
    applyOptimistic: () => void,
    work: () => Promise<void>,
    successText?: string
  ) {
    if (busy) return
    applyOptimistic()
    error = ''
    pendingQuick += 1
    const next = quickChain.then(async () => {
      let failed = false
      try {
        await work()
      } catch (e) {
        failed = true
        error = e instanceof Error ? e.message : 'Операция прервана'
      } finally {
        pendingQuick = Math.max(0, pendingQuick - 1)
        if (pendingQuick === 0) {
          await silentLoad()
          onStateMutated?.()
          if (!failed && successText) message = successText
        }
      }
    })
    quickChain = next.catch(() => {})
  }

  function signIn(event: SubmitEvent) {
    event.preventDefault()
    token = keyInput.trim()
    void task(async () => {
      await load()
      try { sessionStorage.setItem(TOKEN_KEY, token) } catch { /* ignore */ }
      keyInput = ''
    })
  }

  function signOut() {
    connected = false
    data = undefined
    token = ''
    try { sessionStorage.removeItem(TOKEN_KEY) } catch { /* ignore */ }
    navigate('overview')
  }

  function navigate(next: typeof view) {
    if (embedded && onNavigate && next !== externalView) {
      onNavigate(next)
      return
    }
    view = next; search = ''; error = ''; message = ''
    if (next === 'settings') loadUpdates()
    else { updateHistory = undefined; updatePolicy = undefined; clientUpdatePolicy = undefined }
    if (connected) void silentLoad()
  }

  $effect(() => {
    if (embedded && externalView && view !== externalView) {
      navigate(externalView)
    }
  })

  function formatHeaders(headers?: Record<string, string>) {
    if (!headers) return ''
    return Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join('\n')
  }

  function parseHeaders(text: string): Record<string, string> {
    const out: Record<string, string> = {}
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim()
      if (!line) continue
      const idx = line.indexOf(':')
      if (idx <= 0) throw new Error('Некорректный формат заголовка (ожидается Имя: Значение)')
      const key = line.slice(0, idx).trim()
      const val = line.slice(idx + 1).trim()
      out[key] = val
    }
    return out
  }

  function open(type: Dialog, item?: Proxy | Rule | User | ServiceGroup | Device) {
    error = ''; message = ''; dialog = type; link = ''; label = ''; candidate = ''
    inviteLinkType = 'permanent'
    inviteDurationVal = 24
    inviteDurationUnit = 'h'
    inviteCanEditGlobal = false
    editingProxy = type === 'proxy' ? item as Proxy | undefined : undefined
    proxyHeadersText = type === 'proxy' ? formatHeaders((item as Proxy | undefined)?.headers) : ''
    editingUser = type === 'user' ? item as User | undefined : undefined
    editingRule = type === 'rule' ? item as Rule | undefined : undefined
    editingGroup = type === 'group' ? item as ServiceGroup | undefined : undefined
    editingDevice = type === 'device' ? item as Device | undefined : undefined
    if (type === 'device' && editingDevice) {
      deviceLabel = editingDevice.label
      deviceAccessEnabled = editingDevice.accessEnabled !== false
      deviceCanEditGlobal = Boolean(editingDevice.canEditGlobal)
      deviceLinkType = editingDevice.linkType === 'temp' ? 'temp' : 'permanent'
      const sec = editingDevice.linkDurationSec || 0
      if (sec > 0 && sec % 86400 === 0) {
        deviceDurationVal = sec / 86400
        deviceDurationUnit = 'd'
      } else if (sec > 0 && sec % 3600 === 0) {
        deviceDurationVal = sec / 3600
        deviceDurationUnit = 'h'
      } else if (sec > 0) {
        deviceDurationVal = Math.max(1, Math.round(sec / 60))
        deviceDurationUnit = 'm'
      } else {
        deviceDurationVal = 24
        deviceDurationUnit = 'h'
      }
      deviceUserId = editingDevice.userId
      if (editingDevice.subUrl) {
        deviceShareLink = buildSingboxDeepLink(
          editingDevice.subUrl,
          editingDevice.label ? `HomeProxy (${editingDevice.label})` : 'HomeProxy'
        )
        loadingDeviceLink = false
      } else {
        deviceShareLink = ''
        loadingDeviceLink = true
        const targetDevice = editingDevice
        void admin<{ subUrl: string }>(token, `devices/${targetDevice.id}/sub-link`, 'POST')
          .then(res => {
            if (editingDevice?.id === targetDevice.id) {
              deviceShareLink = buildSingboxDeepLink(
                res.subUrl,
                targetDevice.label ? `HomeProxy (${targetDevice.label})` : 'HomeProxy'
              )
            }
          })
          .catch(() => {})
          .finally(() => {
            if (editingDevice?.id === targetDevice.id) loadingDeviceLink = false
          })
      }
    }
    groupName = editingGroup?.name ?? ''
    groupAction = editingGroup?.action ?? 'PROXY'
    groupEnabled = editingGroup?.enabled ?? true
    groupLocked = Boolean(editingGroup?.locked)
    groupEntries = editingGroup?.entries ? editingGroup.entries.map(e => ({ ...e })) : []
    newEntryKind = 'site'
    newEntryPattern = ''
    ruleSelectKind = editingRule?.kind === 'process' ? 'process' : editingRule?.kind === 'package' ? 'package' : 'site'
    if (type === 'bulk-text') {
      bulkText = serializeResourcesToText()
    }
    userId = type === 'rule'
      ? (editingRule?.userId ?? '')
      : type === 'group'
        ? (editingGroup?.userId ?? '')
        : (data?.users[0]?.id ?? '')
    selectUser(userId)
    modal?.showModal()
  }

  function addGroupEntry() {
    const raw = newEntryPattern.trim()
    if (!raw) return
    const resolved = newEntryKind === 'site'
      ? detectEntryKind(raw)
      : { kind: newEntryKind as RuleKind, pattern: raw }
    if (newEntryKind === 'site' && resolved.kind === 'ip_cidr') {
      error = ''
    }
    if (groupEntries.some(e => e.kind === resolved.kind && e.pattern.toLowerCase() === resolved.pattern.toLowerCase())) {
      error = 'Такая запись уже есть в группе'
      return
    }
    error = ''
    groupEntries = [...groupEntries, { kind: resolved.kind, pattern: resolved.pattern, enabled: true }]
    newEntryPattern = ''
  }

  function buildSingboxDeepLink(subUrl: string, profileName?: string): string {
    const name = profileName?.trim() || 'HomeProxy'
    return `sing-box://import-remote-profile?url=${encodeURIComponent(subUrl)}#${encodeURIComponent(name)}`
  }

  async function copyText(text: string): Promise<boolean> {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      return false
    }
  }

  function copyDeviceLink(device: Device) {
    void task(async () => {
      let url = device.subUrl ?? ''
      if (!url) {
        const issued = await admin<{ subUrl: string }>(token, `devices/${device.id}/sub-link`, 'POST')
        url = issued.subUrl
        await load()
      }
      const deep = buildSingboxDeepLink(url, device.label ? `HomeProxy (${device.label})` : 'HomeProxy')
      const copied = await copyText(deep)
      message = copied
        ? `Ссылка подключения скопирована: ${device.label}`
        : `Ссылка подключения готова: ${deep}`
    })
  }

  function toggleDeviceAccess(device: Device) {
    const next = device.accessEnabled === false
    enqueueQuick(
      () => {
        if (data) {
          data = {
            ...data,
            devices: data.devices.map(d => d.id === device.id ? { ...d, accessEnabled: next } : d)
          }
        }
      },
      async () => {
        await admin(token, `devices/${device.id}/access`, 'PUT', { accessEnabled: next })
      },
      `${device.label}: доступ ${next ? 'включён' : 'приостановлен'}`
    )
  }

  function clearHistory() {
    void task(async () => {
      await admin(token, 'devices/history', 'DELETE')
      await load()
      onStateMutated?.()
      message = 'История очищена'
    }, 'Очистка истории…')
  }

  function toggleRule(rule: Rule) {
    const nextEnabled = !(rule.enabled ?? true)
    enqueueQuick(
      () => {
        if (data) {
          data = {
            ...data,
            rules: data.rules.map(r =>
              r.pattern === rule.pattern && r.kind === rule.kind && (r.userId ?? '') === (rule.userId ?? '')
                ? { ...r, enabled: nextEnabled }
                : r
            )
          }
        }
      },
      async () => {
        await admin(token, 'rules', 'PUT', {
          userId: rule.userId ?? '',
          pattern: rule.pattern,
          kind: rule.kind,
          action: rule.action,
          enabled: nextEnabled,
          locked: Boolean(rule.locked),
          revision: rule.revision ?? 0
        })
      },
      'Изменения сохранены'
    )
  }

  function saveGroupSnapshot(nextGroup: ServiceGroup, noticeText = 'Изменения сохранены') {
    enqueueQuick(
      () => {
        if (data) {
          data = {
            ...data,
            groups: data.groups.map(g => (g.id ?? g.name) === (nextGroup.id ?? nextGroup.name) ? nextGroup : g)
          }
        }
      },
      async () => {
        await admin(token, 'groups', 'PUT', nextGroup)
      },
      noticeText
    )
  }

  function toggleGroup(group: ServiceGroup) {
    saveGroupSnapshot({ ...group, enabled: !group.enabled })
  }

  function setGroupRoute(group: ServiceGroup, nextAction: Action) {
    saveGroupSnapshot({ ...group, action: nextAction }, `${group.name}: ${routeLabel(nextAction)}`)
  }

  function toggleGroupEntry(group: ServiceGroup, idx: number) {
    const entries = group.entries.map((entry, i) => i === idx ? { ...entry, enabled: entry.enabled === false } : entry)
    saveGroupSnapshot({ ...group, entries })
  }

  function removeGroupEntry(group: ServiceGroup, idx: number) {
    const entries = group.entries.filter((_, i) => i !== idx)
    saveGroupSnapshot({ ...group, entries })
  }

  function addInlineEntry(group: ServiceGroup) {
    const gid = group.id ?? group.name
    const raw = (inlineEntryInputs[gid] ?? '').trim()
    if (!raw) return
    const parsed = detectEntryKind(raw)
    if (group.entries.some(e => e.kind === parsed.kind && e.pattern.toLowerCase() === parsed.pattern.toLowerCase())) {
      error = 'Такая запись уже есть в группе'
      return
    }
    const entries = [...group.entries, { kind: parsed.kind, pattern: parsed.pattern, enabled: true }]
    inlineEntryInputs = { ...inlineEntryInputs, [gid]: '' }
    saveGroupSnapshot({ ...group, entries }, `Добавлено в «${group.name}»: ${parsed.pattern}`)
  }

  function setRuleRoute(rule: Rule, nextAction: Action) {
    enqueueQuick(
      () => {
        if (data) {
          data = {
            ...data,
            rules: data.rules.map(r =>
              r.pattern === rule.pattern && r.kind === rule.kind && (r.userId ?? '') === (rule.userId ?? '')
                ? { ...r, action: nextAction }
                : r
            )
          }
        }
      },
      async () => {
        await admin(token, 'rules', 'PUT', {
          userId: rule.userId ?? '',
          pattern: rule.pattern,
          kind: rule.kind,
          action: nextAction,
          enabled: rule.enabled !== false,
          locked: Boolean(rule.locked),
          revision: rule.revision ?? 0
        })
      },
      `${rule.pattern}: ${routeLabel(nextAction)}`
    )
  }

  function addQuickResource() {
    const raw = quickInput.trim()
    if (!raw) return
    const parsed = detectEntryKind(raw)
    if (quickTarget === '__rule__' && parsed.kind === 'ip_cidr') {
      void task(async () => {
        const ipGroupName = 'IP-адреса'
        const existing = (data?.groups ?? []).find(g => g.name.trim().toLowerCase() === ipGroupName.toLowerCase() && !g.userId)
        const entries = existing ? [...existing.entries] : []
        if (!entries.some(e => e.kind === parsed.kind && e.pattern.toLowerCase() === parsed.pattern.toLowerCase())) {
          entries.push({ kind: parsed.kind, pattern: parsed.pattern, enabled: true })
        }
        const saved = await admin<ServiceGroup>(token, 'groups', 'PUT', {
          id: existing?.id ?? '',
          name: existing?.name ?? ipGroupName,
          userId: '',
          action: existing?.action ?? quickAction,
          enabled: existing ? existing.enabled : true,
          locked: existing ? existing.locked : false,
          revision: existing?.revision ?? 0,
          entries
        })
        quickInput = ''
        expandedGroupId = saved.id ?? expandedGroupId
        await load()
        onStateMutated?.()
        message = `IP добавлен в группу «${saved.name}»`
      })
      return
    }
    if (quickTarget === '__rule__') {
      void task(async () => {
        await admin(token, 'rules', 'PUT', {
          userId: '',
          pattern: parsed.pattern,
          kind: parsed.kind,
          action: quickAction,
          enabled: true,
          locked: false,
          revision: 0
        })
        quickInput = ''
        await load()
        onStateMutated?.()
        message = `Добавлено: ${parsed.pattern}`
      })
      return
    }
    const targetGroup = data?.groups.find(g => g.id === quickTarget)
    if (!targetGroup) return
    if (targetGroup.entries.some(e => e.kind === parsed.kind && e.pattern.toLowerCase() === parsed.pattern.toLowerCase())) {
      error = `Запись ${parsed.pattern} уже есть в «${targetGroup.name}»`
      return
    }
    quickInput = ''
    saveGroupSnapshot(
      { ...targetGroup, entries: [...targetGroup.entries, { kind: parsed.kind, pattern: parsed.pattern, enabled: true }] },
      `Добавлено в «${targetGroup.name}»: ${parsed.pattern}`
    )
  }

  function extractEntryFromGroup(group: ServiceGroup, idx: number) {
    const entry = group.entries[idx]
    if (!entry) return
    if (entry.kind === 'ip_cidr') {
      error = 'IP / подсети работают только внутри группы'
      return
    }
    void task(async () => {
      await admin(token, 'rules', 'PUT', {
        userId: group.userId ?? '',
        pattern: entry.pattern,
        kind: entry.kind,
        action: group.action === 'LOCAL_DIRECT' ? 'LOCAL_DIRECT' : 'PROXY',
        enabled: entry.enabled !== false,
        locked: Boolean(group.locked),
        revision: 0
      })
      const nextEntries = group.entries.filter((_, i) => i !== idx)
      await admin(token, 'groups', 'PUT', { ...group, entries: nextEntries })
      await load()
      onStateMutated?.()
      message = `${formatEntryDisplay(entry)} вынесено из группы «${group.name}»`
    })
  }

  function serializeResourcesToText(): string {
    const lines: string[] = [
      '# Формат секций: [Название группы | Прокси] или [Название группы | Напрямую]',
      '# Одиночные правила: [Отдельные ресурсы | Прокси] или [Отдельные ресурсы | Напрямую]',
      '# Примеры строк: chatgpt.com, *.openai.com/*, 1.2.3.0/24, chrome.exe, app:com.openai.chatgpt',
      ''
    ]
    for (const group of (data?.groups ?? []).filter(g => !g.userId)) {
      const actLabel = group.action === 'LOCAL_DIRECT' ? 'Напрямую' : 'Прокси'
      lines.push(`[${group.name} | ${actLabel}]`)
      for (const e of group.entries) {
        const prefix = e.enabled === false ? '# ' : ''
        lines.push(prefix + formatEntryDisplay(e))
      }
      lines.push('')
    }
    const globalRules = (data?.rules ?? []).filter(r => !r.userId)
    for (const act of ['PROXY', 'LOCAL_DIRECT'] as Action[]) {
      const list = globalRules.filter(r => (r.action === 'LOCAL_DIRECT' ? 'LOCAL_DIRECT' : 'PROXY') === act)
      if (!list.length) continue
      lines.push(`[Отдельные ресурсы | ${act === 'LOCAL_DIRECT' ? 'Напрямую' : 'Прокси'}]`)
      for (const r of list) {
        const prefix = r.enabled === false ? '# ' : ''
        lines.push(prefix + formatEntryDisplay(r))
      }
      lines.push('')
    }
    return lines.join('\n').trim() + '\n'
  }

  function parseSectionHeader(raw: string): { name: string; action: Action } | null {
    const m = raw.match(/^\[(.+)\]$/)
    if (!m) return null
    const inner = m[1].trim()
    const sep = inner.lastIndexOf('|')
    if (sep <= 0) return { name: inner, action: 'PROXY' }
    const name = inner.slice(0, sep).trim()
    const actRaw = inner.slice(sep + 1).trim().toLowerCase()
    const action: Action = actRaw.includes('прям') || actRaw.includes('direct') ? 'LOCAL_DIRECT' : 'PROXY'
    return { name, action }
  }

  async function applyBulkText() {
    const groupsOut = new Map<string, { name: string; action: Action; entries: ServiceGroupEntry[] }>()
    const rulesOut: { kind: RuleKind; pattern: string; action: Action }[] = []
    let currentSection: { name: string; action: Action } | null = null

    for (const rawLine of bulkText.split(/\r?\n/)) {
      const line = rawLine.trim()
      if (!line || line.startsWith('#') || line.startsWith('//')) continue
      const header = parseSectionHeader(line)
      if (header) {
        currentSection = header
        if (!/^отдельные\s+ресурсы$/i.test(header.name) && !groupsOut.has(header.name.toLowerCase())) {
          groupsOut.set(header.name.toLowerCase(), { name: header.name, action: header.action, entries: [] })
        }
        continue
      }
      const parsed = detectEntryKind(line)
      if (!parsed.pattern) continue

      const isStandalone = !currentSection || /^отдельные\s+ресурсы$/i.test(currentSection.name)
      const act = currentSection?.action ?? 'PROXY'
      if (isStandalone && parsed.kind !== 'ip_cidr') {
        if (!rulesOut.some(r => r.kind === parsed.kind && r.pattern.toLowerCase() === parsed.pattern.toLowerCase())) {
          rulesOut.push({ kind: parsed.kind, pattern: parsed.pattern, action: act })
        }
      } else {
        const gName = isStandalone ? 'IP-адреса' : currentSection!.name
        const gKey = gName.toLowerCase()
        let grp = groupsOut.get(gKey)
        if (!grp) {
          grp = { name: gName, action: act, entries: [] }
          groupsOut.set(gKey, grp)
        }
        if (!grp.entries.some(e => e.kind === parsed.kind && e.pattern.toLowerCase() === parsed.pattern.toLowerCase())) {
          grp.entries.push({ kind: parsed.kind, pattern: parsed.pattern, enabled: true })
        }
      }
    }

    const existingGlobalGroups = (data?.groups ?? []).filter(g => !g.userId)
    const keptGroupIds = new Set<string>()
    for (const grp of groupsOut.values()) {
      const prev = existingGlobalGroups.find(g => g.name.trim().toLowerCase() === grp.name.toLowerCase())
      if (prev?.id) keptGroupIds.add(prev.id)
      await admin(token, 'groups', 'PUT', {
        id: prev?.id ?? '',
        name: grp.name,
        userId: '',
        action: grp.action,
        enabled: prev ? prev.enabled : true,
        locked: prev ? prev.locked : false,
        revision: prev?.revision ?? 0,
        entries: grp.entries
      })
    }
    for (const prev of existingGlobalGroups) {
      if (prev.id && !keptGroupIds.has(prev.id)) {
        await admin(token, 'groups/' + prev.id, 'DELETE')
      }
    }

    const existingGlobalRules = (data?.rules ?? []).filter(r => !r.userId)
    const keptRuleIds = new Set<string>()
    for (const r of rulesOut) {
      const prev = existingGlobalRules.find(x => x.kind === r.kind && x.pattern.toLowerCase() === r.pattern.toLowerCase())
      if (prev?.id) keptRuleIds.add(prev.id)
      await admin(token, 'rules', 'PUT', {
        userId: '',
        pattern: r.pattern,
        kind: r.kind,
        action: r.action,
        enabled: true,
        locked: prev ? Boolean(prev.locked) : false,
        revision: prev?.revision ?? 0
      })
    }
    for (const prev of existingGlobalRules) {
      if (prev.id && !keptRuleIds.has(prev.id)) {
        await admin(token, 'rules/' + prev.id, 'DELETE')
      }
    }
  }

  function mergeClusterToGroup(cluster: RuleCluster) {
    void task(async () => {
      const existing = (data?.groups ?? []).find(
        g => g.name.trim().toLowerCase() === cluster.label.toLowerCase() && (g.userId ?? '') === cluster.userId
      )
      const baseEntries = existing ? [...existing.entries] : []
      for (const r of cluster.rules) {
        if (!baseEntries.some(e => e.kind === r.kind && e.pattern.toLowerCase() === r.pattern.toLowerCase())) {
          baseEntries.push({ kind: r.kind, pattern: r.pattern, enabled: r.enabled !== false })
        }
      }
      const saved = await admin<ServiceGroup>(token, 'groups', 'PUT', {
        id: existing?.id ?? '',
        name: existing?.name ?? cluster.label,
        userId: cluster.userId,
        action: existing?.action ?? cluster.rules[0]?.action ?? 'PROXY',
        enabled: existing ? existing.enabled : true,
        locked: existing ? existing.locked : cluster.rules.some(r => r.locked),
        revision: existing?.revision ?? 0,
        entries: baseEntries
      })
      for (const r of cluster.rules) {
        if (r.id) {
          await admin(token, 'rules/' + r.id, 'DELETE')
        }
      }
      expandedGroupId = saved.id ?? expandedGroupId
      await load()
      onStateMutated?.()
      message = `Правила объединены в группу «${saved.name}»`
    })
  }

  function moveRuleToGroup(rule: Rule, groupId: string) {
    if (!groupId) return
    const target = data?.groups.find(g => g.id === groupId)
    if (!target) return
    void task(async () => {
      const entries = [...target.entries]
      if (!entries.some(e => e.kind === rule.kind && e.pattern.toLowerCase() === rule.pattern.toLowerCase())) {
        entries.push({ kind: rule.kind, pattern: rule.pattern, enabled: rule.enabled !== false })
      }
      await admin(token, 'groups', 'PUT', { ...target, entries })
      if (rule.id) {
        await admin(token, 'rules/' + rule.id, 'DELETE')
      }
      expandedGroupId = target.id ?? expandedGroupId
      await load()
      onStateMutated?.()
      message = `${rule.pattern} перенесено в «${target.name}»`
    })
  }

  function extractDuplicateToSharedGroup(item: DuplicateEntryItem, action: Action) {
    void task(async () => {
      const sharedName = 'Общие зависимости'
      const shared = (data?.groups ?? []).find(g => g.name.trim().toLowerCase() === sharedName.toLowerCase() && !g.userId)
      const sharedEntries = shared ? [...shared.entries] : []
      if (!sharedEntries.some(e => e.kind === item.kind && e.pattern.toLowerCase() === item.pattern.toLowerCase())) {
        sharedEntries.push({ kind: item.kind, pattern: item.pattern, enabled: true })
      }

      for (const occ of item.occurrences) {
        if (occ.source === 'group' && occ.group && occ.group.id !== shared?.id) {
          const nextEntries = occ.group.entries.filter(
            e => !(e.kind === item.kind && e.pattern.toLowerCase() === item.pattern.toLowerCase())
          )
          await admin(token, 'groups', 'PUT', { ...occ.group, entries: nextEntries })
        }
        if (occ.source === 'rule' && occ.rule?.id) {
          await admin(token, 'rules/' + occ.rule.id, 'DELETE')
        }
      }

      const saved = await admin<ServiceGroup>(token, 'groups', 'PUT', {
        id: shared?.id ?? '',
        name: shared?.name ?? sharedName,
        userId: '',
        action: shared?.action ?? action,
        enabled: shared ? shared.enabled : true,
        locked: shared ? shared.locked : true,
        revision: shared?.revision ?? 0,
        entries: sharedEntries
      })
      expandedGroupId = saved.id ?? expandedGroupId
      await load()
      onStateMutated?.()
      message = `${item.pattern} вынесено в «${saved.name}»`
    })
  }

  function applyProxyRoute(targetUserId: string, proxyIds: string[], note: string) {
    if (!targetUserId) return
    void task(async () => {
      await admin(token, 'routes', 'PUT', { userId: targetUserId, proxyIds })
      await load()
      onStateMutated?.()
      message = note
    })
  }

  function selectUser(id: string) {
    userId = id
    selected = data?.routes.filter(route => route.userId === id).map(route => route.proxyId) ?? []
  }

  function move(index: number, offset: number) {
    const clone = [...selected]
    const other = index + offset
    if (other < 0 || other >= clone.length) return
    const current = clone[index]
    clone[index] = clone[other]
    clone[other] = current
    selected = clone
  }

  function save(event: SubmitEvent) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget as HTMLFormElement)
    const field = (key: string) => String(fields.get(key) ?? '')
    void task(async () => {
      if (dialog === 'invite') {
        const mult = inviteDurationUnit === 'd' ? 1440 : inviteDurationUnit === 'h' ? 60 : 1
        const durationMinutes = Math.max(1, Math.min(525600, Math.round((Number(inviteDurationVal) || 24) * mult)))
        const trimmedLabel = label.trim() || 'Устройство'
        const item = await admin<{ link: string; subUrl?: string }>(token, 'invites', 'POST', {
          userId: '',
          label: trimmedLabel,
          universal: true,
          linkType: inviteLinkType,
          durationMinutes: inviteLinkType === 'temp' ? durationMinutes : 0,
          canEditGlobal: inviteCanEditGlobal
        })
        const universalLink = item.subUrl
          ? buildSingboxDeepLink(item.subUrl, `HomeProxy (${trimmedLabel})`)
          : item.link
        link = universalLink
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(universalLink).catch(() => {})
        }
      } else {
        if (dialog === 'device' && editingDevice) {
          const mult = deviceDurationUnit === 'd' ? 1440 : deviceDurationUnit === 'h' ? 60 : 1
          const nextMinutes = Math.max(1, Math.min(525600, Math.round((Number(deviceDurationVal) || 24) * mult)))
          const origMinutes = Math.max(1, Math.round((editingDevice.linkDurationSec || 0) / 60))
          const payload: Record<string, unknown> = {
            label: deviceLabel.trim(),
            accessEnabled: deviceAccessEnabled,
            canEditGlobal: deviceCanEditGlobal,
            linkType: deviceLinkType,
            userId: deviceUserId || editingDevice.userId
          }
          if (deviceLinkType === 'temp' && (editingDevice.linkType !== 'temp' || nextMinutes !== origMinutes)) {
            payload.durationMinutes = nextMinutes
          }
          await admin(token, 'devices/' + editingDevice.id, 'PUT', payload)
        }
        if (dialog === 'proxy') {
          const username = field('username')
          const password = field('password')
          await admin<{ id: string }>(token, 'proxies', 'PUT', {
            id: editingProxy?.id ?? '', name: field('name'), host: field('host'), port: Number(field('port')),
            tls: fields.has('tls'), username, password,
            headers: parseHeaders(proxyHeadersText),
            keepCredentials: Boolean(editingProxy && !username && !password),
            skipProbe: fields.has('skipProbe')
          })
        }
        if (dialog === 'user') {
          await admin(token, editingUser ? 'users/' + editingUser.id : 'users',
            editingUser ? 'PUT' : 'POST', { name: field('name') })
        }
        if (dialog === 'routes') await admin(token, 'routes', 'PUT', { userId, proxyIds: selected })
        if (dialog === 'rule') {
          const rawPattern = field('pattern').trim()
          const resolved = editingRule
            ? { kind: editingRule.kind, pattern: rawPattern }
            : ruleSelectKind === 'site'
              ? detectEntryKind(rawPattern)
              : { kind: ruleSelectKind as RuleKind, pattern: rawPattern }
          await admin(token, 'rules', 'PUT', {
            userId, pattern: resolved.pattern, kind: resolved.kind, action: field('action') as Action,
            enabled: fields.has('enabled'), locked: fields.has('locked'), revision: editingRule?.revision ?? 0
          })
        }
        if (dialog === 'bulk-text') {
          await applyBulkText()
        }
        if (dialog === 'group') {
          const saved = await admin<ServiceGroup>(token, 'groups', 'PUT', {
            id: editingGroup?.id ?? '', name: groupName, userId, action: groupAction,
            enabled: groupEnabled, locked: groupLocked, revision: editingGroup?.revision ?? 0,
            entries: groupEntries
          })
          expandedGroupId = saved.id ?? expandedGroupId
        }
        modal?.close()
      }
      await load()
      onStateMutated?.()
      message = dialog === 'invite'
        ? (inviteLinkType === 'permanent' ? 'Бессрочная ссылка создана и скопирована' : 'Временная ссылка создана и скопирована')
        : 'Изменения сохранены'
    })
  }

  function remove(path: string, question: string) {
    if (!window.confirm(question)) return
    void task(async () => { await admin(token, path, 'DELETE'); await load(); onStateMutated?.(); message = 'Изменения сохранены' })
  }

  type ProbeResult = {
    reachable: boolean
    latencyMs?: number
    stage?: string
    statusCode?: number
    target?: string
    error?: string
  }
  let probeResults = $state<Record<string, ProbeResult>>({})
  let probingId = $state('')
  let probingAll = $state(false)

  async function runProbeOne(proxy: Proxy) {
    probingId = proxy.id
    try {
      const result = await admin<ProbeResult>(token, 'probes/' + proxy.id, 'POST')
      probeResults = { ...probeResults, [proxy.id]: result }
      return result
    } catch (e) {
      const fallback: ProbeResult = { reachable: false, stage: 'request error', error: e instanceof Error ? e.message : 'ошибка запроса' }
      probeResults = { ...probeResults, [proxy.id]: fallback }
      return fallback
    } finally {
      if (probingId === proxy.id) probingId = ''
    }
  }

  function probe(proxy: Proxy) {
    void task(async () => {
      const result = await runProbeOne(proxy)
      if (!result.reachable) {
        const reason = result.error || result.stage || 'нет ответа'
        throw new Error(`Прокси ${proxy.name} недоступен: ${reason}${result.latencyMs ? ` (${result.latencyMs} мс)` : ''}`)
      }
      message = `Прокси ${proxy.name} доступен · ${result.latencyMs ?? 0} мс`
    })
  }

  function probeAll() {
    if (!data?.proxies.length || probingAll) return
    probingAll = true
    void task(async () => {
      try {
        let okCount = 0
        for (const p of data?.proxies ?? []) {
          const r = await runProbeOne(p)
          if (r.reachable) okCount++
        }
        message = `Проверено узлов: ${okCount} из ${data?.proxies.length ?? 0} доступны`
      } finally {
        probingAll = false
      }
    })
  }

  function backup() {
    void task(async () => {
      const result = await admin<{ file: string }>(token, 'backups', 'POST')
      message = 'Сохранена копия ' + result.file
    })
  }

  export function refresh() {
    if (connected) {
      void task(load)
    } else if (desktopGui) {
      connectDesktop()
    }
  }

  export function silentRefresh() {
    void silentLoad()
  }

  onMount(() => {
    try {
      dismissedServerUpdate = localStorage.getItem('hp_dismissed_srv_update') || ''
    } catch { /* ignore */ }
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') void silentLoad()
    }, 5000)
    const updateTimer = setInterval(() => {
      if (connected) {
        void checkServerUpdate(true)
      } else if (!desktopGui) {
        void checkPreLoginUpdate(true)
      }
    }, 4 * 3600 * 1000)

    if (desktopGui) {
      connectDesktop()
    } else {
      void fetchHealth().then(h => {
        serverRelease = h.body
        systemHealth = h.ok
      }).catch(() => {})
      void checkPreLoginUpdate(true)
      try {
        const stored = sessionStorage.getItem(TOKEN_KEY)
        if (stored) {
          token = stored
          void load().catch(() => {
            token = ''
            connected = false
            try { sessionStorage.removeItem(TOKEN_KEY) } catch { /* ignore */ }
          })
        }
      } catch { /* ignore */ }
    }

    return () => {
      clearInterval(timer)
      clearInterval(updateTimer)
    }
  })

  function dismissServerUpdateBanner() {
    const version = serverUpdate?.latest
    if (!version) return
    dismissedServerUpdate = version
    try { localStorage.setItem('hp_dismissed_srv_update', version) } catch { /* ignore */ }
  }
</script>

{#snippet serverUpdateBanner()}
  {#if !embedded && serverUpdate?.available && serverUpdate.latest && serverUpdate.latest !== dismissedServerUpdate}
    <div class="hp-srv-update-banner between" role="status">
      <div class="flex min-0">
        <Download size={14} />
        <span>Доступно обновление сервера <strong>v{serverUpdate.latest}</strong></span>
      </div>
      <div class="flex">
        {#if serverUpdate.canApply}
          <button type="button" class="primary small" disabled={busy || updatingServer} onclick={() => void (connected ? applyServerUpdate() : applyPreLoginUpdate())}>
            {updatingServer ? 'Обновление…' : 'Обновить'}
          </button>
        {/if}
        <button type="button" class="small ghost" aria-label="Скрыть уведомление" onclick={dismissServerUpdateBanner}>
          <X size={14} />
        </button>
      </div>
    </div>
  {/if}
{/snippet}

{#snippet preLoginUpdatesCard()}
  <section class="hp-card stack prelogin-updates">
    <div class="between">
      <div class="card-head">
        <strong>Обновления сервера</strong>
        <small class="mono muted">
          {#if serverRelease?.version}v{serverRelease.version}{:else}Проверка версии{/if}
        </small>
      </div>
      <div class="flex">
        <button type="button" class="small" disabled={busy || checkingUpdate || updatingServer} onclick={() => void checkPreLoginUpdate(false)}>
          <RefreshCw size={13} /> {checkingUpdate ? 'Проверка…' : 'Проверить'}
        </button>
        <a class="small-link" href={serverUpdate?.releaseUrl || 'https://github.com/C0dece/HomeProxy/releases/latest'} target="_blank" rel="noopener noreferrer">GitHub</a>
      </div>
    </div>
    {#if publicUpdateRemoteOnly}
      <p class="muted">Для проверки и установки обновлений с удалённого адреса войдите с ключом доступа.</p>
    {:else if publicUpdateNote}
      <p class="muted">{publicUpdateNote}</p>
    {/if}
    {#if serverUpdate?.available && serverUpdate.canApply}
      <button type="button" class="primary small" disabled={busy || updatingServer} onclick={() => void applyPreLoginUpdate()}>
        <Download size={13} /> {updatingServer ? 'Обновление…' : `Обновить до v${serverUpdate.latest}`}
      </button>
    {/if}
  </section>
{/snippet}

{#if !connected}
  {#if embedded}
    <div class="stack">
      <div class="hp-card stack embedded-connect">
        <div class="card-head">
          <h2>{desktopConnecting ? 'Запуск локального сервера…' : 'Сервер не подключён'}</h2>
          <p class="muted">
            {desktopConnecting
              ? 'Инициализация ядра, конфигурации и локальной панели управления.'
              : 'Проверьте настройки или повторите запуск локального сервера.'}
          </p>
        </div>
        {#if error}<p class="notice error" role="alert">{error}</p>{/if}
        {#if !desktopConnecting}
          <button type="button" class="primary small" disabled={busy} onclick={connectDesktop}>
            <RefreshCw size={15} /> Повторить запуск
          </button>
        {/if}
      </div>
      {@render preLoginUpdatesCard()}
    </div>
  {:else}
    <main class="login">
      <div class="login-stack stack">
        {#if desktopGui}
          <div class="hp-card stack login-box">
            <Brand caption="Локальный сервер" title="HomeProxy Server" size={32} />
            <div class="card-head">
              <h1>{desktopConnecting ? 'Запуск сервера…' : 'Сервер не подключён'}</h1>
              <p class="muted">
                {desktopConnecting
                  ? 'Инициализация ядра, конфигурации и локальной панели управления.'
                  : 'Проверьте настройки или повторите запуск локального сервера.'}
              </p>
            </div>
            {#if error}<p class="notice error" role="alert">{error}</p>{/if}
            {#if !desktopConnecting}
              <button type="button" class="primary" disabled={busy} onclick={connectDesktop}>
                <RefreshCw size={15} /> Повторить запуск
              </button>
            {/if}
          </div>
        {:else}
          <form class="hp-card stack" onsubmit={signIn}>
            <Brand caption="Панель управления" title="HomeProxy Server" size={32} />
            <div class="card-head">
              <h1>Вход администратора</h1>
              <p class="muted">Единственный администратор сервера · укажите ключ доступа.</p>
            </div>
            <label>Ключ доступа
              <input type="password" bind:value={keyInput} placeholder="Вставьте ключ" required autocomplete="off" />
            </label>
            {#if error}<p class="notice error" role="alert">{error}</p>{/if}
            <button class="primary" disabled={busy}>
              {busy ? 'Подключение…' : 'Войти'}
              <ArrowRight size={15} />
            </button>
          </form>
        {/if}
        {@render preLoginUpdatesCard()}
      </div>
    </main>
  {/if}
{:else if data}
  {#snippet adminBody(data: State)}
    {#if !embedded || view !== 'settings'}
      <div class="between page-title">
        <h1>{title}</h1>
        {#if view === 'access'}
          <button class="primary small" disabled={busy} onclick={() => open('invite')}>
            <Plus size={14} /> Создать ссылку
          </button>
        {/if}
      </div>
    {/if}

    {#if error && !modal?.open}<p class="notice error" role="alert">{error}</p>{/if}
    {#if message && !modal?.open}<p class="notice success" role="status">{message}</p>{/if}

        {#if view === 'overview'}
          {@const onlineDevices = activeDevices.filter(d => d.online)}
          <div class="metrics">
            <div class="hp-card metric">
              <strong>{onlineCount}</strong>
              <small>Онлайн сейчас</small>
            </div>
            <div class="hp-card metric">
              <strong>{activeDevices.length}</strong>
              <small>Активные ссылки</small>
            </div>
            <div class="hp-card metric">
              <strong>{data.proxies.length}</strong>
              <small>Прокси-узлы</small>
            </div>
            <div class="hp-card metric">
              <strong>{data.groups.length + data.rules.length}</strong>
              <small>Ресурсы и правила</small>
            </div>
          </div>

          <div class="overview-grid">
          <section class="hp-card flush">
            <div class="card-bar between">
              <span class="section-title">Сейчас онлайн ({onlineDevices.length})</span>
              <button type="button" class="small ghost" onclick={() => navigate('access')}>
                Все ссылки и устройства <ArrowRight size={13} />
              </button>
            </div>
            {#if !onlineDevices.length}
              <p class="empty pad">Сейчас нет активных подключений. Откройте «Доступ и ссылки», чтобы создать или настроить ссылку.</p>
            {:else}
              <div class="list-divide">
                {#each onlineDevices as device (device.id)}
                  <div class="device-row between">
                    <div class="card-head">
                      <div class="flex">
                        <strong class="device-name">{device.label}</strong>
                        <span class="link-badge" class:perm={device.linkType === 'permanent' || device.expires === 0}>
                          {formatLinkBadge(device)}
                        </span>
                      </div>
                      <small class="muted">{platformLabel(device)}</small>
                    </div>
                    <span class="signal-bars online">
                      <span class="signal-bars-graph"><span></span><span></span><span></span></span>
                      <span class="mono">{device.activeConnections ? `${device.activeConnections} соед.` : 'Онлайн'}</span>
                    </span>
                  </div>
                {/each}
              </div>
            {/if}
          </section>

          <section class="hp-card flush">
            <div class="card-bar between">
              <span class="section-title">Последние события</span>
              <button type="button" class="small ghost" onclick={() => navigate('settings')}>
                Система и журнал <ArrowRight size={13} />
              </button>
            </div>
            {#if !data.audit.length}
              <p class="empty pad">Событий пока нет.</p>
            {:else}
              <div class="list-divide">
                {#each data.audit.slice(0, 8) as entry (entry.revision)}
                  <div class="device-row between">
                    <span>{eventNames[entry.event] ?? entry.event}</span>
                    <small class="muted">{stamp(entry.time)}</small>
                  </div>
                {/each}
              </div>
            {/if}
          </section>
          </div>

        {:else if view === 'resources'}
          <div class="toolbar-row">
            <input class="search" aria-label="Поиск ресурсов" placeholder="Поиск по группам, доменам, IP" bind:value={search} />
            <div class="hp-segmented sub-switch">
              <button type="button" class:active-soft={resFilter === 'all'} onclick={() => resFilter = 'all'}>Все</button>
              <button type="button" class:active-soft={resFilter === 'PROXY'} onclick={() => resFilter = 'PROXY'}>Прокси</button>
              <button type="button" class:active-soft={resFilter === 'LOCAL_DIRECT'} onclick={() => resFilter = 'LOCAL_DIRECT'}>Напрямую</button>
              {#if duplicateEntries.length}
                <button type="button" class:active-soft={resFilter === 'duplicates'} onclick={() => resFilter = 'duplicates'}>
                  Повторы ({duplicateEntries.length})
                </button>
              {/if}
            </div>
            <div class="flex toolbar-actions">
              <button type="button" class="small" onclick={() => open('bulk-text')}>
                Редактировать текстом
              </button>
              <button type="button" class="primary small" onclick={() => open('group')}>
                <Plus size={14} /> Новая группа
              </button>
            </div>
          </div>

          <section class="hp-card flush">
            <div class="card-bar between">
              <div class="flex">
                <Globe size={15} />
                <span class="section-title">Ресурсы ({data.groups.length + data.rules.length})</span>
              </div>
              <small class="muted">Группы сервисов, общие зависимости и отдельные адреса</small>
            </div>

            <form class="quick-res-bar" onsubmit={e => { e.preventDefault(); addQuickResource() }}>
              <input
                type="text"
                class="mono"
                bind:value={quickInput}
                placeholder="chatgpt.com, *.openai.com/*, 1.2.3.0/24 или chrome.exe"
              />
              <select bind:value={quickAction} aria-label="Маршрут">
                {#each routeOptions as rt}
                  <option value={rt.id}>{rt.label}</option>
                {/each}
              </select>
              <select bind:value={quickTarget} aria-label="Куда добавить">
                <option value="__rule__">Отдельный ресурс</option>
                {#each data.groups as grp (grp.id)}
                  <option value={grp.id}>В группу: {grp.name}</option>
                {/each}
              </select>
              <button type="submit" class="small primary" disabled={busy || !quickInput.trim()}>
                <Plus size={13} /> Добавить
              </button>
            </form>

            {#if duplicateEntries.length}
              <div class="shared-alert stack">
                <div class="between">
                  <div class="flex">
                    <Layers size={14} />
                    <strong>Общие зависимости и повторы ({duplicateEntries.length})</strong>
                  </div>
                  <small class="muted">Совпадающие домены в разных группах можно вынести в «Общие зависимости»</small>
                </div>
                <div class="shared-list">
                  {#each duplicateEntries as item (item.key)}
                    <div class="shared-row between">
                      <div class="card-head">
                        <div class="flex">
                          <span class="type-chip mono">{entryBadge(item.kind)}</span>
                          <span class="mono entry-val">{formatEntryDisplay(item)}</span>
                        </div>
                        <small class="muted">
                          Встречается в: {item.occurrences.map(o => o.label).join(', ')}
                        </small>
                      </div>
                      <div class="flex">
                        <button
                          type="button"
                          class="small"
                          disabled={busy}
                          onclick={() => extractDuplicateToSharedGroup(item, item.occurrences[0]?.action ?? 'PROXY')}
                        >
                          Вынести в «Общие зависимости»
                        </button>
                      </div>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            {#if !filteredGroups.length && !ruleClusters.length}
              <p class="empty pad">Ресурсов по выбранному фильтру пока нет. Добавьте домен, ссылку или создайте группу.</p>
            {:else}
              <div class="list-divide">
                {#each filteredGroups as group (group.id)}
                  {@const gid = group.id ?? group.name}
                  {@const expanded = expandedGroupId === gid}
                  {@const activeEntries = group.entries.filter(e => e.enabled !== false).length}
                  {@const dupCount = group.entries.filter(e => duplicateKeySet.has(`${e.kind}:${e.pattern.trim().toLowerCase()}`)).length}
                  <div>
                    <div class="res-header between">
                      <button type="button" class="res-trigger" onclick={() => expandedGroupId = expanded ? null : gid}>
                        {#if expanded}<ChevronDown size={14} />{:else}<ChevronRight size={14} />{/if}
                        <span class="res-icon"><Layers size={14} /></span>
                        <span class="card-head">
                          <span class="flex">
                            <strong>{group.name}</strong>
                            <span class="mono count-tag">{activeEntries}/{group.entries.length}</span>
                            {#if dupCount > 0}<span class="dup-tag">повтор ×{dupCount}</span>{/if}
                            {#if group.userId}<span class="scope-tag">{username(group.userId)}</span>{/if}
                          </span>
                          <small class="route-text {routePillClass(group.action)}">{routeLabel(group.action)}</small>
                        </span>
                      </button>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={group.enabled}
                        aria-label={`Переключить ${group.name}`}
                        disabled={busy}
                        onclick={() => toggleGroup(group)}
                      >
                        <span class="hp-toggle-thumb"></span>
                      </button>
                    </div>

                    {#if expanded}
                      <div class="res-body stack">
                        <div class="between res-controls">
                          <div class="flex route-btns">
                            {#each routeOptions as rt}
                              <button
                                type="button"
                                class="small route-choice"
                                class:selected={group.action === rt.id}
                                disabled={busy}
                                onclick={() => setGroupRoute(group, rt.id)}
                              >
                                {rt.label}
                              </button>
                            {/each}
                          </div>
                          <div class="flex">
                            <button type="button" class="small ghost" onclick={() => open('group', group)}>Изменить</button>
                            <button type="button" class="small ghost danger" onclick={() => remove('groups/' + group.id, 'Удалить группу?')}>Удалить</button>
                          </div>
                        </div>

                        {#if group.entries.length}
                          <div class="entries-box-card list-divide">
                            {#each group.entries as entry, idx (entry.kind + ':' + entry.pattern)}
                              {@const enabled = entry.enabled !== false}
                              {@const isDup = duplicateKeySet.has(`${entry.kind}:${entry.pattern.trim().toLowerCase()}`)}
                              <div class="entry-item between">
                                <div class="flex entry-left">
                                  <span class="type-chip mono">{entryBadge(entry.kind)}</span>
                                  <span class="mono entry-val" class:disabled={!enabled} title={entry.pattern}>{formatEntryDisplay(entry)}</span>
                                  {#if isDup}<span class="dup-tag">общий</span>{/if}
                                </div>
                                <div class="flex entry-actions">
                                  {#if entry.kind !== 'ip_cidr'}
                                    <button
                                      type="button"
                                      class="inline-toggle"
                                      title="Вытащить в отдельный ресурс"
                                      disabled={busy}
                                      onclick={() => extractEntryFromGroup(group, idx)}
                                    >
                                      Вытащить
                                    </button>
                                  {/if}
                                  <button
                                    type="button"
                                    class="inline-toggle"
                                    class:on={enabled}
                                    disabled={busy}
                                    onclick={() => toggleGroupEntry(group, idx)}
                                  >
                                    {enabled ? 'Вкл' : 'Выкл'}
                                  </button>
                                  <button
                                    type="button"
                                    class="icon-x"
                                    aria-label={`Удалить ${entry.pattern}`}
                                    disabled={busy}
                                    onclick={() => removeGroupEntry(group, idx)}
                                  >
                                    <X size={13} />
                                  </button>
                                </div>
                              </div>
                            {/each}
                          </div>
                        {/if}

                        <div class="inline-add">
                          <input
                            type="text"
                            class="mono"
                            placeholder="chatgpt.com, *.openai.com/*, 1.2.3.0/24 или chrome.exe…"
                            value={inlineEntryInputs[gid] ?? ''}
                            oninput={e => inlineEntryInputs = { ...inlineEntryInputs, [gid]: e.currentTarget.value }}
                            onkeydown={e => { if (e.key === 'Enter') { e.preventDefault(); addInlineEntry(group) } }}
                          />
                          <button type="button" class="small" disabled={busy} onclick={() => addInlineEntry(group)}>+</button>
                        </div>
                      </div>
                    {/if}
                  </div>
                {/each}

                {#each ruleClusters as cluster (cluster.key)}
                  {#if cluster.rules.length > 1}
                    {@const cExpanded = expandedClusterKey === cluster.key}
                    <div>
                      <div class="res-header between">
                        <button type="button" class="res-trigger" onclick={() => expandedClusterKey = cExpanded ? null : cluster.key}>
                          {#if cExpanded}<ChevronDown size={14} />{:else}<ChevronRight size={14} />{/if}
                          <span class="res-icon"><Globe size={14} /></span>
                          <span class="card-head">
                            <span class="flex">
                              <strong>{cluster.label}</strong>
                              <span class="mono count-tag">{cluster.rules.length} правил</span>
                              <span class="scope-tag">автогруппа</span>
                              {#if cluster.userId}<span class="scope-tag">{username(cluster.userId)}</span>{/if}
                            </span>
                            <small class="route-text {routePillClass(cluster.rules[0].action)}">{routeLabel(cluster.rules[0].action)}</small>
                          </span>
                        </button>
                        <button
                          type="button"
                          class="small"
                          disabled={busy}
                          onclick={() => mergeClusterToGroup(cluster)}
                        >
                          Объединить в группу
                        </button>
                      </div>

                      {#if cExpanded}
                        <div class="res-body stack">
                          <div class="entries-box-card list-divide">
                            {#each cluster.rules as rule (rule.id)}
                              {@const activeRule = rule.enabled !== false}
                              <div class="entry-item between">
                                <div class="flex entry-left">
                                  <span class="type-chip mono">{entryBadge(rule.kind)}</span>
                                  <span class="mono entry-val" class:disabled={!activeRule} title={rule.pattern}>{formatEntryDisplay(rule)}</span>
                                  <small class="route-text {routePillClass(rule.action)}">{routeLabel(rule.action)}</small>
                                </div>
                                <div class="flex entry-actions">
                                  {#if data.groups.length}
                                    <select
                                      class="mini-select"
                                      aria-label={`Перенести ${rule.pattern} в группу`}
                                      value=""
                                      disabled={busy}
                                      onchange={e => {
                                        const val = e.currentTarget.value
                                        e.currentTarget.value = ''
                                        if (val) moveRuleToGroup(rule, val)
                                      }}
                                    >
                                      <option value="">В группу…</option>
                                      {#each data.groups as g (g.id)}
                                        <option value={g.id}>{g.name}</option>
                                      {/each}
                                    </select>
                                  {/if}
                                  <button type="button" class="inline-toggle" class:on={activeRule} disabled={busy} onclick={() => toggleRule(rule)}>
                                    {activeRule ? 'Вкл' : 'Выкл'}
                                  </button>
                                  <button type="button" class="small ghost" onclick={() => open('rule', rule)}>Изменить</button>
                                  <button type="button" class="icon-x" aria-label={`Удалить правило ${rule.pattern}`} disabled={busy} onclick={() => remove('rules/' + rule.id, 'Удалить правило?')}>
                                    <X size={13} />
                                  </button>
                                </div>
                              </div>
                            {/each}
                          </div>
                        </div>
                      {/if}
                    </div>
                  {:else}
                    {@const rule = cluster.rules[0]}
                    {@const activeRule = rule.enabled !== false}
                    {@const isDup = duplicateKeySet.has(`${rule.kind}:${rule.pattern.trim().toLowerCase()}`)}
                    <div class="rule-row between">
                      <div class="rule-main">
                        <div class="flex rule-top">
                          <span class="type-chip mono">{entryBadge(rule.kind)}</span>
                          <span class="mono entry-val" class:disabled={!activeRule} title={rule.pattern}>{formatEntryDisplay(rule)}</span>
                          {#if isDup}<span class="dup-tag">повтор</span>{/if}
                        </div>
                        <div class="flex rule-meta">
                          <small class="route-text {routePillClass(rule.action)}">{routeLabel(rule.action)}</small>
                          <small class="muted">Отдельный ресурс{#if rule.userId} · {username(rule.userId)}{/if}</small>
                        </div>
                      </div>
                      <div class="rule-actions">
                        <div class="flex route-btns">
                          {#each routeOptions as rt}
                            <button
                              type="button"
                              class="small route-choice"
                              class:selected={rule.action === rt.id}
                              disabled={busy}
                              onclick={() => setRuleRoute(rule, rt.id)}
                            >
                              {rt.label}
                            </button>
                          {/each}
                        </div>
                        {#if data.groups.length}
                          <select
                            class="mini-select"
                            aria-label={`Перенести ${rule.pattern} в группу`}
                            value=""
                            disabled={busy}
                            onchange={e => {
                              const val = e.currentTarget.value
                              e.currentTarget.value = ''
                              if (val) moveRuleToGroup(rule, val)
                            }}
                          >
                            <option value="">В группу…</option>
                            {#each data.groups as g (g.id)}
                              <option value={g.id}>{g.name}</option>
                            {/each}
                          </select>
                        {/if}
                        <button
                          type="button"
                          class="hp-toggle"
                          role="switch"
                          aria-checked={activeRule}
                          aria-label={`Переключить правило ${rule.pattern}`}
                          disabled={busy}
                          onclick={() => toggleRule(rule)}
                        >
                          <span class="hp-toggle-thumb"></span>
                        </button>
                        <button type="button" class="small ghost" onclick={() => open('rule', rule)}>Изменить</button>
                        <button type="button" class="icon-x" aria-label={`Удалить правило ${rule.pattern}`} disabled={busy} onclick={() => remove('rules/' + rule.id, 'Удалить правило?')}>
                          <X size={14} />
                        </button>
                      </div>
                    </div>
                  {/if}
                {/each}
              </div>
            {/if}
          </section>

        {:else if view === 'proxies'}
          {@const routeUser = (userId && data.users.some(u => u.id === userId) ? userId : data.users[0]?.id) ?? ''}
          {@const activeRouteIds = data.routes.filter(r => r.userId === routeUser).sort((a, b) => a.priority - b.priority).map(r => r.proxyId)}
          <div class="toolbar-row">
            <div class="flex">
              <small class="muted">Всего узлов: {data.proxies.length}</small>
              {#if data.users.length > 1}
                <select class="small" aria-label="Профиль для цепочки прокси" value={routeUser} onchange={e => selectUser(e.currentTarget.value)}>
                  {#each data.users as u (u.id)}<option value={u.id}>{u.name}</option>{/each}
                </select>
              {/if}
            </div>
            <div class="flex">
              <button type="button" class="small" disabled={!data.proxies.length || probingAll || busy} onclick={probeAll}>
                {probingAll ? 'Проверка…' : 'Проверить все'}
              </button>
              <button type="button" class="small" disabled={!data.users.length} onclick={() => open('routes')}>Цепочка прокси</button>
              <button type="button" class="primary small" onclick={() => open('proxy')}>
                <Plus size={14} /> Добавить прокси
              </button>
            </div>
          </div>
          {#if !data.proxies.length}
            <div class="hp-card"><p class="empty">Добавьте прокси-узел — он автоматически подключится в цепочку и передастся на клиенты.</p></div>
          {:else}
            <div class="proxy-grid">
              {#each data.proxies.filter(p => matches(p.name, p.host)) as proxy (proxy.id)}
                {@const routeIdx = activeRouteIds.indexOf(proxy.id)}
                {@const pRes = probeResults[proxy.id]}
                <div class="hp-card stack proxy-card">
                  <div class="between">
                    <div class="card-head">
                      <div class="flex">
                        <h2>{proxy.name}</h2>
                        {#if routeIdx === 0}
                          <span class="link-badge perm">{activeRouteIds.length === 1 ? 'Единственный' : 'Основной №1'}</span>
                        {:else if routeIdx > 0}
                          <span class="link-badge">Резерв №{routeIdx + 1}</span>
                        {:else}
                          <span class="link-badge">Не в цепочке</span>
                        {/if}
                      </div>
                      <small class="mono muted">
                        {proxy.tls ? 'HTTPS CONNECT' : 'HTTP CONNECT'} · {proxy.host}:{proxy.port}
                        {#if proxy.headers && Object.keys(proxy.headers).length} · +{Object.keys(proxy.headers).length} заг.{/if}
                      </small>
                      {#if pRes}
                        <small class="mono" style={pRes.reachable ? 'color: #22c55e' : 'color: #ef4444'}>
                          {#if pRes.reachable}
                            OK · {pRes.latencyMs ?? 0} мс{pRes.statusCode ? ` · HTTP ${pRes.statusCode}` : ''}
                          {:else}
                            Ошибка: {pRes.error || pRes.stage || 'нет ответа'}{pRes.latencyMs ? ` · ${pRes.latencyMs} мс` : ''}
                          {/if}
                        </small>
                      {/if}
                    </div>
                    <Router size={16} />
                  </div>
                  {#if routeUser}
                    <div class="flex">
                      {#if !(routeIdx === 0 && activeRouteIds.length === 1)}
                        <button type="button" class="small" disabled={busy} onclick={() => applyProxyRoute(routeUser, [proxy.id], `Назначен единственным: ${proxy.name}`)}>Только этот</button>
                      {/if}
                      {#if routeIdx !== 0}
                        <button type="button" class="small" disabled={busy} onclick={() => applyProxyRoute(routeUser, [proxy.id, ...activeRouteIds.filter(id => id !== proxy.id)], `Основным назначен: ${proxy.name}`)}>Сделать №1</button>
                      {/if}
                      {#if routeIdx === -1}
                        <button type="button" class="small" disabled={busy} onclick={() => applyProxyRoute(routeUser, [...activeRouteIds, proxy.id], `Добавлен в цепочку: ${proxy.name}`)}>В цепочку</button>
                      {:else}
                        <button type="button" class="small ghost" disabled={busy} onclick={() => applyProxyRoute(routeUser, activeRouteIds.filter(id => id !== proxy.id), `Убран из цепочки: ${proxy.name}`)}>Убрать</button>
                      {/if}
                    </div>
                  {/if}
                  <div class="flex">
                    <button type="button" class="small" disabled={busy || probingId === proxy.id} onclick={() => probe(proxy)}>
                      {probingId === proxy.id ? 'Проверка…' : 'Проверить'}
                    </button>
                    <button type="button" class="small" onclick={() => open('proxy', proxy)}>Изменить</button>
                    <button type="button" class="small danger" onclick={() => remove('proxies/' + proxy.id, 'Удалить прокси?')}>Удалить</button>
                  </div>
                </div>
              {/each}
            </div>
          {/if}

        {:else if view === 'access'}
          <div class="toolbar-row">
            <input class="search" aria-label="Поиск ссылок и устройств" placeholder="Поиск по имени, платформе" bind:value={search} />
            <div class="hp-segmented sub-switch">
              <button type="button" class:active-soft={accessSub === 'active'} onclick={() => accessSub = 'active'}>
                Активные ({activeDevices.length})
              </button>
              <button type="button" class:active-soft={accessSub === 'history'} onclick={() => accessSub = 'history'}>
                История ({historyDevices.length})
              </button>
            </div>
            {#if accessSub === 'history' && historyDevices.length}
              <button type="button" class="small ghost danger" disabled={busy} onclick={clearHistory}>
                <Trash2 size={13} /> Очистить историю
              </button>
            {/if}
          </div>

          <section class="hp-card flush">
            {#if accessSub === 'active'}
              {@const filteredActive = activeDevices.filter(d => matches(d.label, platformLabel(d), username(d.userId)))}
              {#if !filteredActive.length}
                <p class="empty pad">
                  {activeDevices.length ? 'Ничего не найдено.' : 'Нет активных ссылок. Нажмите «Создать ссылку» справа сверху.'}
                </p>
              {:else}
                <div class="list-divide">
                  {#each filteredActive as device (device.id)}
                    <div class="device-row between">
                      <div class="card-head">
                        <div class="flex">
                          <strong class="device-name">{device.label}</strong>
                          <span class="link-badge" class:perm={device.linkType === 'permanent' || device.expires === 0}>
                            {formatLinkBadge(device)}
                          </span>
                        </div>
                        <small class="muted">
                          {platformLabel(device)}
                          {#if device.accessExpires && device.accessExpires > 0} · до {stamp(device.accessExpires)}{/if}
                        </small>
                      </div>
                      <div class="flex">
                        {#if device.online}
                          <span class="signal-bars online">
                            <span class="signal-bars-graph"><span></span><span></span><span></span></span>
                            <span class="mono">{device.activeConnections ? `${device.activeConnections} соед.` : 'Онлайн'}</span>
                          </span>
                        {:else}
                          <span class="signal-bars offline">
                            <span class="signal-dot"></span>
                            <span>{device.status === 'invited' ? 'Ожидает' : 'Офлайн'}</span>
                          </span>
                        {/if}
                        <button
                          type="button"
                          class="hp-toggle"
                          role="switch"
                          aria-checked={device.accessEnabled !== false}
                          aria-label={`Доступ для ${device.label}`}
                          disabled={busy}
                          onclick={() => toggleDeviceAccess(device)}
                        >
                          <span class="hp-toggle-thumb"></span>
                        </button>
                        <button
                          type="button"
                          class="small ghost"
                          title="Скопировать ссылку подключения"
                          aria-label={`Скопировать ссылку ${device.label}`}
                          disabled={busy}
                          onclick={() => copyDeviceLink(device)}
                        >
                          <Copy size={14} />
                        </button>
                        <button
                          type="button"
                          class="small"
                          disabled={busy}
                          onclick={() => open('device', device)}
                        >
                          Изменить
                        </button>
                        <button
                          type="button"
                          class="small ghost danger"
                          title="Закрыть ссылку"
                          aria-label={`Закрыть ссылку ${device.label}`}
                          disabled={busy}
                          onclick={() => remove('devices/' + device.id, 'Закрыть ссылку и перенести устройство в историю?')}
                        >
                          <X size={15} />
                        </button>
                      </div>
                    </div>
                  {/each}
                </div>
              {/if}
            {:else}
              {@const filteredHistory = historyDevices.filter(d => matches(d.label, platformLabel(d), username(d.userId)))}
              {#if !filteredHistory.length}
                <p class="empty pad">{historyDevices.length ? 'Ничего не найдено.' : 'История пуста'}</p>
              {:else}
                <div class="list-divide">
                  {#each filteredHistory as item (item.id)}
                    <div class="device-row between">
                      <div class="card-head">
                        <span class="history-name">{item.label}</span>
                        <small class="muted">{platformLabel(item)}</small>
                      </div>
                      <small class="muted">
                        {item.closedReason || (item.expired ? 'Срок истёк' : 'Ссылка закрыта')} · {stamp(item.closedAt || item.accessExpires || item.seen)}
                      </small>
                    </div>
                  {/each}
                </div>
              {/if}
            {/if}
          </section>

        {:else if view === 'settings'}
          <div class="settings-tabs" role="tablist" aria-label="Разделы настроек сервера">
            <button
              type="button"
              role="tab"
              aria-selected={serverSettingsTab === 'general'}
              class:active={serverSettingsTab === 'general'}
              onclick={() => serverSettingsTab = 'general'}
            >Общие</button>
            <button
              type="button"
              role="tab"
              aria-selected={serverSettingsTab === 'network'}
              class:active={serverSettingsTab === 'network'}
              onclick={() => serverSettingsTab = 'network'}
            >Сеть и доступ</button>
            <button
              type="button"
              role="tab"
              aria-selected={serverSettingsTab === 'core'}
              class:active={serverSettingsTab === 'core'}
              onclick={() => serverSettingsTab = 'core'}
            >Ядро sing-box</button>
            <button
              type="button"
              role="tab"
              aria-selected={serverSettingsTab === 'backup'}
              class:active={serverSettingsTab === 'backup'}
              onclick={() => serverSettingsTab = 'backup'}
            >Бэкапы и журнал</button>
          </div>

          {#if serverSettingsTab === 'general'}
            <div class="settings-pane stack">
              <section class="hp-card flush">
                <div class="list-divide">
                  {#if desktopGui && !hideDesktopAppSettings}
                    <div class="card-bar between">
                      <div class="flex">
                        <Monitor size={15} />
                        <span class="section-title">Работа сервера на этом ПК</span>
                      </div>
                      {#if guiSettings?.serverDir}
                        <small class="mono muted">{guiSettings.serverDir}</small>
                      {/if}
                    </div>
                    <div class="device-row between">
                      <div class="card-head">
                        <span>Запускать вместе с Windows</span>
                        <small class="muted">Автоматический старт сервера и панели при входе в систему</small>
                      </div>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={Boolean(guiSettings?.autostart)}
                        aria-label="Запускать вместе с Windows"
                        disabled={busy || !guiSettings}
                        onclick={() => updateGuiSettings({ autostart: !guiSettings?.autostart })}
                      >
                        <span class="hp-toggle-thumb"></span>
                      </button>
                    </div>

                    <div class="device-row between">
                      <div class="card-head">
                        <span>Запускать свёрнутым в трей</span>
                        <small class="muted">Сервер стартует в фоне без показа окна</small>
                      </div>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={Boolean(guiSettings?.startMinimized)}
                        aria-label="Запускать свёрнутым в трей"
                        disabled={busy || !guiSettings}
                        onclick={() => updateGuiSettings({ startMinimized: !guiSettings?.startMinimized })}
                      >
                        <span class="hp-toggle-thumb"></span>
                      </button>
                    </div>

                    <div class="device-row between">
                      <div class="card-head">
                        <span>Автовосстановление сервера при сбое</span>
                        <small class="muted">Перезапуск homeproxy-server.exe, если процесс перестал отвечать</small>
                      </div>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={guiSettings?.autoRestart !== false}
                        aria-label="Автовосстановление сервера"
                        disabled={busy || !guiSettings}
                        onclick={() => updateGuiSettings({ autoRestart: !(guiSettings?.autoRestart !== false) })}
                      >
                        <span class="hp-toggle-thumb"></span>
                      </button>
                    </div>

                    <div class="device-row between">
                      <div class="card-head">
                        <span>Управление процессом и перенос</span>
                        <small class="muted">Для переноса остановите сервер (Выход в трее) и скопируйте папку целиком</small>
                      </div>
                      <div class="flex">
                        <button type="button" class="small" disabled={busy} onclick={restartServerNow}>
                          <RefreshCw size={13} /> Перезапустить
                        </button>
                        <button type="button" class="small ghost" onclick={() => void openServerFolder()}>
                          Открыть папку
                        </button>
                      </div>
                    </div>
                  {/if}
              <div class="device-row between">
                <div class="card-head">
                  <div class="flex">
                    <strong>HomeProxy Server</strong>
                    {#if serverUpdate?.available && serverUpdate.latest}
                      <span class="badge ok">Доступна v{serverUpdate.latest}</span>
                    {/if}
                  </div>
                  <small class="muted mono">
                    {#if serverRelease?.version}v{serverRelease.version} · API {serverRelease.api} · SQLite v{serverRelease.dbSchema}{:else}Версия недоступна{/if}
                  </small>
                </div>
                <div class="flex">
                  <button type="button" class="small" disabled={busy || checkingUpdate || updatingServer} onclick={() => checkServerUpdate(false)}>
                    <RefreshCw size={13} /> {checkingUpdate ? 'Проверка…' : 'Проверить'}
                  </button>
                  {#if serverUpdate?.available && serverUpdate.canApply}
                    <button type="button" class="primary small" disabled={busy || updatingServer} onclick={applyServerUpdate}>
                      {updatingServer ? 'Обновление…' : `Обновить до v${serverUpdate.latest}`}
                    </button>
                  {/if}
                  <a class="small-link" href={serverUpdate?.releaseUrl || 'https://github.com/C0dece/HomeProxy/releases/latest'} target="_blank" rel="noopener noreferrer">GitHub</a>
                </div>
              </div>

              {#if checkingUpdate || updatingServer}
                <div class="device-row">
                  <div class="hp-progress-box">
                    <div class="hp-progress-meta">
                      <span>{updatingServer ? 'Скачивание и обновление HomeProxy Server…' : 'Проверка обновлений на GitHub…'}</span>
                    </div>
                    <div class="hp-progress-track">
                      <div class="hp-progress-fill indeterminate"></div>
                    </div>
                  </div>
                </div>
              {/if}

              <div class="device-row between">
                <div class="card-head">
                  <span>Автообновления сервера</span>
                  {#await updatePolicy}
                    <small class="muted">Загрузка…</small>
                  {:then policy}
                    {#if policy && !policy.managed}
                      <small class="muted">Отключено в конфигурации сервера</small>
                    {/if}
                  {/await}
                </div>
                {#await updatePolicy then policy}
                  {#if policy?.managed}
                    <div class="flex">
                      <span class="badge" class:wait={policy.paused} class:ok={!policy.paused}>{policy.paused ? 'На паузе' : 'Разрешены'}</span>
                      <button type="button" class="small" disabled={busy} onclick={() => setUpdatesPaused(!policy.paused)}>
                        {policy.paused ? 'Возобновить' : 'Приостановить'}
                      </button>
                    </div>
                  {/if}
                {/await}
              </div>

              <div class="device-row between">
                <span>Автообновления клиентов (Windows / Android)</span>
                {#await clientUpdatePolicy}
                  <small class="muted">Загрузка…</small>
                {:then policy}
                  {#if policy}
                    <div class="flex">
                      <span class="badge" class:wait={policy.paused} class:ok={!policy.paused}>{policy.paused ? 'На паузе' : 'Разрешены'}</span>
                      <button type="button" class="small" disabled={busy} onclick={() => setClientUpdatesPaused(!policy.paused)}>
                        {policy.paused ? 'Возобновить у клиентов' : 'Приостановить у клиентов'}
                      </button>
                    </div>
                  {/if}
                {/await}
              </div>

                </div>
              </section>

              <details class="hp-card sys-details">
                <summary>Версии клиентских устройств ({data.devices.length})</summary>
                <div class="sys-body">
                  {#if !data.devices.length}
                    <p class="empty">Устройств пока нет.</p>
                  {:else}
                    <div class="table-scroll">
                      <table>
                        <thead><tr><th>Устройство</th><th>Платформа</th><th>Версия</th><th>Отчёт</th></tr></thead>
                        <tbody>
                          {#each data.devices as device (device.id)}
                            <tr>
                              <td data-label="Устройство">{device.label}{#if device.status === 'revoked'} <span class="badge bad">Закрыта</span>{/if}</td>
                              <td data-label="Платформа">{platformLabel(device)}</td>
                              <td data-label="Версия" class="mono">{device.installedVersion || 'Нет данных'}</td>
                              <td data-label="Отчёт">{stamp(device.reportedAt ?? 0)}</td>
                            </tr>
                          {/each}
                        </tbody>
                      </table>
                    </div>
                  {/if}
                </div>
              </details>
            </div>

          {:else if serverSettingsTab === 'network'}
            <div class="settings-pane stack">
              <section class="hp-card flush">
            <div class="card-bar between">
              <div class="flex">
                <Globe size={15} />
                <span class="section-title">Сетевой доступ и порты сервера</span>
                {#if networkConfig}
                  {@const diag = networkConfig.diagnosis}
                  <span
                    class="badge"
                    class:ok={diag.natType === 'public'}
                    class:wait={diag.natType === 'cgnat' && netTab === 'remote'}
                  >
                    {#if diag.natType === 'public'}
                      Белый IP
                    {:else if diag.natType === 'cgnat'}
                      Серый IP (CGNAT)
                    {:else}
                      Локальная сеть
                    {/if}
                  </span>
                {/if}
              </div>
              <button type="button" class="small" disabled={busy || diagnosingNetwork} onclick={diagnoseNetworkNow}>
                <RefreshCw size={13} /> {diagnosingNetwork ? 'Проверка…' : 'Проверить сеть'}
              </button>
            </div>

            <div class="pad stack net-card-body">
              {#if networkConfig}
                {@const diag = networkConfig.diagnosis}
                <div class="net-summary">
                  <div class="net-stat">
                    <small class="muted">Локальный IP (LAN)</small>
                    <strong class="mono">{diag.lanIps?.length ? diag.lanIps.join(', ') : 'Не определён'}</strong>
                  </div>
                  <div class="net-stat">
                    <small class="muted">Внешний IP</small>
                    <strong class="mono">{diag.publicIp || 'Не определён'}</strong>
                  </div>
                  <div class="net-stat">
                    <small class="muted">UPnP роутер</small>
                    <strong>
                      {#if diag.upnpMappedPorts?.length}
                        Открыты порты {diag.upnpMappedPorts.join(', ')}
                      {:else if diag.upnpAvailable}
                        Поддерживается
                      {:else}
                        {diag.upnpError || 'Не обнаружен'}
                      {/if}
                    </strong>
                  </div>
                  <div class="net-stat">
                    <small class="muted">Адрес в ссылках</small>
                    <strong class="mono wrap-break">{diag.effectivePublicUrl}</strong>
                  </div>
                </div>

                {#if diag.natType === 'cgnat' && netTab === 'remote'}
                  <p class="notice warn">
                    Роутер получает серый IP (CGNAT): входящие порты с провайдера могут не доходить. Если это арендованный VPS с белым IP — игнорируйте, иначе дома используйте режим «Домашняя сеть (LAN)».
                  </p>
                {/if}
              {/if}

              <div class="hp-segmented two-cols" role="group" aria-label="Режим сетевого доступа">
                <button type="button" class:active={netTab === 'remote'} onclick={() => selectNetTab('remote')}>Прямой доступ (Сервер / Белый IP)</button>
                <button type="button" class:active={netTab === 'lan'} onclick={() => selectNetTab('lan')}>Домашняя сеть (LAN)</button>
              </div>

              <div class="net-fields">
                <label>{netTab === 'remote' ? 'Внешний адрес (Public URL)' : 'Локальный адрес (Public URL)'}
                  <div class="inline-path-row">
                    <input
                      class="mono"
                      bind:value={netPublicUrl}
                      placeholder={netTab === 'remote' ? 'https://myserver.example.com:8443' : 'https://192.168.1.10:8443'}
                    />
                    {#if netTab === 'remote' && networkConfig?.diagnosis.publicIp}
                      <button type="button" class="small" onclick={fillExternalIp}>Внешний IP</button>
                    {/if}
                  </div>
                </label>
                <label>Хост VLESS туннеля (IP или домен)
                  <input
                    class="mono"
                    bind:value={netTunnelHost}
                    placeholder={netTab === 'remote' ? 'myserver.example.com' : '192.168.1.10'}
                  />
                </label>
                <label>Порт API и ссылок (HTTPS, TCP)
                  <input type="number" min="1" max="65535" class="mono" bind:value={netApiPort} />
                </label>
                <label>Порт туннеля (VLESS + REALITY, TCP)
                  <input type="number" min="1" max="65535" class="mono" bind:value={netTunnelPort} />
                </label>
              </div>

              {#if netTab === 'remote'}
                <label>DDNS URL (опционально, обновление при смене IP)
                  <input class="mono" bind:value={netDdnsUrl} placeholder="https://www.duckdns.org/update?domains=...&token=...&ip=&#123;ip&#125;" />
                </label>

                <div class="device-row between flat-row">
                  <div class="card-head">
                    <span>Автопроброс портов на роутере (UPnP)</span>
                    <small class="muted">Для домашнего ПК с белым IP — автоматически пробрасывает TCP {netApiPort} и TCP {netTunnelPort} на роутере</small>
                  </div>
                  <button
                    type="button"
                    class="hp-toggle"
                    role="switch"
                    aria-checked={netUpnpEnabled}
                    aria-label="Автопроброс портов UPnP"
                    disabled={busy}
                    onclick={() => netUpnpEnabled = !netUpnpEnabled}
                  >
                    <span class="hp-toggle-thumb"></span>
                  </button>
                </div>
              {/if}

              {#if netRestartRequired}
                <div class="notice warn between flex">
                  <span>Порты изменены в <code class="mono">server.json</code>. Перезапустите сервер, чтобы новые порты вступили в силу.</span>
                  {#if desktopGui}
                    <button type="button" class="small" disabled={busy} onclick={() => { netRestartRequired = false; restartServerNow() }}>
                      <RefreshCw size={13} /> Перезапустить
                    </button>
                  {/if}
                </div>
              {/if}

              {#if desktopGui && firewallStatus}
                <div class="device-row between flat-row">
                  <div class="card-head">
                    <span>Брандмауэр Windows</span>
                    <small class="muted">
                      {firewallStatus.allowed
                        ? `Порты TCP ${firewallStatus.apiPort}${firewallStatus.tunnelPort ? ', ' + firewallStatus.tunnelPort : ''} разрешены`
                        : `Откройте входящие порты TCP ${firewallStatus.apiPort}${firewallStatus.tunnelPort ? ', ' + firewallStatus.tunnelPort : ''} для подключений клиентов`}
                    </small>
                  </div>
                  {#if firewallStatus.allowed}
                    <span class="badge ok">Открыты</span>
                  {:else}
                    <button type="button" class="small" disabled={busy} onclick={allowFirewallNow}>
                      <Shield size={13} /> Открыть в Firewall
                    </button>
                  {/if}
                </div>
              {/if}

              <details class="net-guide" open>
                <summary>Инструкция: какие порты открыть на сервере</summary>
                <div class="net-guide-body stack">
                  <div class="ports-list">
                    <div class="port-item between">
                      <span class="mono">TCP {netApiPort || 8443}</span>
                      <span class="muted">HTTPS API сервера: выдача ссылок, вход и синхронизация устройств</span>
                    </div>
                    <div class="port-item between">
                      <span class="mono">TCP {netTunnelPort || 8444}</span>
                      <span class="muted">VLESS + TLS REALITY туннель: резервный вход на сервер и SERVER_DIRECT</span>
                    </div>
                  </div>
                  <ol class="guide-steps muted">
                    <li>Откройте входящие порты <strong class="mono">TCP {netApiPort || 8443}</strong> и <strong class="mono">TCP {netTunnelPort || 8444}</strong> в брандмауэре Windows (кнопка «Открыть в Firewall» выше) и в панели вашего хостинга (Firewall / Security Groups).</li>
                    <li>Если сервер работает дома за роутером с белым IP — включите <strong>UPnP</strong> выше или пробросьте эти два TCP-порта на локальный IP ПК (<span class="mono">{networkConfig?.diagnosis.lanIps?.[0] || 'IP этого ПК'}</span>).</li>
                    <li>Укажите ваш внешний IP (кнопка «Внешний IP») или домен с A-записью в <strong>Public URL</strong> и <strong>Хост VLESS туннеля</strong>, затем нажмите «Сохранить сетевые настройки».</li>
                    <li>Если используете домен вместо IP и переносите базу через <code class="mono">.hpbackup</code> на новый сервер — все выданные ссылки на телефонах и ПК продолжат работать без перевыпуска.</li>
                  </ol>
                </div>
              </details>

                  <div class="flex between">
                    <span class="muted">Изменения сохраняются в <code class="mono">server.json</code> без перезаписи путей.</span>
                    <button type="button" class="primary small" disabled={busy} onclick={saveNetworkSettings}>
                      Сохранить сетевые настройки
                    </button>
                  </div>
                </div>
              </section>
            </div>

          {:else if serverSettingsTab === 'core'}
            <div class="settings-pane stack">
              <section class="hp-card flush">
                <div class="card-bar between">
                  <div class="flex">
                    <Router size={15} />
                    <span class="section-title">Параметры ядра сервера (sing-box)</span>
                  </div>
                  <small class="muted">Применяются на лету с проверкой <code class="mono">sing-box check</code></small>
                </div>
                <div class="list-divide">
                  <div class="pad stack net-card-body">
                    <span class="section-label">Логи и транспорт</span>
                    <div class="net-fields">
                      <label>Уровень логов ядра
                        <select bind:value={coreLogLevel}>
                          <option value="disabled">Отключено (disabled)</option>
                          <option value="error">Ошибки (error)</option>
                          <option value="warn">Предупреждения (warn)</option>
                          <option value="info">Подробно (info)</option>
                          <option value="debug">Отладка (debug)</option>
                        </select>
                      </label>
                      <label>Размер DNS-кэша (512–16384)
                        <input type="number" min="512" max="16384" class="mono" bind:value={coreDnsCache} />
                      </label>
                      <label>Connect timeout (с)
                        <input type="number" min="2" max="30" class="mono" bind:value={coreConnectTimeout} />
                      </label>
                      <label>TCP Keep-Alive (с)
                        <input type="number" min="5" max="120" class="mono" bind:value={coreKeepAlive} />
                      </label>
                      <label>Интервал Keep-Alive (с)
                        <input type="number" min="5" max="60" class="mono" bind:value={coreKeepAliveInterval} />
                      </label>
                    </div>

                    <div class="device-row between flat-row">
                      <div class="card-head">
                        <span>Пропускать UDP-трафик через сервер</span>
                        <small class="muted">По умолчанию выключено: снижает джиттер и утечки QUIC на нестабильных каналах</small>
                      </div>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={coreAllowUdp}
                        aria-label="Пропускать UDP через сервер"
                        disabled={busy}
                        onclick={() => coreAllowUdp = !coreAllowUdp}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>

                    <div class="device-row between flat-row">
                      <div class="card-head">
                        <span>TCP Fast Open (TFO)</span>
                        <small class="muted">Ускоряет повторные TCP-соединения до апстримов</small>
                      </div>
                      <button
                        type="button"
                        class="hp-toggle"
                        role="switch"
                        aria-checked={coreTcpFastOpen}
                        aria-label="TCP Fast Open сервера"
                        disabled={busy}
                        onclick={() => coreTcpFastOpen = !coreTcpFastOpen}
                      ><span class="hp-toggle-thumb"></span></button>
                    </div>
                  </div>

                  <div class="pad stack net-card-body">
                    <span class="section-label">DNS, Reality и проверка узлов</span>
                    <div class="net-fields">
                      <label>Исходящий DNS сервера (DoH)
                        <select value={coreDnsPreset} onchange={e => selectCoreDnsPreset(e.currentTarget.value as typeof coreDnsPreset)} disabled={Boolean(serverCore?.loopbackDev)}>
                          <option value="system">Системный резолвер ОС</option>
                          <option value="cloudflare">Cloudflare (1.1.1.1)</option>
                          <option value="quad9">Quad9 (9.9.9.9)</option>
                          <option value="google">Google (8.8.8.8)</option>
                          <option value="custom">Свой DoH-сервер</option>
                        </select>
                      </label>
                      <label>URL проверки узлов (probeUrl)
                        <input class="mono" bind:value={coreProbeUrl} placeholder="https://cp.cloudflare.com/generate_204" />
                      </label>
                      {#if coreDnsPreset !== 'system'}
                        <label>IP-адрес DoH-резолвера
                          <input class="mono" bind:value={coreDnsAddress} placeholder="1.1.1.1" disabled={coreDnsPreset !== 'custom' || Boolean(serverCore?.loopbackDev)} />
                        </label>
                        <label>TLS-имя DoH-резолвера
                          <input class="mono" bind:value={coreDnsServerName} placeholder="cloudflare-dns.com" disabled={coreDnsPreset !== 'custom' || Boolean(serverCore?.loopbackDev)} />
                        </label>
                      {/if}
                      <label>Reality SNI (serverName)
                        <input class="mono" bind:value={coreServerName} placeholder="www.cloudflare.com" />
                      </label>
                      <label>Handshake хост (VLESS Reality)
                        <input class="mono" bind:value={coreHandshakeHost} placeholder="www.cloudflare.com" />
                      </label>
                      <label>Handshake порт (TCP)
                        <input type="number" min="1" max="65535" class="mono" bind:value={coreHandshakePort} />
                      </label>
                    </div>

                    <div class="flex between">
                      <button type="button" class="small ghost" disabled={busy} onclick={resetServerCoreDefaults}>
                        По умолчанию
                      </button>
                      <button type="button" class="primary small" disabled={busy || !serverCore} onclick={saveServerCoreSettings}>
                        Сохранить и применить
                      </button>
                    </div>
                  </div>
                </div>
              </section>
            </div>

          {:else if serverSettingsTab === 'backup'}
            <div class="settings-pane stack">
              <section class="hp-card flush">
                <div class="card-bar between">
                  <div class="flex">
                    <DatabaseBackup size={15} />
                    <span class="section-title">Перенос и резервные копии</span>
                  </div>
                </div>
                <div class="list-divide">
                  <div class="device-row between">
                    <div class="card-head">
                      <span>Резервная копия базы SQLite</span>
                      <small class="muted">Сохраняет профили, правила, узлы и активные ссылки</small>
                    </div>
                    <button type="button" class="small" disabled={busy} onclick={backup}>
                      <DatabaseBackup size={14} /> Создать копию SQLite
                    </button>
                  </div>
              <div class="device-row between">
                <div class="card-head">
                  <span>Полный файл переноса (.hpbackup)</span>
                  <small class="muted">Включает базу SQLite, <code class="mono">vault.key</code>, <code class="mono">reality.key</code>, токен доступа и настройки сервера</small>
                </div>
                <div class="flex">
                  <button type="button" class="small" disabled={busy || exportingBundle} onclick={exportFullBundle}>
                    <Download size={13} /> {exportingBundle ? 'Экспорт…' : 'Экспорт полного бэкапа'}
                  </button>
                  {#if desktopGui}
                    <button type="button" class="small" disabled={busy || restoringBundle} onclick={restoreFullBundle}>
                      <Upload size={13} /> {restoringBundle ? 'Восстановление…' : 'Восстановить из бэкапа…'}
                    </button>
                  {/if}
                </div>
              </div>

              {#if exportingBundle || restoringBundle || runningAutoBackup}
                <div class="device-row">
                  <div class="hp-progress-box">
                    <div class="hp-progress-meta">
                      <span>
                        {restoringBundle
                          ? 'Восстановление базы и настроек из бэкапа…'
                          : exportingBundle
                            ? 'Создание архива резервной копии…'
                            : 'Выполнение автобэкапа…'}
                      </span>
                    </div>
                    <div class="hp-progress-track">
                      <div class="hp-progress-fill indeterminate"></div>
                    </div>
                  </div>
                </div>
              {/if}

              <div class="pad stack net-card-body">
                <div class="between">
                  <div class="card-head">
                    <span>Автобэкап в папку (диск / облако)</span>
                    <small class="muted">Регулярно сохраняет <code class="mono">.hpbackup</code> в выбранную папку (например OneDrive или Google Drive)</small>
                  </div>
                  <button
                    type="button"
                    class="hp-toggle"
                    role="switch"
                    aria-checked={abEnabled}
                    aria-label="Автобэкап в папку"
                    disabled={busy}
                    onclick={() => abEnabled = !abEnabled}
                  >
                    <span class="hp-toggle-thumb"></span>
                  </button>
                </div>

                <div class="net-fields">
                  <label>Папка для автобэкапов
                    <div class="inline-path-row">
                      <input class="mono" bind:value={abDir} placeholder="D:\Backups\HomeProxy" />
                      {#if desktopGui}
                        <button type="button" class="small" disabled={busy} onclick={chooseAutoBackupDir}>
                          <FolderOpen size={13} /> Выбрать…
                        </button>
                      {/if}
                    </div>
                  </label>
                  <div class="net-sub-fields">
                    <label>Интервал
                      <select bind:value={abIntervalHours}>
                        <option value={6}>Каждые 6 часов</option>
                        <option value={12}>Каждые 12 часов</option>
                        <option value={24}>Раз в сутки</option>
                        <option value={72}>Раз в 3 дня</option>
                      </select>
                    </label>
                    <label>Хранить копий
                      <select bind:value={abKeepCount}>
                        <option value={3}>3</option>
                        <option value={7}>7</option>
                        <option value={14}>14</option>
                      </select>
                    </label>
                  </div>
                </div>

                <div class="between flex">
                  <small class="muted">
                    {#if autoBackup?.lastError}
                      <span class="warn-text">Ошибка: {autoBackup.lastError}</span>
                    {:else if autoBackup?.lastBackupAt}
                      Последний автобэкап: {stamp(autoBackup.lastBackupAt)}
                    {:else}
                      Автобэкап ещё не выполнялся
                    {/if}
                  </small>
                  <div class="flex">
                    <button type="button" class="small" disabled={busy || runningAutoBackup || !abDir.trim()} onclick={runAutoBackupNow}>
                      {runningAutoBackup ? 'Сохранение…' : 'Сделать сейчас'}
                    </button>
                    <button type="button" class="primary small" disabled={busy} onclick={saveAutoBackupSettings}>
                      Сохранить
                    </button>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <details class="hp-card sys-details">
            <summary>История обновлений сервера</summary>
            <div class="sys-body">
              {#await updateHistory}
                <p class="muted" role="status">Загрузка истории…</p>
              {:then entries}
                {#if !entries}
                  <p class="notice error" role="alert">История обновлений недоступна.</p>
                {:else if !entries.length}
                  <p class="empty">Пока нет записей об обновлениях.</p>
                {:else}
                  <div class="table-scroll">
                    <table>
                      <thead><tr><th>Время завершения</th><th>Результат</th><th>Подробности</th></tr></thead>
                      <tbody>
                        {#each entries as entry}
                          <tr>
                            <td data-label="Время">{stamp(entry.finishedAt)}</td>
                            <td data-label="Результат">
                              <span class="badge update-outcome" class:ok={entry.outcome === 'installed'} class:bad={entry.outcome === 'failed'}>
                                {updateOutcomes[entry.outcome]}
                              </span>
                            </td>
                            <td data-label="Подробности">
                              {#if entry.version}Версия {entry.version}
                              {:else if entry.outcome === 'failed'}{updatePhases[entry.phase]}{#if entry.exitCode !== undefined}, код {entry.exitCode}{/if}
                              {:else}Стабильный канал{/if}
                            </td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  </div>
                {/if}
              {/await}
            </div>
          </details>

          <details class="hp-card sys-details">
            <summary>Журнал событий ({data.audit.length})</summary>
            <div class="sys-body">
              {#if !data.audit.length}
                <p class="empty">В журнале пока нет событий.</p>
              {:else}
                <div class="table-scroll">
                  <table>
                    <thead><tr><th>Версия</th><th>Событие</th><th>Время</th></tr></thead>
                    <tbody>
                      {#each data.audit.slice(0, 20) as entry (entry.revision)}
                        <tr>
                          <td data-label="Версия" class="mono">v{entry.revision}</td>
                          <td data-label="Событие">{eventNames[entry.event] ?? entry.event}</td>
                          <td data-label="Время">{stamp(entry.time)}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              {/if}
            </div>
          </details>
            </div>
          {/if}
        {/if}
  {/snippet}

  {#if embedded}
    <div class="embedded-admin stack">
      {#if busy || pendingQuick > 0 || checkingUpdate || updatingServer || exportingBundle || restoringBundle || runningAutoBackup || diagnosingNetwork}
        <div class="hp-top-progress" role="progressbar" aria-label="Выполнение операции">
          <div class="hp-top-progress-bar indeterminate"></div>
        </div>
      {/if}
      {@render adminBody(data)}
    </div>
  {:else}
    <div class="shell">
      <aside>
        <div class="aside-brand">
          <Brand title="HomeProxy Server" size={24} />
        </div>
        <nav aria-label="Разделы">
          {#each views as item}
            <button
              class:current={item.id === view}
              aria-current={item.id === view ? 'page' : undefined}
              onclick={() => navigate(item.id)}
            >
              <item.icon size={15} />{item.label}
            </button>
          {/each}
        </nav>
        {#if !desktopGui}
          <button class="ghost exit" onclick={signOut}><LogOut size={15} /> Выход</button>
        {/if}
      </aside>

      <div class="workspace">
        <header class="between">
          <div class="flex">
            <Shield size={15} />
            <span>Администратор сервера</span>
          </div>
          <div class="flex">
            {#if busy && busyLabel}
              <span class="muted">{busyLabel}</span>
            {/if}
            {#if systemHealth}
              <span class="signal-bars online">
                <span class="signal-bars-graph"><span></span><span></span><span></span></span>
                <span>Сервер онлайн</span>
              </span>
            {:else}
              <span class="signal-bars offline">
                <span class="signal-dot"></span>
                <span>Проверьте сервер</span>
              </span>
            {/if}
            <button class="small ghost" aria-label="Обновить данные" title="Обновить данные" onclick={() => task(load, 'Обновление данных…')} disabled={busy}>
              <RefreshCw size={14} />
            </button>
          </div>
        </header>
        {#if busy || pendingQuick > 0 || checkingUpdate || updatingServer || exportingBundle || restoringBundle || runningAutoBackup || diagnosingNetwork}
          <div class="hp-top-progress" role="progressbar" aria-label="Выполнение операции">
            <div class="hp-top-progress-bar indeterminate"></div>
          </div>
        {/if}

        <main class="content stack">
          {@render serverUpdateBanner()}
          {@render adminBody(data)}
        </main>
      </div>
    </div>
  {/if}
{/if}

{#if connected && data}
  <dialog
    class:wide={dialog === 'bulk-text'}
    bind:this={modal}
    onpointerdown={e => { modalBackdropDown = e.target === modal }}
    onclick={e => { if (modalBackdropDown && e.target === modal) modal?.close(); modalBackdropDown = false }}
    onclose={() => { error = ''; link = ''; modalBackdropDown = false }}
  >
    <div class="stack">
      <div class="between">
        <h2>{dialog === 'user' ? (editingUser ? 'Изменить имя' : 'Добавить профиль') : dialogNames[dialog]}</h2>
        <button type="button" class="small ghost" aria-label="Закрыть" onclick={() => modal?.close()}><X size={16} /></button>
      </div>
      {#if error}<p class="notice error" role="alert">{error}</p>{/if}
      {#if link}
        <div class="stack">
          <div class="stack invite-block">
            <div class="between">
              <span class="label">Ссылка подключения</span>
              <button type="button" class="small primary" onclick={() => task(async () => { await navigator.clipboard.writeText(link); message = 'Ссылка скопирована' })}>
                <Copy size={13} /> Скопировать
              </button>
            </div>
            <div class="link-box mono">{link}</div>
            <small class="muted">Универсальная ссылка для всех устройств (Windows, Android, iOS / sing-box).</small>
          </div>
          {#if message}<p role="status" class="success">{message}</p>{/if}
        </div>
      {:else}
        <form class="stack" onsubmit={save}>
          {#if dialog === 'invite'}
            <input required bind:value={label} maxlength="100" placeholder="Для кого (например, Мария, Планшет, Гость)" />
            <div class="hp-segmented two-cols">
              <button type="button" class:active={inviteLinkType === 'permanent'} onclick={() => inviteLinkType = 'permanent'}>Бессрочная</button>
              <button type="button" class:active={inviteLinkType === 'temp'} onclick={() => inviteLinkType = 'temp'}>Временная</button>
            </div>
            {#if inviteLinkType === 'temp'}
              <div class="field-row">
                <input type="number" min="1" max="365" bind:value={inviteDurationVal} class="mono" />
                <select bind:value={inviteDurationUnit}>
                  <option value="h">часов</option>
                  <option value="d">дней</option>
                  <option value="m">минут</option>
                </select>
              </div>
            {/if}
            <div class="between perm-row">
              <span>Разрешить изменять общие ресурсы</span>
              <button
                type="button"
                class="hp-toggle"
                role="switch"
                aria-checked={inviteCanEditGlobal}
                aria-label="Разрешить изменять общие ресурсы"
                onclick={() => inviteCanEditGlobal = !inviteCanEditGlobal}
              >
                <span class="hp-toggle-thumb"></span>
              </button>
            </div>
            <div class="flex modal-actions">
              <button type="button" class="ghost" onclick={() => modal?.close()}>Отмена</button>
              <button class="primary" disabled={busy}>{busy ? 'Создание…' : 'Создать и скопировать'}</button>
            </div>

          {:else if dialog === 'device' && editingDevice}
            <label>Имя устройства<input required maxlength="100" bind:value={deviceLabel} placeholder="Название устройства" /></label>
            <div class="stack invite-block">
              <div class="between">
                <span class="label">Ссылка подключения</span>
                {#if deviceShareLink}
                  <button
                    type="button"
                    class="small"
                    onclick={() => void copyText(deviceShareLink).then(ok => { message = ok ? 'Ссылка скопирована' : 'Не удалось скопировать ссылку' })}
                  >
                    <Copy size={13} /> Скопировать
                  </button>
                {/if}
              </div>
              {#if loadingDeviceLink}
                <div class="link-box muted">Подготовка ссылки…</div>
              {:else if deviceShareLink}
                <div class="link-box mono">{deviceShareLink}</div>
              {:else}
                <div class="link-box muted">Ссылка недоступна</div>
              {/if}
            </div>
            <div class="between perm-row">
              <span>Доступ включён</span>
              <button
                type="button"
                class="hp-toggle"
                role="switch"
                aria-checked={deviceAccessEnabled}
                aria-label="Доступ включён"
                onclick={() => deviceAccessEnabled = !deviceAccessEnabled}
              >
                <span class="hp-toggle-thumb"></span>
              </button>
            </div>
            <div class="between perm-row">
              <span>Разрешить изменять общие ресурсы</span>
              <button
                type="button"
                class="hp-toggle"
                role="switch"
                aria-checked={deviceCanEditGlobal}
                aria-label="Разрешить изменять общие ресурсы"
                onclick={() => deviceCanEditGlobal = !deviceCanEditGlobal}
              >
                <span class="hp-toggle-thumb"></span>
              </button>
            </div>
            <div class="hp-segmented two-cols">
              <button type="button" class:active={deviceLinkType === 'permanent'} onclick={() => deviceLinkType = 'permanent'}>Бессрочная</button>
              <button type="button" class:active={deviceLinkType === 'temp'} onclick={() => deviceLinkType = 'temp'}>Временная</button>
            </div>
            {#if deviceLinkType === 'temp'}
              <div class="field-row">
                <input type="number" min="1" max="365" bind:value={deviceDurationVal} class="mono" />
                <select bind:value={deviceDurationUnit}>
                  <option value="h">часов</option>
                  <option value="d">дней</option>
                  <option value="m">минут</option>
                </select>
              </div>
            {/if}
            {#if data.users.length > 1}
              <label>Профиль
                <select bind:value={deviceUserId}>
                  {#each data.users as u (u.id)}
                    <option value={u.id}>{u.name}</option>
                  {/each}
                </select>
              </label>
            {/if}
            {#if data.proxies.length > 0 && deviceUserId}
              <div class="between perm-row">
                <small class="muted">
                  Прокси: {data.routes.filter(r => r.userId === deviceUserId).map(r => data?.proxies.find(p => p.id === r.proxyId)?.name).filter(Boolean).join(', ') || 'по умолчанию'}
                </small>
                <button type="button" class="small" onclick={() => { const uid = deviceUserId; open('routes'); selectUser(uid) }}>
                  Настроить очередь прокси
                </button>
              </div>
            {/if}
            <div class="flex modal-actions">
              <button type="button" class="ghost" onclick={() => modal?.close()}>Отмена</button>
              <button class="primary" disabled={busy}>Сохранить</button>
            </div>

          {:else if dialog === 'user'}
            <label>Имя<input required maxlength="100" name="name" value={editingUser?.name ?? ''} /></label>
            <button class="primary" disabled={busy}>Сохранить</button>

          {:else if dialog === 'routes'}
            <label>Профиль
              <select value={userId} onchange={e => selectUser(e.currentTarget.value)} required>
                {#each data.users as user}<option value={user.id}>{user.name}</option>{/each}
              </select>
            </label>
            {#each selected as id, index (id)}
              <div class="between">
                <span class="mono">{index + 1}. {data.proxies.find(proxy => proxy.id === id)?.name}</span>
                <div class="flex">
                  <button class="small" type="button" aria-label="Повысить приоритет" onclick={() => move(index, -1)} disabled={index === 0}>↑</button>
                  <button class="small" type="button" aria-label="Понизить приоритет" onclick={() => move(index, 1)} disabled={index === selected.length - 1}>↓</button>
                  <button class="small" type="button" onclick={() => selected = selected.filter(item => item !== id)}>Убрать</button>
                </div>
              </div>
            {/each}
            <label>Прокси
              <select bind:value={candidate}>
                <option value="">Выберите прокси</option>
                {#each data.proxies.filter(p => !selected.includes(p.id)) as proxy}<option value={proxy.id}>{proxy.name}</option>{/each}
              </select>
            </label>
            <button type="button" disabled={!candidate} onclick={() => { selected = [...selected, candidate]; candidate = '' }}>Добавить в очередь</button>
            <button class="primary" disabled={busy}>Сохранить</button>

          {:else if dialog === 'proxy'}
            <label>Имя<input name="name" value={editingProxy?.name ?? ''} required maxlength="100" /></label>
            <div class="field-row">
              <label>Адрес<input name="host" value={editingProxy?.host ?? ''} required /></label>
              <label>Порт<input name="port" type="number" min="1" max="65535" value={editingProxy?.port ?? 8080} required /></label>
            </div>
            <div class="field-row">
              <label>Логин<input name="username" autocomplete="off" /></label>
              <label>Пароль<input name="password" type="password" autocomplete="new-password" /></label>
            </div>
            <label>HTTP-заголовки (по строке <code>Имя: Значение</code>)
              <textarea name="headers" rows="3" bind:value={proxyHeadersText} placeholder="X-Custom-Auth: token"></textarea>
            </label>
            {#if editingProxy}<small class="muted">Оставьте логин и пароль пустыми, чтобы сохранить текущие учётные данные.</small>{/if}
            <label class="check"><input name="tls" type="checkbox" checked={Boolean(editingProxy?.tls)} /> TLS к прокси</label>
            <label class="check"><input name="skipProbe" type="checkbox" /> Сохранить без проверки с сервера</label>
            <button class="primary" disabled={busy}>Сохранить</button>

          {:else if dialog === 'group'}
            <label>Название<input required maxlength="100" bind:value={groupName} placeholder="Например, ChatGPT" /></label>
            <div class="field-row" class:single-col={data.users.length === 0}>
              {#if data.users.length > 0}
                <label>Область
                  <select bind:value={userId}>
                    <option value="">Общие ресурсы (все)</option>
                    {#each data.users as user}<option value={user.id}>Профиль · {user.name}</option>{/each}
                  </select>
                </label>
              {/if}
              <label>Маршрут
                <select bind:value={groupAction}>
                  {#each routeOptions as rt}<option value={rt.id}>{rt.label}</option>{/each}
                </select>
              </label>
            </div>
            <div class="field-row">
              <label class="check"><input type="checkbox" bind:checked={groupEnabled} /> Ресурс включён</label>
              <label class="check"><input type="checkbox" bind:checked={groupLocked} /> Приоритет над локальными</label>
            </div>
            <div class="stack entries-box">
              <span class="label">Адреса и приложения ({groupEntries.length})</span>
              <div class="entry-add">
                <select bind:value={newEntryKind}>
                  {#each Object.entries(entrySelectNames) as [k, lbl]}<option value={k}>{lbl}</option>{/each}
                </select>
                <input
                  bind:value={newEntryPattern}
                  class="mono"
                  placeholder={newEntryKind === 'ip_cidr' ? '1.2.3.4 или 1.2.3.0/24' : newEntryKind === 'process' ? 'Имя процесса, напр. chrome.exe' : newEntryKind === 'package' ? 'Папка Android/data или obb, напр. com.openai.chatgpt' : 'chatgpt.com или *.chatgpt.com/*'}
                  onkeydown={e => { if (e.key === 'Enter') { e.preventDefault(); addGroupEntry() } }}
                />
                <button type="button" class="small" onclick={addGroupEntry}>+</button>
              </div>
              <small class="muted">
                {#if newEntryKind === 'site'}
                  Можно вставить ссылку целиком или маску вида <code>*.chatgpt.com/*</code> (охватит сам домен и поддомены).
                {:else if newEntryKind === 'process'}
                  Имя исполняемого файла Windows (process name), например <code>chrome.exe</code> или <code>Discord.exe</code>.
                {:else if newEntryKind === 'package'}
                  Package ID в Android (как папка в <code>Android/data</code> или <code>obb</code>), например <code>com.openai.chatgpt</code>.
                {:else}
                  Одиночный IPv4/IPv6 адрес или подсеть CIDR.
                {/if}
              </small>
              {#if groupEntries.length}
                <div class="entries-list">
                  {#each groupEntries as entry, i (entry.kind + ':' + entry.pattern)}
                    <div class="between entry-row">
                      <span><span class="type-chip mono">{entryBadge(entry.kind)}</span> <code class="mono">{formatEntryDisplay(entry)}</code></span>
                      <button type="button" class="small ghost" aria-label="Удалить элемент" onclick={() => groupEntries = groupEntries.filter((_, idx) => idx !== i)}><X size={13} /></button>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
            <button class="primary" disabled={busy}>Сохранить</button>

          {:else if dialog === 'bulk-text'}
            <small class="muted">
              Группы задаются в квадратных скобках: <code>[ChatGPT | Прокси]</code> или <code>[Локальные | Напрямую]</code>. Строки под заголовком — адреса, маски <code>*.domain/*</code>, IP, <code>.exe</code> или <code>app:com.pkg</code>.
            </small>
            <textarea class="mono bulk-editor" rows="16" bind:value={bulkText} spellcheck="false"></textarea>
            <div class="flex modal-actions">
              <button type="button" class="ghost" onclick={() => modal?.close()}>Отмена</button>
              <button class="primary" disabled={busy}>{busy ? 'Сохранение…' : 'Применить изменения'}</button>
            </div>

          {:else}
            {#if data.users.length > 0}
              <label>Область
                <select bind:value={userId} disabled={Boolean(editingRule)}>
                  <option value="">Общие ресурсы (все)</option>
                  {#each data.users as user}<option value={user.id}>Профиль · {user.name}</option>{/each}
                </select>
              </label>
            {/if}
            <div class="field-row">
              <label>Тип
                <select name="kind" bind:value={ruleSelectKind} disabled={Boolean(editingRule)}>
                  <option value="site">Сайт / домен</option>
                  <option value="process">Приложение Windows (.exe)</option>
                  <option value="package">Приложение Android (ID пакета)</option>
                </select>
                {#if editingRule}<input type="hidden" name="kind" value={editingRule.kind} />{/if}
              </label>
              <label>Шаблон
                <input
                  name="pattern"
                  value={editingRule?.pattern ?? ''}
                  readonly={Boolean(editingRule)}
                  placeholder={ruleSelectKind === 'package' ? 'com.openai.chatgpt (папка в Android/obb)' : ruleSelectKind === 'process' ? 'chrome.exe' : 'chatgpt.com или *.chatgpt.com/*'}
                  required
                />
              </label>
            </div>
            <label>Маршрут
              <select name="action" value={editingRule?.action === 'LOCAL_DIRECT' ? 'LOCAL_DIRECT' : 'PROXY'}>
                {#each routeOptions as rt}<option value={rt.id}>{rt.label}</option>{/each}
              </select>
            </label>
            <label class="check"><input name="enabled" type="checkbox" checked={editingRule?.enabled !== false} /> Правило включено</label>
            {#if ruleSelectKind === 'site'}
              <label class="check"><input name="locked" type="checkbox" checked={Boolean(editingRule?.locked)} /> Приоритет над локальными правилами</label>
            {/if}
            <button class="primary" disabled={busy}>Сохранить</button>
          {/if}
        </form>
      {/if}
    </div>
  </dialog>
{/if}

<style>
  .embedded-admin, .embedded-connect { width: 100%; }
  .login { min-height: 100vh; display: grid; place-items: center; padding: 24px; }
  .login-stack { width: min(100%, 400px); gap: 12px; }
  .login form, .login-box, .prelogin-updates { width: 100%; gap: 16px; }
  .shell { min-height: 100vh; display: grid; grid-template-columns: 230px minmax(0, 1fr); background: var(--hp-bg); }
  aside {
    padding: 16px 12px;
    border-right: 1px solid var(--hp-border);
    background: #09090B;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .aside-brand { padding: 6px 8px; }
  nav { display: grid; gap: 4px; }
  nav button, .exit {
    justify-content: flex-start;
    background: transparent;
    border-color: transparent;
    color: #A1A1AA;
    width: 100%;
    font-size: .82rem;
    font-weight: 500;
    border-radius: 12px;
    padding: 9px 12px;
  }
  nav button:hover, .exit:hover { color: #FFFFFF; background: rgba(255, 255, 255, 0.04); border-color: transparent; }
  nav button.current { background: rgba(255, 255, 255, 0.1); color: #FFFFFF; border-color: transparent; }
  .exit { margin-top: auto; }
  .workspace { min-width: 0; background: #0E0E11; }
  header {
    min-height: 54px;
    padding: 10px clamp(16px, 3vw, 28px);
    border-bottom: 1px solid var(--hp-border);
    color: #A1A1AA;
    font-size: .8rem;
    background: #09090B;
  }
  .content { max-width: 1120px; margin: auto; padding: 22px clamp(16px, 3vw, 28px); gap: 16px; }
  .metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
  .metric { display: grid; gap: 4px; padding: 16px; }
  .metric strong { font-size: 1.55rem; font-weight: 700; color: #FFFFFF; line-height: 1.15; }
  .metric small { color: #A1A1AA; font-size: .76rem; }
  .overview-grid { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.85fr); gap: 16px; align-items: start; }

  .hp-card.flush { padding: 0; overflow: hidden; }
  .card-bar { padding: 11px 16px; border-bottom: 1px solid rgba(255, 255, 255, 0.06); background: rgba(255, 255, 255, 0.02); }
  .section-title { font-size: .8rem; font-weight: 600; color: #E4E4E7; }
  .sub-switch { display: inline-grid; grid-auto-flow: column; grid-auto-columns: max-content; }
  .list-divide > div { border-bottom: 1px solid rgba(255, 255, 255, 0.06); }
  .list-divide > div:last-child { border-bottom: 0; }
  .pad { padding: 16px; }

  .device-row { padding: 12px 16px; font-size: .8rem; flex-wrap: wrap; gap: 10px; }
  .device-row .card-head, .shared-row .card-head, .res-trigger .card-head { min-width: 0; flex: 1; }
  .device-name { color: #FFFFFF; font-weight: 500; }
  .history-name { color: #D4D4D8; font-weight: 500; }
  .link-badge {
    font-size: .65rem;
    padding: 2px 7px;
    border-radius: 6px;
    border: 1px solid rgba(245, 158, 11, 0.25);
    background: rgba(245, 158, 11, 0.1);
    color: #FCD34D;
  }
  .link-badge.perm {
    border-color: rgba(255, 255, 255, 0.15);
    background: rgba(255, 255, 255, 0.06);
    color: #E4E4E7;
  }

  .res-header { padding: 11px 16px; transition: background-color 0.15s; gap: 10px; flex-wrap: wrap; }
  .res-header:hover { background: rgba(255, 255, 255, 0.02); }
  .res-trigger {
    flex: 1;
    min-width: 200px;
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
  .scope-tag { font-size: .68rem; color: #A1A1AA; }
  .route-text { font-size: .72rem; font-weight: 500; color: #A1A1AA; }
  .route-text.proxy { color: #34D399; }
  .route-text.direct { color: #93C5FD; }
  .route-text.block { color: #FDA4AF; }

  .res-body {
    background: rgba(9, 9, 11, 0.72);
    border-top: 1px solid rgba(255, 255, 255, 0.05);
    padding: 12px 16px;
    gap: 10px;
  }
  .res-controls { gap: 8px; flex-wrap: wrap; }
  .route-choice { min-height: 26px; padding: 3px 9px; font-size: .72rem; background: transparent; color: #A1A1AA; }
  .route-choice.selected { background: #F4F4F5; color: #09090B; border-color: #F4F4F5; font-weight: 600; }

  .entries-box-card {
    border-radius: 12px;
    border: 1px solid rgba(255, 255, 255, 0.06);
    background: rgba(18, 18, 21, 0.72);
  }
  .toolbar-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .toolbar-actions { flex-wrap: wrap; }
  .entry-item { padding: 8px 12px; font-size: .78rem; gap: 10px; flex-wrap: wrap; }
  .entry-left { min-width: 160px; flex: 1; flex-wrap: nowrap; }
  .entry-actions { flex-wrap: wrap; flex: none; }
  .type-chip {
    flex: none;
    font-size: .6rem;
    text-transform: uppercase;
    padding: 2px 6px;
    border-radius: 5px;
    background: rgba(255, 255, 255, 0.06);
    color: #A1A1AA;
  }
  .entry-val {
    font-size: .74rem;
    color: #E4E4E7;
    min-width: 0;
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .entry-val.disabled { color: #71717A; text-decoration: line-through; }
  .rule-row { padding: 11px 16px; gap: 12px; flex-wrap: wrap; }
  .rule-main { min-width: 180px; flex: 1; display: grid; gap: 4px; }
  .rule-top { min-width: 0; flex-wrap: nowrap; }
  .rule-meta { gap: 8px; flex-wrap: wrap; }
  .rule-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .sys-details { padding: 0; overflow: hidden; }
  .sys-details summary {
    padding: 13px 16px;
    font-size: .86rem;
    font-weight: 600;
    color: #FFFFFF;
    cursor: pointer;
    list-style: none;
    user-select: none;
  }
  .sys-details summary::before { content: "▸ "; color: var(--muted); font-size: .78rem; }
  .sys-details[open] summary::before { content: "▾ "; }
  .sys-body { padding: 0 16px 16px; border-top: 1px solid rgba(255, 255, 255, 0.06); }
  .invite-block { gap: 8px; }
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
  .quick-res-bar {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 115px 180px auto;
    gap: 8px;
    padding: 12px 16px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.06);
    background: rgba(9, 9, 11, 0.45);
  }
  .quick-res-bar input, .quick-res-bar select {
    min-height: 34px;
    padding: 5px 10px;
    font-size: .76rem;
    border-radius: 8px;
  }
  .shared-alert {
    padding: 12px 16px;
    gap: 10px;
    border-bottom: 1px solid rgba(245, 158, 11, 0.22);
    background: rgba(245, 158, 11, 0.06);
  }
  .shared-list { display: grid; gap: 8px; }
  .shared-row {
    padding: 8px 10px;
    border-radius: 10px;
    border: 1px solid rgba(255, 255, 255, 0.08);
    background: rgba(18, 18, 21, 0.72);
    gap: 10px;
  }
  .dup-tag {
    font-size: .64rem;
    padding: 1px 6px;
    border-radius: 5px;
    border: 1px solid rgba(245, 158, 11, 0.3);
    background: rgba(245, 158, 11, 0.12);
    color: #FCD34D;
  }
  .mini-select {
    min-height: 26px;
    padding: 2px 8px;
    font-size: .72rem;
    border-radius: 7px;
    max-width: 135px;
  }

  .proxy-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .proxy-card { padding: 16px; gap: 12px; }
  .small-link { font-size: .78rem; color: #D4D4D8; }

  .search { width: min(100%, 220px); min-height: 32px; padding: 5px 10px; font-size: .8rem; }
  .two-cols { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .three-cols { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .net-card-body { gap: 12px; }
  .net-summary {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px 14px;
    padding: 10px 12px;
    border-radius: 12px;
    background: #09090B;
    border: 1px solid rgba(255, 255, 255, 0.08);
  }
  .net-stat { display: grid; gap: 2px; min-width: 0; }
  .net-stat strong { font-size: .78rem; color: #F4F4F5; font-weight: 500; }
  .wrap-break { word-break: break-all; }
  .net-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .net-sub-fields { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .inline-path-row { display: flex; gap: 6px; align-items: center; }
  .inline-path-row input { flex: 1; min-width: 0; }
  .flat-row { padding-left: 0; padding-right: 0; border-top: 1px solid rgba(255, 255, 255, 0.06); }
  .notice.warn {
    padding: 9px 12px;
    border-radius: 10px;
    border: 1px solid rgba(245, 158, 11, 0.28);
    background: rgba(245, 158, 11, 0.09);
    color: #FCD34D;
    font-size: .78rem;
  }
  .warn-text { color: #FCD34D; }
  .net-guide {
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 12px;
    background: #09090B;
    padding: 10px 12px;
  }
  .net-guide summary {
    cursor: pointer;
    font-size: .78rem;
    font-weight: 600;
    color: #E4E4E7;
  }
  .net-guide-body { margin-top: 10px; gap: 10px; }
  .ports-list { display: grid; gap: 6px; }
  .port-item {
    gap: 12px;
    padding: 6px 8px;
    border-radius: 8px;
    background: rgba(255, 255, 255, 0.03);
    font-size: .75rem;
  }
  .port-item .mono { color: #FFFFFF; font-weight: 600; white-space: nowrap; }
  .guide-steps {
    margin: 0;
    padding-left: 18px;
    display: grid;
    gap: 5px;
    font-size: .75rem;
    line-height: 1.45;
  }
  .perm-row { font-size: .82rem; color: #D4D4D8; padding: 4px 0; }
  .link-box {
    padding: 12px;
    border-radius: 12px;
    background: #09090B;
    border: 1px solid rgba(255, 255, 255, 0.12);
    font-size: .74rem;
    color: #E4E4E7;
    word-break: break-all;
  }
  .modal-actions { justify-content: flex-end; }
  .entries-box { gap: 10px; border: 1px solid var(--hp-border); padding: 12px; border-radius: 12px; background: #09090B; }
  .entry-add { display: grid; grid-template-columns: 185px minmax(0, 1fr) auto; gap: 6px; align-items: center; }
  .entries-list { display: grid; gap: 6px; max-height: 160px; overflow: auto; }
  .entry-row { padding: 4px 0; border-bottom: 1px solid rgba(255, 255, 255, 0.06); }
  .entry-row:last-child { border-bottom: 0; }
  .update-outcome { white-space: normal; }
  .hp-srv-update-banner {
    padding: 8px 12px;
    border-radius: 12px;
    border: 1px solid rgba(16, 185, 129, 0.3);
    background: rgba(16, 185, 129, 0.1);
    color: #D1FAE5;
    font-size: .8rem;
    gap: 12px;
  }
  .field-row.single-col { grid-template-columns: 1fr; }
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
  .section-label { font-size: .72rem; font-weight: 600; text-transform: uppercase; letter-spacing: .04em; color: #A1A1AA; }
  dialog { width: min(94vw, 560px); max-height: 90vh; overflow: auto; }
  dialog.wide { width: min(94vw, 760px); }
  .bulk-editor {
    width: 100%;
    min-height: 300px;
    resize: vertical;
    font-size: .78rem;
    line-height: 1.45;
  }

  @media (max-width: 960px) {
    .quick-res-bar { grid-template-columns: 1fr 1fr; }
    .quick-res-bar input { grid-column: 1 / -1; }
    .metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 900px) {
    .overview-grid { grid-template-columns: 1fr; }
  }
  @media (max-width: 800px) {
    .shell { display: block; }
    aside { gap: 10px; padding: 12px; border-right: 0; border-bottom: 1px solid var(--hp-border); }
    nav { display: flex; flex-wrap: wrap; }
    nav button, .exit { width: auto; min-height: 34px; }
    .proxy-grid { grid-template-columns: 1fr; }
  }
  @media (max-width: 600px) {
    .quick-res-bar { grid-template-columns: 1fr; }
    .net-summary, .net-fields, .net-sub-fields { grid-template-columns: 1fr; }
    .net-card-body .hp-segmented.two-cols { grid-template-columns: 1fr; }
    .net-card-body .hp-segmented > button { white-space: normal; text-align: center; }
  }
  @media (max-width: 560px) {
    .metrics { grid-template-columns: 1fr; }
    .entry-add { grid-template-columns: 1fr; }
    table, tbody, tr, td { display: block; }
    thead { position: absolute; clip-path: inset(50%); width: 1px; height: 1px; overflow: hidden; }
    tr { border-top: 1px solid rgba(255, 255, 255, 0.06); padding: 8px 0; }
    td { padding: 4px 0; border-bottom: 0; }
    td[data-label] { display: grid; grid-template-columns: minmax(84px, 36%) minmax(0, 1fr); gap: 8px; }
    td[data-label]::before { content: attr(data-label); color: var(--muted); font-size: .75rem; }
  }
</style>
