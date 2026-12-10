import type { Action, AutoBaseRoute, RoutingMode, Rule, ServiceGroup } from '../../packages/shared/models'
import { buildPacScript, effectiveBrowserRules, matchesRule, validDomain } from './pac'
import type { ExtensionMode, StandaloneProxy, StandaloneScheme, SubscriptionProxy } from './pac'

export type Observed = { domain: string; failed: boolean; types: string[] }
export type SiteRoute = 'auto' | 'proxy' | 'direct' | 'block'
export type RuleScope = 'local' | 'server'
export type AutoCaptureSite = {
  action: Action
  scope: RuleScope
  groupName: string
  includeSubdomains: boolean
}

export type ManagedRuleItem = {
  key: string
  scope: 'local' | 'local-group' | 'personal' | 'shared-group' | 'server'
  kind: 'domain' | 'suffix'
  pattern: string
  action: Action
  enabled: boolean
  editable: boolean
  id?: string
  groupId?: string
  groupName?: string
  revision?: number
}

export type ExtensionUpdateInfo = {
  installed: string
  latest: string
  available: boolean
  downloadUrl: string
  releaseUrl: string
  checkedAt: number | null
  notes?: string
  error?: string
}

type AgentStatus = {
  linked: boolean
  serverUrl?: string | null
  online: boolean
  enabled: boolean
  tun?: boolean
  revision?: number | null
  canEditGlobal?: boolean
  proxyPort: number
  routingMode: RoutingMode
  autoBaseRoute: AutoBaseRoute
  browserExtensionDir?: string
  error?: string | null
  rules?: Rule[]
  localGroups?: ServiceGroup[]
  remoteRules?: Rule[]
  remoteGroups?: ServiceGroup[]
  pending?: Rule[]
}

type BrowserState = {
  mode: ExtensionMode
  routingMode: RoutingMode
  autoBaseRoute: AutoBaseRoute
  preferredScope: RuleScope
  agentControlPort: number
  agentPort: number
  standaloneProxy: StandaloneProxy
  origin: string
  key: string
  deviceId: string
  revision: number
  canEditGlobal: boolean
  subscriptionProxies: SubscriptionProxy[]
  enabled: boolean
  online: boolean
  local: Rule[]
  remote: Rule[]
  groups: ServiceGroup[]
  pending: Rule[]
  autoProxied: string[]
  autoCaptureSites: Record<string, AutoCaptureSite>
  dismissedUpdateVersion: string
  browserExtensionDir: string
  error: string
}

type Incoming = {
  command: string
  link?: string
  tabId?: number
  host?: string
  enabled?: boolean
  mode?: ExtensionMode
  routingMode?: RoutingMode
  autoBaseRoute?: AutoBaseRoute
  preferredScope?: RuleScope
  ruleScope?: RuleScope
  siteRoute?: SiteRoute
  agentPort?: number
  agentControlPort?: number
  standaloneProxy?: Partial<StandaloneProxy> & { keepPassword?: boolean }
  action?: Action
  scope?: 'LOCAL' | 'PERSONAL'
  domains?: string[]
  includeSubdomains?: boolean
  autoCapture?: boolean
  kind?: 'domain' | 'suffix'
  pattern?: string
  itemScope?: ManagedRuleItem['scope']
  id?: string
  groupId?: string
}

const actions = new Set<Action>(['PROXY', 'AUTO', 'LOCAL_DIRECT', 'SERVER_DIRECT', 'BLOCK', 'INHERIT'])
const resourceTypes = [
  'main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object',
  'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'
] as chrome.declarativeNetRequest.ResourceType[]

const defaultStandalone: StandaloneProxy = {
  scheme: 'https',
  host: '',
  port: 8443,
  username: '',
  password: '',
  defaultDirect: true
}
const initial: BrowserState = {
  mode: 'agent',
  routingMode: 'off',
  autoBaseRoute: 'auto',
  preferredScope: 'local',
  agentControlPort: 17771,
  agentPort: 17770,
  standaloneProxy: { ...defaultStandalone },
  origin: '',
  key: '',
  deviceId: '',
  revision: 0,
  canEditGlobal: false,
  subscriptionProxies: [],
  enabled: false,
  online: false,
  local: [],
  remote: [],
  groups: [],
  pending: [],
  autoProxied: [],
  autoCaptureSites: {},
  dismissedUpdateVersion: '',
  browserExtensionDir: '',
  error: ''
}
const storage = chrome.storage.local
const dnr = chrome.declarativeNetRequest
let queue = Promise.resolve()
const observed = new Map<number, Map<string, Observed>>()
const tabMainDomain = new Map<number, string>()
const retriedAuth = new Set<string>()
const stallTimers = new Map<string, ReturnType<typeof setTimeout>>()
const pendingAutoCapture = new Map<string, Set<string>>()
let autoCaptureFlushTimer: ReturnType<typeof setTimeout> | null = null
const pendingAutoProxy = new Map<string, { tabId: number; isMainFrame: boolean }>()
let autoProxyFlushTimer: ReturnType<typeof setTimeout> | null = null
const autoReloadCooldown = new Map<string, number>()
let lastAppliedPac: string | null = null
let lastAppliedDnr: string | null = null
let lastBadgeText: string | null = null
let cachedInstallType: string | null = null
let cachedUpdateEntry: UpdateCache | undefined
let hasCachedUpdateEntry = false
let runtimeSnapshot: { state: BrowserState; agent: AgentStatus | null } | null = null
let hydratePromise: Promise<{ state: BrowserState; agent: AgentStatus | null }> | null = null
const STARTUP_RECONNECT_DELAYS_MS = [2000, 4000, 8000, 15000, 25000]
const swStartedAt = Date.now()
let reconnectAttemptIndex = 0
let reconnectTimer: ReturnType<typeof setTimeout> | null = null

async function getInstallType(): Promise<string> {
  if (cachedInstallType) return cachedInstallType
  try {
    const info = await chrome.management.getSelf()
    cachedInstallType = info?.installType || 'unknown'
    return cachedInstallType
  } catch {
    return 'unknown'
  }
}

function stopStartupReconnect() {
  reconnectAttemptIndex = 0
  if (reconnectTimer) {
    clearTimeout(reconnectTimer)
    reconnectTimer = null
  }
}

function scheduleStartupReconnect() {
  if (reconnectTimer || reconnectAttemptIndex >= STARTUP_RECONNECT_DELAYS_MS.length) return
  const delay = STARTUP_RECONNECT_DELAYS_MS[reconnectAttemptIndex++]
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null
    void serialize(async () => {
      const state = await load()
      if (state.mode !== 'agent') {
        stopStartupReconnect()
        return
      }
      await handle({ command: 'status' })
    })
  }, delay)
}

function persistSnapshot(state: BrowserState, agent: AgentStatus | null) {
  runtimeSnapshot = { state, agent }
  void storage.set({ cachedAgent: state.mode === 'agent' ? agent : null })
}

async function ensureRuntimeSnapshot(): Promise<{ state: BrowserState; agent: AgentStatus | null }> {
  if (runtimeSnapshot) return runtimeSnapshot
  if (!hydratePromise) {
    hydratePromise = (async () => {
      const sessionGet = chrome.storage?.session?.get(['lastAppliedPac', 'lastAppliedDnr']).catch(() => ({}))
      const [state, rawCached, sess] = await Promise.all([load(), storage.get('cachedAgent'), sessionGet])
      if (sess && typeof (sess as Record<string, unknown>).lastAppliedPac === 'string') {
        lastAppliedPac = (sess as Record<string, unknown>).lastAppliedPac as string
      }
      if (sess && typeof (sess as Record<string, unknown>).lastAppliedDnr === 'string') {
        lastAppliedDnr = (sess as Record<string, unknown>).lastAppliedDnr as string
      }
      const cachedAgent = state.mode === 'agent' ? ((rawCached.cachedAgent as AgentStatus | null | undefined) ?? null) : null
      runtimeSnapshot = { state, agent: cachedAgent }
      if (state.mode === 'agent') {
        void probeAgentBridge(state.agentControlPort).then(probe => {
          if (probe.agent && runtimeSnapshot?.state.mode === 'agent') {
            stopStartupReconnect()
            runtimeSnapshot = { state: runtimeSnapshot.state, agent: probe.agent }
            void storage.set({ cachedAgent: probe.agent })
          } else if (!probe.agent) {
            scheduleStartupReconnect()
          }
        }).catch(() => {
          scheduleStartupReconnect()
        })
      }
      return runtimeSnapshot
    })().finally(() => {
      hydratePromise = null
    })
  }
  return hydratePromise
}

const AUTO_PROXY_GROUP_NAME = 'Авто-прокси'
const MULTI_TENANT_SUFFIXES = [
  'cloudfront.net', 'amazonaws.com', 'googleapis.com', 'gstatic.com', 'cloudflare.com',
  'akamaized.net', 'fastly.net', 'azureedge.net', 'vercel.app', 'netlify.app',
  'github.io', 'workers.dev', 'pages.dev'
]
const BROWSER_SYSTEM_HOSTS = new Set([
  'safebrowsing.googleapis.com', 'update.googleapis.com', 'mtalk.google.com',
  'optimizationguide-pa.googleapis.com', 'gvt1.com', 'gvt2.com',
  'clients1.google.com', 'clients2.google.com', 'clients3.google.com', 'clients4.google.com'
])
const AUTO_FALLBACK_ERRORS = new Set([
  'ERR_CONNECTION_RESET', 'ERR_CONNECTION_TIMED_OUT', 'ERR_TIMED_OUT',
  'ERR_CONNECTION_CLOSED', 'ERR_CONNECTION_REFUSED', 'ERR_SSL_PROTOCOL_ERROR',
  'ERR_SSL_VERSION_OR_CIPHER_ERROR', 'ERR_EMPTY_RESPONSE',
  'ERR_HTTP2_PROTOCOL_ERROR', 'ERR_QUIC_PROTOCOL_ERROR'
])
const RELEASE_MANIFEST_URL = 'https://github.com/C0dece/HomeProxy/releases/latest/download/release.json'
const BROWSER_ZIP_URL = 'https://github.com/C0dece/HomeProxy/releases/latest/download/homeproxy-browser.zip'
const RELEASE_PAGE_URL = 'https://github.com/C0dece/HomeProxy/releases/latest'
const UPDATE_CHECK_INTERVAL_MS = 4 * 3600 * 1000
type UpdateCache = {
  checkedAt: number
  latestVersion: string
  downloadUrl: string
  releaseUrl: string
  notes?: string
  error?: string
}

function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/i, '').split('.').map(n => parseInt(n, 10) || 0)
  const pb = b.replace(/^v/i, '').split('.').map(n => parseInt(n, 10) || 0)
  for (let i = 0; i < 3; i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0)
  }
  return 0
}

async function readUpdateCache(): Promise<UpdateCache | undefined> {
  if (hasCachedUpdateEntry) return cachedUpdateEntry
  cachedUpdateEntry = (await storage.get('updateCheck')).updateCheck as UpdateCache | undefined
  hasCachedUpdateEntry = true
  return cachedUpdateEntry
}

async function checkExtensionUpdate(force = false): Promise<UpdateCache | undefined> {
  const cached = await readUpdateCache()
  if (!force && cached && !cached.error && Date.now() - cached.checkedAt < UPDATE_CHECK_INTERVAL_MS) {
    return cached
  }
  try {
    const res = await fetch(RELEASE_MANIFEST_URL, {
      redirect: 'follow',
      cache: 'no-store',
      signal: AbortSignal.timeout(7000)
    })
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`)
    }
    const manifest = await res.json() as {
      format?: number
      artifacts?: Array<{
        component?: string
        channel?: string
        version?: string
        url?: string
        notes?: string
      }>
    }
    if (manifest.format !== 1 || !Array.isArray(manifest.artifacts)) {
      throw new Error('Некорректный формат манифеста обновлений')
    }
    let newest = ''
    let downloadUrl = BROWSER_ZIP_URL
    let notes = ''
    for (const item of manifest.artifacts) {
      if (item.component === 'browser' && item.channel === 'stable' && typeof item.version === 'string') {
        const clean = item.version.replace(/^v/i, '')
        if (!newest || compareVersions(clean, newest) > 0) {
          newest = clean
          downloadUrl = item.url?.startsWith('https://') ? item.url : BROWSER_ZIP_URL
          notes = item.notes ?? ''
        }
      }
    }
    if (!newest) {
      for (const item of manifest.artifacts) {
        if (item.channel === 'stable' && typeof item.version === 'string') {
          const clean = item.version.replace(/^v/i, '')
          if (!newest || compareVersions(clean, newest) > 0) {
            newest = clean
            downloadUrl = BROWSER_ZIP_URL
            notes = item.notes ?? ''
          }
        }
      }
    }
    const next: UpdateCache = {
      checkedAt: Date.now(),
      latestVersion: newest,
      downloadUrl,
      releaseUrl: newest ? `https://github.com/C0dece/HomeProxy/releases/tag/v${newest}` : RELEASE_PAGE_URL,
      notes
    }
    cachedUpdateEntry = next
    hasCachedUpdateEntry = true
    await storage.set({ updateCheck: next })
    const dismissed = runtimeSnapshot?.state.dismissedUpdateVersion ?? (await load()).dismissedUpdateVersion
    syncActionBadge(buildUpdateInfo(next), dismissed)
    return next
  } catch (err) {
    const next: UpdateCache = {
      checkedAt: Date.now(),
      latestVersion: cached?.latestVersion ?? '',
      downloadUrl: cached?.downloadUrl ?? BROWSER_ZIP_URL,
      releaseUrl: cached?.releaseUrl ?? RELEASE_PAGE_URL,
      notes: cached?.notes,
      error: force ? (err instanceof Error ? err.message : 'Не удалось проверить обновления') : undefined
    }
    cachedUpdateEntry = next
    hasCachedUpdateEntry = true
    cachedUpdateEntry = next
    hasCachedUpdateEntry = true
    await storage.set({ updateCheck: next })
    const dismissed = runtimeSnapshot?.state.dismissedUpdateVersion ?? (await load()).dismissedUpdateVersion
    syncActionBadge(buildUpdateInfo(next), dismissed)
    return next
  }
}

function syncActionBadge(info: ExtensionUpdateInfo, dismissedVersion: string) {
  const nextText = info.available && info.latest && info.latest !== dismissedVersion ? '↑' : ''
  if (nextText === lastBadgeText) return
  lastBadgeText = nextText
  void chrome.action.setBadgeText({ text: nextText })
  if (nextText) {
    void chrome.action.setBadgeBackgroundColor({ color: '#10B981' })
  }
}

function buildUpdateInfo(cached?: UpdateCache): ExtensionUpdateInfo {
  const installed = chrome.runtime.getManifest().version
  const latest = cached?.latestVersion ?? ''
  const available = Boolean(latest && compareVersions(latest, installed) > 0)
  return {
    installed,
    latest,
    available,
    downloadUrl: cached?.downloadUrl || BROWSER_ZIP_URL,
    releaseUrl: cached?.releaseUrl || RELEASE_PAGE_URL,
    checkedAt: cached?.checkedAt ?? null,
    notes: cached?.notes,
    error: cached?.error
  }
}

type AgentBrowserUpdateResponse = {
  updated: boolean
  alreadyLatest?: boolean
  version?: string
  path?: string
}

async function applyExtensionUpdate(
  cached: UpdateCache | undefined,
  state: BrowserState,
  controlPort: number,
  agentConnected: boolean,
  installType: string
): Promise<{ action: 'reloading' | 'download' | 'current' | 'reinstall-unpacked'; message: string; path?: string }> {
  const info = buildUpdateInfo(cached)
  const unpackedRequired = installType === 'normal' || installType === 'sideload' || installType === 'other'
  if (installType === 'admin' && typeof chrome.runtime.requestUpdateCheck === 'function') {
    try {
      const check = await new Promise<{ status: string }>((resolve) => {
        chrome.runtime.requestUpdateCheck((status) => resolve({ status }))
      })
      if (check.status === 'update_available') {
        setTimeout(() => chrome.runtime.reload(), 200)
        return { action: 'reloading', message: 'Обновление загружено, перезапуск расширения…' }
      }
    } catch {
      // Fall back to agent installer or ZIP download.
    }
  }
  if (state.mode === 'agent' && agentConnected) {
    try {
      const res = await postAgentBridge<AgentBrowserUpdateResponse>(
        controlPort,
        'install-browser-update',
        { currentVersion: info.installed }
      )
      if (res.path) {
        state.browserExtensionDir = res.path
        await save(state)
      }
      if (unpackedRequired) {
        return {
          action: 'reinstall-unpacked',
          path: res.path,
          message: `Файлы v${res.version ?? (info.latest || info.installed)} готовы в ${res.path ?? 'папке агента'}. Удалите .crx в browser://extensions и загрузите эту папку через «Загрузить распакованное», чтобы браузер не отключал расширение при перезапуске.`
        }
      }
      if (res.updated || (res.version && compareVersions(res.version, info.installed) > 0)) {
        setTimeout(() => chrome.runtime.reload(), 350)
        return {
          action: 'reloading',
          path: res.path,
          message: `Обновление v${res.version ?? info.latest} установлено в ${res.path ?? 'папку агента'}. Перезапуск расширения…`
        }
      }
      if (res.alreadyLatest) {
        return {
          action: 'current',
          path: res.path,
          message: `В папке ${res.path ?? 'агента'} уже установлена актуальная версия v${res.version ?? info.installed}.`
        }
      }
    } catch (err) {
      await chrome.tabs.create({ url: info.downloadUrl })
      const reason = err instanceof Error ? err.message : 'ошибка автоустановки'
      return {
        action: 'download',
        message: `Не удалось установить через агент (${reason}). Архив открыт для ручного скачивания.`
      }
    }
  }
  await chrome.tabs.create({ url: info.downloadUrl })
  return {
    action: 'download',
    message: 'Архив обновления открыт для скачивания. Распакуйте его поверх папки расширения и нажмите «Обновить» на странице chrome://extensions.'
  }
}

type AgentProbeResult = {
  agent: AgentStatus | null
  controlPort: number
  outdated: boolean
}

class BridgeHttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message)
  }
}

async function postAgentBridge<T>(port: number, command: string, data: unknown = null): Promise<T> {
  if (!Number.isInteger(port) || port < 1024 || port > 65531) {
    throw new Error('Порт контроллера агента должен быть от 1024 до 65531')
  }
  const timeoutMs = command === 'install-browser-update' ? 30000 : command === 'status' ? 750 : 6000
  const res = await fetch(`http://127.0.0.1:${port}/browser`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-HomeProxy-Browser': '1'
    },
    body: JSON.stringify({ command, data }),
    redirect: 'error',
    cache: 'no-store',
    signal: AbortSignal.timeout(timeoutMs)
  })
  const payload = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw new BridgeHttpError(res.status, typeof payload?.error === 'string' ? payload.error : 'Локальный агент вернул ошибку')
  }
  return payload as T
}

async function callAgentBridge(port: number, command: string, data: unknown = null): Promise<AgentStatus> {
  return postAgentBridge<AgentStatus>(port, command, data)
}

async function probeAgentBridge(configuredPort: number): Promise<AgentProbeResult> {
  const candidates: number[] = []
  const add = (p: number) => {
    if (Number.isInteger(p) && p >= 1024 && p <= 65531 && !candidates.includes(p)) {
      candidates.push(p)
    }
  }
  add(configuredPort)
  add(17771)
  add(configuredPort + 1)

  let outdated = false
  let outdatedPort: number | null = null
  const tryPort = async (port: number): Promise<AgentProbeResult | null> => {
    try {
      const agent = await callAgentBridge(port, 'status')
      return { agent, controlPort: port, outdated: false }
    } catch (err) {
      if (err instanceof BridgeHttpError && (err.status === 401 || err.status === 404)) {
        outdated = true
        if (outdatedPort === null) outdatedPort = port
      }
      return null
    }
  }

  const first = await tryPort(candidates[0])
  if (first) return first
  if (candidates.length > 1) {
    const rest = await Promise.all(candidates.slice(1).map(tryPort))
    for (const item of rest) {
      if (item) return item
    }
  }
  return { agent: null, controlPort: outdatedPort ?? configuredPort, outdated }
}

function token() {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  return btoa(String.fromCharCode(...bytes)).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_')
}

async function load(): Promise<BrowserState> {
  const stored = (await storage.get('state')).state as Partial<BrowserState> | undefined
  const standaloneProxy = { ...defaultStandalone, ...stored?.standaloneProxy }
  const enabled = Boolean(stored?.enabled)
  const routingMode: RoutingMode = stored?.routingMode ?? (enabled ? 'auto' : 'off')
  const autoBaseRoute: AutoBaseRoute = stored?.autoBaseRoute === 'proxy'
    ? 'proxy'
    : stored?.autoBaseRoute === 'direct'
      ? 'direct'
      : stored?.autoBaseRoute === 'auto'
        ? 'auto'
        : (standaloneProxy.defaultDirect ? 'auto' : 'proxy')
  // Migrate legacy agent-mode subscription links into the dedicated 'subscription' mode.
  const mode: ExtensionMode = stored?.mode === 'agent' && stored?.key
    ? 'subscription'
    : (stored?.mode === 'subscription' || stored?.mode === 'standalone' || stored?.mode === 'agent'
      ? stored.mode
      : 'agent')
  const loaded: BrowserState = {
    ...initial,
    ...stored,
    mode,
    routingMode,
    autoBaseRoute,
    preferredScope: stored?.preferredScope === 'server' ? 'server' : 'local',
    agentControlPort: Number.isInteger(stored?.agentControlPort) ? Number(stored?.agentControlPort) : 17771,
    subscriptionProxies: Array.isArray(stored?.subscriptionProxies) ? stored.subscriptionProxies : [],
    autoProxied: Array.isArray(stored?.autoProxied) ? stored.autoProxied.filter(d => validDomain(d)).slice(-200) : [],
    autoCaptureSites: stored?.autoCaptureSites && typeof stored.autoCaptureSites === 'object' ? stored.autoCaptureSites : {},
    dismissedUpdateVersion: typeof stored?.dismissedUpdateVersion === 'string' ? stored.dismissedUpdateVersion : '',
    browserExtensionDir: typeof stored?.browserExtensionDir === 'string' ? stored.browserExtensionDir : '',
    standaloneProxy
  }
  if (!runtimeSnapshot) {
    runtimeSnapshot = { state: loaded, agent: null }
  } else {
    runtimeSnapshot.state = loaded
  }
  return loaded
}

async function save(state: BrowserState) {
  await storage.set({ state })
  if (runtimeSnapshot) {
    runtimeSnapshot.state = state
  } else {
    runtimeSnapshot = { state, agent: null }
  }
}

async function api(state: BrowserState, path: string, options: RequestInit = {}) {
  return fetch(state.origin + '/api/v1/' + path, {
    ...options,
    headers: { Authorization: 'Bearer ' + state.key, 'Content-Type': 'application/json', ...options.headers },
    redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(8000)
  })
}

function orderedForState(state: BrowserState, agent: AgentStatus | null): Rule[] {
  if (state.mode === 'agent') {
    if (!agent) return []
    return effectiveBrowserRules(
      agent.remoteRules ?? [],
      agent.remoteGroups ?? [],
      agent.rules ?? [],
      agent.localGroups ?? []
    )
  }
  if (state.mode === 'subscription') {
    return effectiveBrowserRules(state.remote, state.groups, state.local)
  }
  return effectiveBrowserRules([], [], state.local)
}

async function clearBrowserProxy() {
  if (lastAppliedPac !== null || lastAppliedDnr !== null) {
    await chrome.proxy.settings.clear({ scope: 'regular' })
    const existing = await dnr.getDynamicRules()
    if (existing.length) {
      await dnr.updateDynamicRules({ removeRuleIds: existing.map(r => r.id), addRules: [] })
    }
    lastAppliedPac = null
    lastAppliedDnr = null
    void chrome.storage?.session?.remove(['lastAppliedPac', 'lastAppliedDnr']).catch(() => {})
  }
}

async function apply(state: BrowserState, agent: AgentStatus | null) {
  persistSnapshot(state, agent)
  const policy = orderedForState(state, agent)
  const effectiveEnabled = state.mode === 'agent'
    ? Boolean(agent?.enabled && agent.routingMode !== 'off')
    : (state.enabled && state.routingMode !== 'off')

  if (!effectiveEnabled) {
    await clearBrowserProxy()
    return
  }

  const settings = await chrome.proxy.settings.get({ incognito: false })
  if (!['controllable_by_this_extension', 'controlled_by_this_extension'].includes(settings.levelOfControl)) {
    throw new Error('Другой профиль или расширение управляет настройками прокси')
  }

  let script: string
  if (state.mode === 'agent') {
    if (!agent) {
      await clearBrowserProxy()
      return
    }
    const originHost = agent.serverUrl ? new URL(agent.serverUrl).host : ''
    script = buildPacScript({
      mode: 'agent',
      routingMode: agent.routingMode,
      autoBaseRoute: agent.autoBaseRoute,
      linked: Boolean(agent.linked && agent.revision),
      rules: policy,
      agentPort: agent.proxyPort || state.agentPort,
      originHost
    })
  } else if (state.mode === 'subscription') {
    const originHost = state.origin ? new URL(state.origin).host : ''
    script = buildPacScript({
      mode: 'subscription',
      routingMode: state.routingMode,
      autoBaseRoute: state.autoBaseRoute,
      rules: policy,
      autoProxied: state.autoBaseRoute === 'auto' ? state.autoProxied : [],
      agentPort: state.agentPort,
      originHost,
      subscriptionProxy: state.subscriptionProxies[0]
    })
  } else {
    script = buildPacScript({
      mode: 'standalone',
      routingMode: state.routingMode,
      autoBaseRoute: state.autoBaseRoute,
      rules: policy,
      autoProxied: state.autoBaseRoute === 'auto' ? state.autoProxied : [],
      agentPort: state.agentPort,
      standaloneProxy: state.standaloneProxy
    })
  }

  if (script !== lastAppliedPac) {
    await chrome.proxy.settings.set({ value: { mode: 'pac_script', pacScript: { data: script, mandatory: true } }, scope: 'regular' })
    lastAppliedPac = script
    void chrome.storage?.session?.set({ lastAppliedPac: script }).catch(() => {})
  }

  const active = policy.some(r => r.action === 'BLOCK') ? policy : []
  const addRules = active.map((rule, i): chrome.declarativeNetRequest.Rule => {
    const pattern = rule.pattern.replaceAll('.', '\\.')
    const domain = (rule.kind === 'suffix' ? '(?:[^./:]+\\.)*' : '') + pattern
    return {
      id: i + 1,
      priority: active.length - i,
      action: { type: (rule.action === 'BLOCK' ? 'block' : 'allow') as chrome.declarativeNetRequest.RuleActionType },
      condition: { regexFilter: '^(https?|wss?)://' + domain + '(?::[0-9]+)?(?:[/\\?#]|$)', resourceTypes }
    }
  })
  const dnrKey = JSON.stringify(addRules)
  if (dnrKey !== lastAppliedDnr) {
    const existing = await dnr.getDynamicRules()
    await dnr.updateDynamicRules({ removeRuleIds: existing.map(r => r.id), addRules })
    lastAppliedDnr = dnrKey
    void chrome.storage?.session?.set({ lastAppliedDnr: dnrKey }).catch(() => {})
  }
}

async function mutate(state: BrowserState, previous: BrowserState, agent: AgentStatus | null = null) {
  try {
    await apply(state, agent)
    await save(state)
  } catch (e) {
    await apply(previous, agent).catch(() => {})
    throw e
  }
}

async function syncSubscription(state: BrowserState) {
  if (state.mode !== 'subscription' || !state.origin || !state.key) return
  const before = structuredClone(state)
  try {
    const headers: Record<string, string> = { 'X-HomeProxy-Version': chrome.runtime.getManifest().version }
    if (state.revision) headers['If-None-Match'] = `"${state.deviceId}-${state.revision}"`
    const response = await api(state, 'config', { headers })
    if (response.status === 401) {
      const next: BrowserState = {
        ...initial,
        mode: state.mode,
        routingMode: state.routingMode,
        autoBaseRoute: state.autoBaseRoute,
        preferredScope: state.preferredScope,
        agentControlPort: state.agentControlPort,
        agentPort: state.agentPort,
        standaloneProxy: state.standaloneProxy,
        origin: state.origin,
        enabled: state.enabled,
        local: state.local,
        error: 'Доступ отозван. Отключите маршрут в расширении для обычного браузинга.'
      }
      if (state.enabled) {
        await chrome.proxy.settings.set({
          value: {
            mode: 'fixed_servers',
            rules: { singleProxy: { scheme: 'http', host: '127.0.0.1', port: 1 }, bypassList: ['<-loopback>'] }
          },
          scope: 'regular'
        })
      }
      await save(next)
      Object.assign(state, next)
      return
    }
    if (response.status !== 304) {
      if (!response.ok) throw new Error('Настройки сервера недоступны')
      const info = await response.json()
      if (info.api !== 1 || typeof info.deviceId !== 'string' || !Number.isSafeInteger(info.revision) ||
          !Array.isArray(info.rules) || info.rules.length > 300 ||
          info.rules.some((r: Rule) => !r.id || !actions.has(r.action)) ||
          (state.deviceId && state.deviceId !== info.deviceId)) {
        throw new Error('Несовместимые настройки сервера')
      }
      const groups = Array.isArray(info.groups) ? info.groups as ServiceGroup[] : []
      const proxies = Array.isArray(info.proxies) ? info.proxies as SubscriptionProxy[] : []
      Object.assign(state, {
        remote: info.rules,
        groups,
        revision: info.revision,
        deviceId: info.deviceId,
        canEditGlobal: Boolean(info.canEditGlobal),
        subscriptionProxies: proxies
      })
      await mutate(state, before)
    }
    state.online = true
    state.error = ''
    const ack = await api(state, 'ack', { method: 'POST', body: JSON.stringify({ revision: state.revision }) })
    if (!ack.ok) throw new Error('Сервер не подтвердил версию')
    while (state.pending.length) {
      const putRes = await api(state, 'personal-rules', { method: 'PUT', body: JSON.stringify(state.pending[0]) })
      if (putRes.status === 409) throw new Error('Конфликт персонального правила. Синхронизируйте и выберите маршрут заново.')
      if (!putRes.ok) throw new Error('Сервер отклонил персональное правило.')
      state.pending.shift()
      await save(state)
    }
    await save(state)
  } catch (e) {
    const persisted = await load()
    Object.assign(state, persisted, {
      online: false,
      error: e instanceof TypeError || e instanceof DOMException ? 'Сервер недоступен. Действуют сохранённые правила.' : String((e as Error).message)
    })
    await save(state)
  }
}

function validStandalone(proxy: StandaloneProxy) {
  const validSchemes = new Set<StandaloneScheme>(['http', 'https', 'socks5'])
  if (!validSchemes.has(proxy.scheme)) throw new Error('Неверный протокол прокси')
  const host = proxy.host.trim()
  if (!host || host.length > 253 || /[\s/\\@?#]/.test(host)) throw new Error('Укажите корректный адрес прокси')
  if (!Number.isInteger(proxy.port) || proxy.port < 1 || proxy.port > 65535) throw new Error('Укажите порт от 1 до 65535')
  if (proxy.password && !proxy.username.trim()) throw new Error('Укажите логин для пароля прокси')
}

function resolveSiteRoute(rule?: Rule): SiteRoute {
  if (!rule) return 'auto'
  if (rule.action === 'PROXY') return 'proxy'
  if (rule.action === 'BLOCK') return 'block'
  if (rule.action === 'LOCAL_DIRECT' || rule.action === 'SERVER_DIRECT') return 'direct'
  return 'auto'
}

function resolveRuleSource(rule?: Rule): 'auto' | 'local' | 'personal' | 'shared' | 'locked' {
  if (!rule) return 'auto'
  if (rule.locked) return 'locked'
  if (!rule.id) return 'local'
  if (rule.userId) return 'personal'
  return 'shared'
}

function parseConnectLink(raw: string, nested = false): { origin: string; token: string } {
  const trimmed = raw.trim()
  const url = new URL(trimmed)
  if (!nested && url.protocol === 'sing-box:' && (url.hostname === 'import-remote-profile' || url.pathname === '//import-remote-profile')) {
    const inner = url.searchParams.get('url')
    if (!inner) throw new Error('В ссылке sing-box отсутствует параметр url')
    return parseConnectLink(inner, true)
  }
  const loopback = url.hostname === '127.0.0.1' && url.protocol === 'http:'
  if (!(url.protocol === 'https:' || loopback) || url.username || url.password) {
    throw new Error('Укажите персональную HTTPS-ссылку')
  }
  let inviteToken = ''
  if (url.pathname === '/connect') {
    if (url.search || !/^#[a-zA-Z0-9_-]{43}$/.test(url.hash)) {
      throw new Error('Укажите персональную HTTPS-ссылку')
    }
    inviteToken = url.hash.slice(1)
  } else if (url.pathname === '/api/sub/singbox') {
    const t = url.searchParams.get('token') ?? ''
    if (!/^[a-zA-Z0-9_-]{43}$/.test(t)) {
      throw new Error('Укажите персональную HTTPS-ссылку')
    }
    inviteToken = t
  } else {
    throw new Error('Укажите персональную HTTPS-ссылку')
  }
  return { origin: url.origin, token: inviteToken }
}

function collectManagedRules(state: BrowserState, agent: AgentStatus | null): ManagedRuleItem[] {
  const items: ManagedRuleItem[] = []
  const remoteRules = state.mode === 'agent' ? (agent?.remoteRules ?? []) : state.mode === 'subscription' ? state.remote : []
  const remoteGroups = state.mode === 'agent' ? (agent?.remoteGroups ?? []) : state.mode === 'subscription' ? state.groups : []
  const localRules = state.mode === 'agent' ? (agent?.rules ?? []) : state.local
  const localGroups = state.mode === 'agent' ? (agent?.localGroups ?? []) : []
  const canEditGlobal = state.mode === 'agent' ? Boolean(agent?.canEditGlobal) : state.canEditGlobal

  for (const r of localRules) {
    if (r.kind !== 'domain' && r.kind !== 'suffix') continue
    items.push({
      key: `local:${r.kind}:${r.pattern}`,
      scope: 'local',
      kind: r.kind,
      pattern: r.pattern,
      action: r.action,
      enabled: r.enabled !== false,
      editable: true
    })
  }
  for (const g of localGroups) {
    for (const e of g.entries) {
      if (e.kind !== 'domain' && e.kind !== 'suffix') continue
      items.push({
        key: `lgrp:${g.id ?? g.name}:${e.kind}:${e.pattern}`,
        scope: 'local-group',
        kind: e.kind,
        pattern: e.pattern,
        action: g.action,
        enabled: g.enabled !== false && e.enabled !== false,
        editable: true,
        groupId: g.id,
        groupName: g.name
      })
    }
  }
  for (const r of remoteRules) {
    if (r.kind !== 'domain' && r.kind !== 'suffix') continue
    const isPersonal = Boolean(r.userId && !r.locked)
    items.push({
      key: `rem:${r.id ?? r.pattern}:${r.kind}`,
      scope: isPersonal ? 'personal' : 'server',
      kind: r.kind,
      pattern: r.pattern,
      action: r.action,
      enabled: r.enabled !== false,
      editable: isPersonal,
      id: r.id,
      revision: r.revision
    })
  }
  for (const g of remoteGroups) {
    const isSharedEditable = Boolean(!g.locked && !g.userId && canEditGlobal)
    for (const e of g.entries) {
      if (e.kind !== 'domain' && e.kind !== 'suffix') continue
      items.push({
        key: `rgrp:${g.id ?? g.name}:${e.kind}:${e.pattern}`,
        scope: isSharedEditable ? 'shared-group' : 'server',
        kind: e.kind,
        pattern: e.pattern,
        action: g.action,
        enabled: g.enabled !== false && e.enabled !== false,
        editable: isSharedEditable,
        groupId: g.id,
        groupName: g.name,
        revision: g.revision
      })
    }
  }
  return items
}

function findSharedGroupForHost(groups: ServiceGroup[], host: string): ServiceGroup | undefined {
  return groups.find(g => !g.locked && !g.userId && (
    g.name.toLowerCase() === host ||
    g.entries.some(e => e.pattern === host && (e.kind === 'domain' || e.kind === 'suffix'))
  ))
}

const LOCAL_ONLY_COMMANDS = new Set(['set-preferred-scope', 'toggle-auto-capture', 'dismiss-update', 'check-update'])
const FAST_AGENT_COMMANDS = new Set(['set-routing-mode', 'set-site-route', 'rule', 'cycle-rule', 'toggle-rule', 'delete-rule', 'sync'])

async function handle(input: Incoming) {
  let state = await load()
  let agent: AgentStatus | null = null
  let resolvedControlPort = state.agentControlPort
  let agentOutdated = false
  if (state.mode === 'agent' && !LOCAL_ONLY_COMMANDS.has(input.command)) {
    const cached = FAST_AGENT_COMMANDS.has(input.command) ? runtimeSnapshot?.agent : null
    if (cached) {
      agent = cached
    } else {
      const probe = await probeAgentBridge(state.agentControlPort)
      agent = probe.agent
      resolvedControlPort = probe.controlPort
      agentOutdated = probe.outdated
    }
  }
  if (agent && resolvedControlPort !== state.agentControlPort) {
    state.agentControlPort = resolvedControlPort
    await save(state)
  }
  if (agent?.browserExtensionDir && agent.browserExtensionDir !== state.browserExtensionDir) {
    state.browserExtensionDir = agent.browserExtensionDir
    await save(state)
  }
  const missingAgentMessage = () => agentOutdated
    ? 'ПК-агент запущен, но его версия устарела — обновите HomeProxy на ПК'
    : 'Локальный ПК-агент не запущен'
  const installType = await getInstallType()
  let updateActionResult: { action: 'reloading' | 'download' | 'current' | 'reinstall-unpacked'; message: string; path?: string } | undefined

  if (input.command === 'check-update') {
    await checkExtensionUpdate(true)
  } else if (input.command === 'dismiss-update') {
    const cached = await readUpdateCache()
    const info = buildUpdateInfo(cached)
    if (info.latest) {
      state.dismissedUpdateVersion = info.latest
      await save(state)
    }
    syncActionBadge(info, state.dismissedUpdateVersion)
  } else if (input.command === 'apply-update') {
    const cached = await checkExtensionUpdate(false)
    updateActionResult = await applyExtensionUpdate(cached, state, resolvedControlPort, Boolean(agent), installType)
  } else if (input.command === 'connect') {
    const parsed = parseConnectLink(input.link ?? '')
    const candidate: BrowserState = {
      ...initial,
      mode: 'subscription',
      routingMode: state.routingMode,
      autoBaseRoute: state.autoBaseRoute,
      preferredScope: state.preferredScope,
      agentControlPort: state.agentControlPort,
      agentPort: state.agentPort,
      standaloneProxy: state.standaloneProxy,
      origin: parsed.origin,
      key: token(),
      local: state.local
    }
    const response = await api(candidate, 'connect', {
      method: 'POST',
      body: JSON.stringify({ token: parsed.token, deviceKey: candidate.key, transport: 'browser' })
    })
    if (!response.ok) throw new Error('Ссылка просрочена, уже использована или выдана для другого клиента')
    state = candidate
    await save(state)
    await syncSubscription(state)
    agent = null
  } else if (input.command === 'set-mode') {
    if (input.mode !== 'agent' && input.mode !== 'subscription' && input.mode !== 'standalone') {
      throw new Error('Неверный режим')
    }
    if (input.mode !== state.mode) {
      const previous = structuredClone(state)
      state.mode = input.mode
      state.error = ''
      if (state.mode === 'agent') {
        const probe = await probeAgentBridge(state.agentControlPort)
        agent = probe.agent
        resolvedControlPort = probe.controlPort
        agentOutdated = probe.outdated
        if (agent) state.agentControlPort = resolvedControlPort
      } else {
        agent = null
        agentOutdated = false
      }
      if (state.mode === 'subscription') {
        const ready = Boolean(state.key && state.revision && state.subscriptionProxies.length > 0)
        if (!ready) {
          state.enabled = false
          state.routingMode = 'off'
        }
      } else if (state.mode === 'standalone') {
        const ready = Boolean(state.standaloneProxy.host.trim() && state.standaloneProxy.port > 0)
        if (!ready) {
          state.enabled = false
          state.routingMode = 'off'
        }
      }
      await mutate(state, previous, agent)
    }
  } else if (input.command === 'set-preferred-scope') {
    const nextScope = input.preferredScope === 'server' ? 'server' : 'local'
    state.preferredScope = nextScope
    await save(state)
  } else if (input.command === 'set-routing-mode') {
    const nextRouting = input.routingMode ?? (state.mode === 'agent' ? (agent?.routingMode ?? 'off') : state.routingMode)
    if (!['off', 'auto', 'all'].includes(nextRouting)) throw new Error('Неверный режим маршрутизации')
    const nextBase = input.autoBaseRoute ?? (state.mode === 'agent' ? (agent?.autoBaseRoute ?? 'direct') : state.autoBaseRoute)
    if (nextBase !== 'auto' && nextBase !== 'direct' && nextBase !== 'proxy') throw new Error('Неверный базовый маршрут')

    if (state.mode === 'agent') {
      if (!agent) throw new Error(missingAgentMessage())
      if (nextRouting !== agent.routingMode || nextBase !== agent.autoBaseRoute) {
        agent = await callAgentBridge(resolvedControlPort, 'quick-mode', { mode: nextRouting, baseRoute: nextBase })
        await apply(state, agent)
      }
    } else {
      const enabling = nextRouting !== 'off'
      if (enabling) {
        if (state.mode === 'subscription') {
          if (!(state.key && state.revision)) throw new Error('Сначала подключите подписку по ссылке')
          if (!state.subscriptionProxies.length) throw new Error('В подписке не назначен прокси для работы без агента')
        }
        if (state.mode === 'standalone') {
          validStandalone(state.standaloneProxy)
        }
      }
      const previous = structuredClone(state)
      state.routingMode = nextRouting
      state.autoBaseRoute = nextBase
      state.enabled = enabling
      if (state.mode === 'standalone') {
        state.standaloneProxy.defaultDirect = nextBase !== 'proxy'
      }
      await mutate(state, previous)
    }
  } else if (input.command === 'set-agent-port') {
    const controlPort = Number(input.agentControlPort ?? input.agentPort)
    if (!Number.isInteger(controlPort) || controlPort < 1024 || controlPort > 65531) {
      throw new Error('Порт контроллера агента должен быть от 1024 до 65531')
    }
    const previous = structuredClone(state)
    state.agentControlPort = controlPort
    if (state.mode === 'agent') {
      const probe = await probeAgentBridge(controlPort)
      agent = probe.agent
      resolvedControlPort = probe.controlPort
      agentOutdated = probe.outdated
      if (agent) state.agentControlPort = resolvedControlPort
    } else {
      agent = null
      agentOutdated = false
    }
    await mutate(state, previous, agent)
  } else if (input.command === 'save-standalone') {
    const p = input.standaloneProxy
    if (!p) throw new Error('Укажите настройки прокси')
    const nextProxy: StandaloneProxy = {
      scheme: (p.scheme ?? 'https') as StandaloneScheme,
      host: String(p.host ?? '').trim(),
      port: Number(p.port ?? 0),
      username: String(p.username ?? '').trim(),
      password: p.password ? String(p.password) : (p.keepPassword ? state.standaloneProxy.password : ''),
      defaultDirect: p.defaultDirect !== undefined ? Boolean(p.defaultDirect) : state.autoBaseRoute === 'direct'
    }
    validStandalone(nextProxy)
    const previous = structuredClone(state)
    state.standaloneProxy = nextProxy
    state.autoBaseRoute = nextProxy.defaultDirect ? 'direct' : 'proxy'
    state.error = ''
    await mutate(state, previous)
  } else if (input.command === 'sync') {
    if (state.mode === 'agent') {
      if (!agent) throw new Error(missingAgentMessage())
      agent = await callAgentBridge(resolvedControlPort, 'sync')
      await apply(state, agent)
    } else if (state.mode === 'subscription' && state.key) {
      await syncSubscription(state)
    }
  } else if (input.command === 'forget') {
    const previous = structuredClone(state)
    state = {
      ...initial,
      mode: state.mode,
      routingMode: state.mode === 'subscription' ? 'off' : state.routingMode,
      autoBaseRoute: state.autoBaseRoute,
      preferredScope: state.preferredScope,
      agentControlPort: state.agentControlPort,
      agentPort: state.agentPort,
      standaloneProxy: state.standaloneProxy,
      local: state.local
    }
    await mutate(state, previous, agent)
  } else if (input.command === 'set-site-route') {
    const host = (input.host ?? '').toLowerCase().replace(/\.$/, '')
    if (!validDomain(host)) throw new Error('Некорректный домен')
    const routeChoice = input.siteRoute
    if (!routeChoice || !['auto', 'proxy', 'direct', 'block'].includes(routeChoice)) {
      throw new Error('Неверный маршрут сайта')
    }
    const mappedAction: Action = routeChoice === 'proxy' ? 'PROXY'
      : routeChoice === 'direct' ? 'LOCAL_DIRECT'
        : routeChoice === 'block' ? 'BLOCK'
          : 'INHERIT'
    const scope: RuleScope = state.mode === 'standalone'
      ? 'local'
      : (input.ruleScope ?? state.preferredScope)
    state.preferredScope = scope

    if (mappedAction === 'LOCAL_DIRECT' || mappedAction === 'BLOCK' || mappedAction === 'INHERIT') {
      if (state.autoProxied.includes(host)) {
        state.autoProxied = state.autoProxied.filter(d => d !== host)
      }
      if (mappedAction === 'INHERIT' && state.autoCaptureSites[host]) {
        delete state.autoCaptureSites[host]
      }
    }

    if (state.mode === 'agent') {
      if (!agent) throw new Error(missingAgentMessage())
      for (const grp of [...(agent.localGroups ?? [])]) {
        const isAutoProxy = grp.name.toLowerCase() === AUTO_PROXY_GROUP_NAME.toLowerCase()
        const shouldClean = scope === 'local'
          ? (mappedAction === 'INHERIT' || grp.action !== mappedAction)
          : (isAutoProxy && mappedAction !== 'PROXY')
        if (!shouldClean || !grp.id || !grp.entries.some(e => e.pattern === host)) continue
        const remaining = grp.entries.filter(e => e.pattern !== host)
        agent = remaining.length
          ? await callAgentBridge(resolvedControlPort, 'save-local-group', { ...grp, entries: remaining })
          : await callAgentBridge(resolvedControlPort, 'delete-local-group', { id: grp.id })
      }
      if (scope === 'server') {
        if (!agent.linked) throw new Error('Локальный агент не подключён к серверу')
        if (agent.canEditGlobal) {
          const existing = findSharedGroupForHost(agent.remoteGroups ?? [], host)
          if (mappedAction === 'INHERIT') {
            if (existing?.id) {
              const remaining = existing.entries.filter(e => e.pattern !== host)
              agent = remaining.length
                ? await callAgentBridge(resolvedControlPort, 'save-shared-group', { ...existing, entries: remaining })
                : await callAgentBridge(resolvedControlPort, 'delete-shared-group', { id: existing.id })
            }
          } else {
            const payload: ServiceGroup = existing
              ? {
                  ...existing,
                  action: mappedAction,
                  enabled: true,
                  entries: existing.entries.some(e => e.pattern === host)
                    ? existing.entries.map(e => e.pattern === host ? { ...e, enabled: true } : e)
                    : [...existing.entries, { kind: 'suffix', pattern: host, enabled: true }]
                }
              : {
                  name: host,
                  action: mappedAction,
                  enabled: true,
                  entries: [{ kind: 'suffix', pattern: host, enabled: true }]
                }
            agent = await callAgentBridge(resolvedControlPort, 'save-shared-group', payload)
          }
        } else {
          if (mappedAction === 'INHERIT') {
            const existing = (agent.remoteRules ?? []).find(r => r.userId && !r.locked && r.pattern === host)
            if (existing?.id) {
              agent = await callAgentBridge(resolvedControlPort, 'delete-personal-rule', { id: existing.id })
            }
          } else {
            const rev = (agent.remoteRules ?? []).find(r => r.userId && r.pattern === host && r.kind === 'suffix')?.revision ?? 0
            agent = await callAgentBridge(resolvedControlPort, 'personal-rule', {
              kind: 'suffix',
              pattern: host,
              action: mappedAction,
              enabled: true,
              revision: rev
            })
          }
        }
      } else {
        if (mappedAction === 'INHERIT') {
          const matching = (agent.rules ?? []).filter(r => r.pattern === host && (r.kind === 'domain' || r.kind === 'suffix'))
          for (const item of matching) {
            agent = await callAgentBridge(resolvedControlPort, 'local-rule', {
              kind: item.kind,
              pattern: host,
              action: 'INHERIT',
              enabled: true
            })
          }
        } else {
          const exactDomain = (agent.rules ?? []).find(r => r.kind === 'domain' && r.pattern === host)
          if (exactDomain) {
            agent = await callAgentBridge(resolvedControlPort, 'local-rule', {
              kind: 'domain',
              pattern: host,
              action: 'INHERIT',
              enabled: true
            })
          }
          agent = await callAgentBridge(resolvedControlPort, 'local-rule', {
            kind: 'suffix',
            pattern: host,
            action: mappedAction,
            enabled: true
          })
        }
      }
      await save(state)
      await apply(state, agent)
    } else if (state.mode === 'subscription' && scope === 'server') {
      if (!state.key) throw new Error('Сначала подключите подписку в настройках')
      if (state.canEditGlobal) {
        const existing = findSharedGroupForHost(state.groups, host)
        if (mappedAction === 'INHERIT') {
          if (existing?.id) {
            const remaining = existing.entries.filter(e => e.pattern !== host)
            if (remaining.length) {
              const res = await api(state, 'shared-groups', {
                method: 'PUT',
                body: JSON.stringify({ ...existing, entries: remaining })
              })
              if (!res.ok) throw new Error('Не удалось обновить общий ресурс на сервере')
            } else {
              const res = await api(state, `shared-groups/${encodeURIComponent(existing.id)}`, { method: 'DELETE' })
              if (!res.ok && res.status !== 404) throw new Error('Не удалось удалить общий ресурс на сервере')
            }
          }
        } else {
          const payload: ServiceGroup = existing
            ? {
                ...existing,
                action: mappedAction,
                enabled: true,
                entries: existing.entries.some(e => e.pattern === host)
                  ? existing.entries.map(e => e.pattern === host ? { ...e, enabled: true } : e)
                  : [...existing.entries, { kind: 'suffix', pattern: host, enabled: true }]
              }
            : {
                name: host,
                action: mappedAction,
                enabled: true,
                entries: [{ kind: 'suffix', pattern: host, enabled: true }]
              }
          const res = await api(state, 'shared-groups', { method: 'PUT', body: JSON.stringify(payload) })
          if (!res.ok) throw new Error('Сервер отклонил сохранение общего ресурса')
        }
      } else {
        if (mappedAction === 'INHERIT') {
          const existing = state.remote.find(r => r.userId && !r.locked && r.pattern === host)
          if (existing?.id) {
            const res = await api(state, `personal-rules/${encodeURIComponent(existing.id)}`, { method: 'DELETE' })
            if (!res.ok && res.status !== 404) throw new Error('Сервер не принял удаление правила')
          }
        } else {
          const rev = state.remote.find(r => r.userId && r.pattern === host && r.kind === 'suffix')?.revision ?? 0
          state.pending = state.pending.filter(r => r.pattern !== host || r.kind !== 'suffix')
          state.pending.push({ kind: 'suffix', pattern: host, action: mappedAction, enabled: true, revision: rev })
        }
      }
      await save(state)
      await syncSubscription(state)
    } else {
      const previous = structuredClone(state)
      state.local = state.local.filter(r => r.pattern !== host)
      if (mappedAction !== 'INHERIT') {
        state.local.push({ kind: 'suffix', pattern: host, action: mappedAction, enabled: true })
      }
      await mutate(state, previous)
    }
  } else if (input.command === 'rule') {
    const { action, domains, includeSubdomains } = input
    if (!action || !actions.has(action) || !domains?.length || domains.length > 60 || domains.some(d => !validDomain(d))) {
      throw new Error('Укажите корректные домены и маршрут')
    }
    const scope: RuleScope = state.mode === 'standalone'
      ? 'local'
      : (input.ruleScope ?? (input.scope === 'PERSONAL' ? 'server' : state.preferredScope))
    state.preferredScope = scope
    const kind = includeSubdomains ? 'suffix' : 'domain'

    if (state.mode === 'agent') {
      if (!agent) throw new Error(missingAgentMessage())
      const groupName = domains[0]
      const entries = domains.map(pattern => ({ kind, pattern, enabled: true }))
      if (scope === 'server') {
        if (!agent.linked) throw new Error('Локальный агент не подключён к серверу')
        if (agent.canEditGlobal) {
          const existing = (agent.remoteGroups ?? []).find(g => !g.locked && !g.userId && g.name.toLowerCase() === groupName.toLowerCase())
          const mergedEntries = existing
            ? [
                ...existing.entries,
                ...entries.filter(ne => !existing.entries.some(e => e.kind === ne.kind && e.pattern === ne.pattern))
              ].slice(0, 150)
            : entries
          agent = await callAgentBridge(resolvedControlPort, 'save-shared-group', {
            ...(existing ?? {}),
            name: groupName,
            action,
            enabled: true,
            entries: mergedEntries
          })
        } else {
          for (const pattern of domains) {
            const rev = (agent.remoteRules ?? []).find(r => r.userId && r.pattern === pattern && r.kind === kind)?.revision ?? 0
            agent = await callAgentBridge(resolvedControlPort, 'personal-rule', {
              kind,
              pattern,
              action,
              enabled: true,
              revision: rev
            })
          }
        }
      } else {
        const existing = (agent.localGroups ?? []).find(g => g.name.toLowerCase() === groupName.toLowerCase())
        const mergedEntries = existing
          ? [
              ...existing.entries,
              ...entries.filter(ne => !existing.entries.some(e => e.kind === ne.kind && e.pattern === ne.pattern))
            ].slice(0, 150)
          : entries
        agent = await callAgentBridge(resolvedControlPort, 'save-local-group', {
          ...(existing ?? {}),
          name: groupName,
          action,
          enabled: true,
          entries: mergedEntries
        })
      }
      if (input.autoCapture && action !== 'INHERIT') {
        state.autoCaptureSites[groupName] = {
          action,
          scope,
          groupName,
          includeSubdomains: Boolean(includeSubdomains)
        }
      }
      await save(state)
      await apply(state, agent)
    } else if (state.mode === 'subscription' && scope === 'server') {
      if (!state.key) throw new Error('Сначала подключите подписку в настройках')
      if (state.canEditGlobal) {
        const existing = state.groups.find(g => !g.locked && !g.userId && g.name.toLowerCase() === domains[0].toLowerCase())
        const newEntries = domains.map(pattern => ({ kind, pattern, enabled: true }))
        const mergedEntries = existing
          ? [
              ...existing.entries,
              ...newEntries.filter(ne => !existing.entries.some(e => e.kind === ne.kind && e.pattern === ne.pattern))
            ].slice(0, 150)
          : newEntries
        const res = await api(state, 'shared-groups', {
          method: 'PUT',
          body: JSON.stringify({
            ...(existing ?? {}),
            name: domains[0],
            action,
            enabled: true,
            entries: mergedEntries
          })
        })
        if (!res.ok) throw new Error('Сервер отклонил сохранение общего ресурса')
      } else {
        for (const pattern of domains) {
          const rev = state.remote.find(r => r.userId && r.pattern === pattern && r.kind === kind)?.revision ?? 0
          state.pending = state.pending.filter(r => r.pattern !== pattern || r.kind !== kind)
          state.pending.push({ kind, pattern, action, enabled: true, revision: rev })
        }
        if (state.pending.length > 100) throw new Error('Достигнут предел очереди отправки')
      }
      if (input.autoCapture && action !== 'INHERIT') {
        state.autoCaptureSites[domains[0]] = {
          action,
          scope,
          groupName: domains[0],
          includeSubdomains: Boolean(includeSubdomains)
        }
      }
      await save(state)
      await syncSubscription(state)
    } else {
      const previous = structuredClone(state)
      for (const pattern of domains) {
        const rule: Rule = { kind, pattern, action, enabled: true }
        state.local = state.local.filter(r => r.pattern !== pattern || r.kind !== kind)
        if (action !== 'INHERIT') state.local.push(rule)
      }
      if (state.local.length > 300) throw new Error('Достигнут предел локальных правил')
      if (input.autoCapture && action !== 'INHERIT') {
        state.autoCaptureSites[domains[0]] = {
          action,
          scope: 'local',
          groupName: domains[0],
          includeSubdomains: Boolean(includeSubdomains)
        }
      }
      await mutate(state, previous)
    }
  } else if (input.command === 'toggle-auto-capture') {
    const host = (input.host ?? '').toLowerCase().replace(/\.$/, '')
    if (host && state.autoCaptureSites[host]) {
      delete state.autoCaptureSites[host]
      await save(state)
    }
  } else if (input.command === 'cycle-rule' || input.command === 'toggle-rule' || input.command === 'delete-rule') {
    const order: Action[] = ['PROXY', 'LOCAL_DIRECT', 'BLOCK']
    const nextAction = (curr: Action) => order[(order.indexOf(curr) + 1) % order.length]
    const op = input.command

    if (state.mode === 'agent') {
      if (!agent) throw new Error(missingAgentMessage())
      if (input.itemScope === 'local') {
        const found = (agent.rules ?? []).find(r => r.kind === input.kind && r.pattern === input.pattern)
        if (found) {
          const next = op === 'delete-rule'
            ? { ...found, action: 'INHERIT' as Action }
            : op === 'toggle-rule'
              ? { ...found, enabled: found.enabled === false }
              : { ...found, action: nextAction(found.action) }
          agent = await callAgentBridge(resolvedControlPort, 'local-rule', next)
        }
      } else if (input.itemScope === 'local-group') {
        const grp = (agent.localGroups ?? []).find(g => (g.id ?? g.name) === input.groupId || g.name === input.groupId)
        if (grp) {
          if (op === 'delete-rule') {
            const remaining = grp.entries.filter(e => !(e.kind === input.kind && e.pattern === input.pattern))
            agent = remaining.length
              ? await callAgentBridge(resolvedControlPort, 'save-local-group', { ...grp, entries: remaining })
              : await callAgentBridge(resolvedControlPort, 'delete-local-group', { id: grp.id })
          } else if (op === 'toggle-rule') {
            agent = await callAgentBridge(resolvedControlPort, 'save-local-group', { ...grp, enabled: grp.enabled === false })
          } else {
            agent = await callAgentBridge(resolvedControlPort, 'save-local-group', { ...grp, action: nextAction(grp.action) })
          }
        }
      } else if (input.itemScope === 'personal') {
        const found = (agent.remoteRules ?? []).find(r => r.id === input.id)
        if (found) {
          if (op === 'delete-rule' && found.id) {
            agent = await callAgentBridge(resolvedControlPort, 'delete-personal-rule', { id: found.id })
          } else {
            const next = op === 'toggle-rule'
              ? { ...found, enabled: found.enabled === false }
              : { ...found, action: nextAction(found.action) }
            agent = await callAgentBridge(resolvedControlPort, 'personal-rule', next)
          }
        }
      } else if (input.itemScope === 'shared-group') {
        const grp = (agent.remoteGroups ?? []).find(g => (g.id ?? g.name) === input.groupId || g.name === input.groupId)
        if (grp) {
          if (op === 'delete-rule') {
            const remaining = grp.entries.filter(e => !(e.kind === input.kind && e.pattern === input.pattern))
            agent = remaining.length
              ? await callAgentBridge(resolvedControlPort, 'save-shared-group', { ...grp, entries: remaining })
              : await callAgentBridge(resolvedControlPort, 'delete-shared-group', { id: grp.id })
          } else if (op === 'toggle-rule') {
            agent = await callAgentBridge(resolvedControlPort, 'save-shared-group', { ...grp, enabled: grp.enabled === false })
          } else {
            agent = await callAgentBridge(resolvedControlPort, 'save-shared-group', { ...grp, action: nextAction(grp.action) })
          }
        }
      }
      await apply(state, agent)
    } else if (state.mode === 'subscription' && input.itemScope === 'shared-group' && state.canEditGlobal) {
      const grp = state.groups.find(g => (g.id ?? g.name) === input.groupId || g.name === input.groupId)
      if (grp) {
        if (op === 'delete-rule') {
          const remaining = grp.entries.filter(e => !(e.kind === input.kind && e.pattern === input.pattern))
          if (remaining.length) {
            await api(state, 'shared-groups', { method: 'PUT', body: JSON.stringify({ ...grp, entries: remaining }) })
          } else if (grp.id) {
            await api(state, `shared-groups/${encodeURIComponent(grp.id)}`, { method: 'DELETE' })
          }
        } else if (op === 'toggle-rule') {
          await api(state, 'shared-groups', { method: 'PUT', body: JSON.stringify({ ...grp, enabled: grp.enabled === false }) })
        } else {
          await api(state, 'shared-groups', { method: 'PUT', body: JSON.stringify({ ...grp, action: nextAction(grp.action) }) })
        }
        await syncSubscription(state)
      }
    } else if (state.mode === 'subscription' && input.itemScope === 'personal') {
      const found = state.remote.find(r => r.id === input.id)
      if (found) {
        if (op === 'delete-rule' && found.id) {
          await api(state, `personal-rules/${encodeURIComponent(found.id)}`, { method: 'DELETE' })
        } else {
          const next = op === 'toggle-rule'
            ? { ...found, enabled: found.enabled === false }
            : { ...found, action: nextAction(found.action) }
          state.pending = state.pending.filter(r => r.pattern !== next.pattern || r.kind !== next.kind)
          state.pending.push(next)
          await save(state)
        }
        await syncSubscription(state)
      }
    } else {
      const previous = structuredClone(state)
      if (op === 'delete-rule') {
        state.local = state.local.filter(r => !(r.kind === input.kind && r.pattern === input.pattern))
      } else {
        const rule = state.local.find(r => r.kind === input.kind && r.pattern === input.pattern)
        if (rule) {
          if (op === 'toggle-rule') rule.enabled = rule.enabled === false
          else rule.action = nextAction(rule.action)
        }
      }
      await mutate(state, previous)
    }
  } else if (input.command === 'status') {
    if (state.mode === 'agent') {
      await apply(state, agent)
      if (agent?.enabled) {
        stopStartupReconnect()
      } else if (!agent || Date.now() - swStartedAt < 35_000) {
        scheduleStartupReconnect()
      } else {
        stopStartupReconnect()
      }
    } else {
      await apply(state, null)
      if (state.enabled && (state.mode === 'standalone' || (state.key && state.subscriptionProxies.length))) {
        const settings = await chrome.proxy.settings.get({ incognito: false })
        if (settings.levelOfControl !== 'controlled_by_this_extension') {
          state.error = 'Прокси контролируется другим расширением или политикой браузера'
        }
      }
    }
  }

  const reqHost = (input.host ?? '').toLowerCase().replace(/\.$/, '')
  const effectivePolicy = orderedForState(state, agent)
  const current = effectivePolicy.find(rule => matchesRule(rule, reqHost))
  const cachedUpdate = await readUpdateCache()
  const update = buildUpdateInfo(cachedUpdate)
  syncActionBadge(update, state.dismissedUpdateVersion)
  persistSnapshot(state, agent)

  const routingMode = state.mode === 'agent' ? (agent?.routingMode ?? 'off') : state.routingMode
  const autoBaseRoute = state.mode === 'agent' ? (agent?.autoBaseRoute ?? 'direct') : state.autoBaseRoute
  const enabled = state.mode === 'agent' ? Boolean(agent?.enabled && routingMode !== 'off') : state.enabled
  const online = state.mode === 'agent' ? Boolean(agent?.online) : state.online
  const linked = state.mode === 'agent' ? Boolean(agent?.linked) : Boolean(state.key)
  const canEditGlobal = state.mode === 'agent' ? Boolean(agent?.canEditGlobal) : state.canEditGlobal
  const revision = state.mode === 'agent' ? Number(agent?.revision ?? 0) : state.revision
  const pending = state.mode === 'agent' ? (agent?.pending?.length ?? 0) : state.pending.length
  const error = state.mode === 'agent' ? (agent?.error ?? '') : state.error
  const autoProxyGroup = (agent?.localGroups ?? []).find(g => g.name.toLowerCase() === AUTO_PROXY_GROUP_NAME.toLowerCase())
  const siteAutoProxied = Boolean(
    reqHost && (
      (state.mode === 'agent'
        ? autoProxyGroup?.entries.some(e => e.enabled !== false && (reqHost === e.pattern || reqHost.endsWith('.' + e.pattern)))
        : state.autoProxied.some(d => reqHost === d || reqHost.endsWith('.' + d)))
    )
  )

  return {
    mode: state.mode,
    routingMode,
    autoBaseRoute,
    preferredScope: state.preferredScope,
    agentConnected: Boolean(agent),
    agentOutdated: !agent && agentOutdated,
    agentControlPort: state.agentControlPort,
    agentPort: agent?.proxyPort ?? state.agentPort,
    agentTun: Boolean(agent?.tun),
    installType,
    crxInstallWarning: installType === 'normal' || installType === 'sideload',
    browserExtensionDir: agent?.browserExtensionDir || state.browserExtensionDir,
    dismissedUpdateVersion: state.dismissedUpdateVersion,
    autoCaptureActive: Boolean(reqHost && state.autoCaptureSites[reqHost]),
    siteAutoProxied,
    standaloneProxy: {
      scheme: state.standaloneProxy.scheme,
      host: state.standaloneProxy.host,
      port: state.standaloneProxy.port,
      username: state.standaloneProxy.username,
      hasPassword: Boolean(state.standaloneProxy.password),
      defaultDirect: state.standaloneProxy.defaultDirect
    },
    subscriptionProxy: state.subscriptionProxies[0]
      ? {
          name: state.subscriptionProxies[0].name,
          host: state.subscriptionProxies[0].host,
          port: state.subscriptionProxies[0].port,
          tls: state.subscriptionProxies[0].tls
        }
      : null,
    linked,
    canEditGlobal,
    enabled,
    online,
    revision,
    pending,
    error,
    rule: current,
    siteRoute: resolveSiteRoute(current),
    siteRuleSource: resolveRuleSource(current),
    managedRules: collectManagedRules(state, agent),
    resources: [...(observed.get(input.tabId ?? -1)?.values() ?? [])],
    update,
    updateActionResult
  }
}

function serialize(work: () => Promise<unknown>) {
  const running = queue.then(work)
  queue = running.then(() => {}, () => {})
  return running
}

chrome.runtime.onMessage.addListener((input: Incoming, sender, respond) => {
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL('popup.html'))) return false
  void (async () => {
    try {
      const value = await serialize(() => handle(input))
      respond({ value })
    } catch (e) {
      respond({ error: e instanceof Error ? e.message : 'Ошибка расширения' })
    }
  })()
  return true
})

chrome.runtime.onInstalled.addListener(() => {
  void storage.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' })
  void chrome.alarms.create('sync', { periodInMinutes: 1 })
  void serialize(() => handle({ command: 'status' }))
  void checkExtensionUpdate(false)
})

chrome.runtime.onStartup.addListener(() => {
  reconnectAttemptIndex = 0
  void chrome.alarms.create('sync', { periodInMinutes: 1 })
  void serialize(() => handle({ command: 'status' }))
  void checkExtensionUpdate(false)
})

chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === 'sync') {
    void serialize(async () => {
      const state = await load()
      if (state.mode === 'agent') {
        await handle({ command: 'status' })
      } else if (state.mode === 'subscription' && state.key) {
        await handle({ command: 'sync' })
      }
    })
    void checkExtensionUpdate(false)
  }
})

const SECOND_LEVEL_TLDS = new Set(['co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'org.au', 'com.ru', 'org.ru', 'net.ru', 'pp.ru', 'com.br', 'co.jp', 'co.kr'])

function isIpOrLocalHost(host: string): boolean {
  if (!host || host === 'localhost' || host.endsWith('.local')) return true
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) return true
  return !validDomain(host)
}

function originHostFromSnapshot(snap: { state: BrowserState; agent: AgentStatus | null }): string {
  try {
    if (snap.state.mode === 'agent' && snap.agent?.serverUrl) {
      return new URL(snap.agent.serverUrl).hostname.toLowerCase()
    }
    if (snap.state.mode === 'subscription' && snap.state.origin) {
      return new URL(snap.state.origin).hostname.toLowerCase()
    }
  } catch { /* ignore */ }
  return ''
}

function normalizeSubresourcePattern(rawHost: string, mainHost: string): string | null {
  const host = rawHost.toLowerCase().replace(/\.$/, '')
  if (isIpOrLocalHost(host)) return null
  if (BROWSER_SYSTEM_HOSTS.has(host)) return null
  if (host === mainHost || host.endsWith('.' + mainHost)) return null
  for (const multi of MULTI_TENANT_SUFFIXES) {
    if (host === multi || host.endsWith('.' + multi)) return host
  }
  const parts = host.split('.')
  if (parts.length <= 2) return host
  const tail2 = parts.slice(-2).join('.')
  if (SECOND_LEVEL_TLDS.has(tail2) && parts.length >= 3) {
    return parts.slice(-3).join('.')
  }
  return tail2
}

function isAutoBypassActive(snap: { state: BrowserState; agent: AgentStatus | null } | null): boolean {
  if (!snap) return false
  if (snap.state.mode === 'agent') {
    return Boolean(snap.agent?.enabled && snap.agent.routingMode === 'auto' && snap.agent.autoBaseRoute === 'auto')
  }
  return Boolean(snap.state.enabled && snap.state.routingMode === 'auto' && snap.state.autoBaseRoute === 'auto')
}

function isCoveredByAutoProxy(snap: { state: BrowserState; agent: AgentStatus | null }, domain: string): boolean {
  if (snap.state.mode === 'agent') {
    const grp = (snap.agent?.localGroups ?? []).find(g => g.name.toLowerCase() === AUTO_PROXY_GROUP_NAME.toLowerCase())
    return Boolean(grp?.entries.some(e => e.enabled !== false && (domain === e.pattern || domain.endsWith('.' + e.pattern))))
  }
  return snap.state.autoProxied.some(d => domain === d || domain.endsWith('.' + d))
}

function scheduleAutoCapture(mainDomain: string, pattern: string) {
  let set = pendingAutoCapture.get(mainDomain)
  if (!set) {
    set = new Set()
    pendingAutoCapture.set(mainDomain, set)
  }
  set.add(pattern)
  if (!autoCaptureFlushTimer) {
    autoCaptureFlushTimer = setTimeout(() => {
      autoCaptureFlushTimer = null
      void serialize(flushAutoCapture)
    }, 1200)
  }
}

async function flushAutoCapture() {
  if (!pendingAutoCapture.size) return
  const batch = new Map(pendingAutoCapture)
  pendingAutoCapture.clear()

  const state = await load()
  let agent = state.mode === 'agent' ? (await probeAgentBridge(state.agentControlPort)).agent : null
  let dirty = false

  for (const [mainDomain, patterns] of batch) {
    const cfg = state.autoCaptureSites[mainDomain]
    if (!cfg || !patterns.size) continue
    const list = [...patterns]
    const kind: 'domain' | 'suffix' = cfg.includeSubdomains ? 'suffix' : 'domain'

    if (state.mode === 'agent') {
      if (!agent) continue
      const port = state.agentControlPort
      if (cfg.scope === 'server' && agent.linked) {
        if (agent.canEditGlobal) {
          const existing = (agent.remoteGroups ?? []).find(g => !g.locked && !g.userId && g.name.toLowerCase() === cfg.groupName.toLowerCase())
          const prevEntries = existing?.entries ?? []
          const added = list.filter(p => !prevEntries.some(e => e.kind === kind && e.pattern === p))
          if (added.length) {
            agent = await callAgentBridge(port, 'save-shared-group', {
              ...(existing ?? {}),
              name: cfg.groupName,
              action: cfg.action,
              enabled: true,
              entries: [...prevEntries, ...added.map(p => ({ kind, pattern: p, enabled: true }))].slice(0, 150)
            })
            dirty = true
          }
        } else {
          for (const p of list) {
            const exists = (agent.remoteRules ?? []).some(r => r.userId && r.kind === kind && r.pattern === p && r.action === cfg.action)
            if (!exists) {
              const rev = (agent.remoteRules ?? []).find(r => r.userId && r.pattern === p && r.kind === kind)?.revision ?? 0
              agent = await callAgentBridge(port, 'personal-rule', { kind, pattern: p, action: cfg.action, enabled: true, revision: rev })
              dirty = true
            }
          }
        }
      } else {
        const existing = (agent.localGroups ?? []).find(g => g.name.toLowerCase() === cfg.groupName.toLowerCase())
        const prevEntries = existing?.entries ?? []
        const added = list.filter(p => !prevEntries.some(e => e.kind === kind && e.pattern === p))
        if (added.length) {
          agent = await callAgentBridge(port, 'save-local-group', {
            ...(existing ?? {}),
            name: cfg.groupName,
            action: cfg.action,
            enabled: true,
            entries: [...prevEntries, ...added.map(p => ({ kind, pattern: p, enabled: true }))].slice(0, 150)
          })
          dirty = true
        }
      }
    } else if (state.mode === 'subscription' && cfg.scope === 'server' && state.key) {
      if (state.canEditGlobal) {
        const existing = state.groups.find(g => !g.locked && !g.userId && g.name.toLowerCase() === cfg.groupName.toLowerCase())
        const prevEntries = existing?.entries ?? []
        const added = list.filter(p => !prevEntries.some(e => e.kind === kind && e.pattern === p))
        if (added.length) {
          const res = await api(state, 'shared-groups', {
            method: 'PUT',
            body: JSON.stringify({
              ...(existing ?? {}),
              name: cfg.groupName,
              action: cfg.action,
              enabled: true,
              entries: [...prevEntries, ...added.map(p => ({ kind, pattern: p, enabled: true }))].slice(0, 150)
            })
          })
          if (res.ok) dirty = true
        }
      } else {
        for (const p of list) {
          if (!state.remote.some(r => r.userId && r.kind === kind && r.pattern === p && r.action === cfg.action)) {
            const rev = state.remote.find(r => r.userId && r.pattern === p && r.kind === kind)?.revision ?? 0
            state.pending = state.pending.filter(r => r.pattern !== p || r.kind !== kind)
            state.pending.push({ kind, pattern: p, action: cfg.action, enabled: true, revision: rev })
            dirty = true
          }
        }
      }
    } else {
      for (const p of list) {
        if (!state.local.some(r => r.kind === kind && r.pattern === p) && state.local.length < 300) {
          state.local.push({ kind, pattern: p, action: cfg.action, enabled: true })
          dirty = true
        }
      }
    }
  }

  if (dirty) {
    await save(state)
    if (state.mode === 'subscription' && state.key) {
      await syncSubscription(state)
    } else {
      await apply(state, agent)
    }
  }
}

function scheduleAutoProxyFallback(domain: string, tabId: number, isMainFrame: boolean) {
  const prev = pendingAutoProxy.get(domain)
  pendingAutoProxy.set(domain, {
    tabId: tabId >= 0 ? tabId : (prev?.tabId ?? -1),
    isMainFrame: Boolean(prev?.isMainFrame || isMainFrame)
  })
  if (!autoProxyFlushTimer) {
    autoProxyFlushTimer = setTimeout(() => {
      autoProxyFlushTimer = null
      void serialize(flushAutoProxy)
    }, 250)
  }
}

async function flushAutoProxy() {
  if (!pendingAutoProxy.size) return
  const entries = new Map(pendingAutoProxy)
  pendingAutoProxy.clear()
  const domains = [...entries.keys()].filter(d => validDomain(d))
  if (!domains.length) return

  const state = await load()
  let agent: AgentStatus | null = null
  if (state.mode === 'agent') {
    const probe = await probeAgentBridge(state.agentControlPort)
    agent = probe.agent
    if (!agent || !agent.enabled || agent.routingMode !== 'auto' || agent.autoBaseRoute !== 'auto') return
    agent = await callAgentBridge(probe.controlPort, 'auto-proxy-domains', { domains })
    await apply(state, agent)
  } else {
    if (!state.enabled || state.routingMode !== 'auto' || state.autoBaseRoute !== 'auto') return
    let changed = false
    for (const d of domains) {
      if (!state.autoProxied.includes(d)) {
        state.autoProxied.push(d)
        changed = true
      }
    }
    if (state.autoProxied.length > 200) {
      state.autoProxied = state.autoProxied.slice(-200)
    }
    if (changed) {
      await save(state)
      await apply(state, null)
    }
  }

  const now = Date.now()
  for (const [domain, info] of entries) {
    if (!info.isMainFrame || info.tabId < 0) continue
    const cdKey = `${info.tabId}:${domain}`
    if (now - (autoReloadCooldown.get(cdKey) ?? 0) < 60_000) continue
    try {
      const tab = await chrome.tabs.get(info.tabId)
      if (!tab?.url) continue
      const tabHost = new URL(tab.url).hostname.toLowerCase().replace(/\.$/, '')
      if (tabHost === domain || tabHost.endsWith('.' + domain)) {
        autoReloadCooldown.set(cdKey, now)
        if (autoReloadCooldown.size > 100) {
          autoReloadCooldown.delete(autoReloadCooldown.keys().next().value!)
        }
        await chrome.tabs.reload(info.tabId)
      }
    } catch { /* tab may be closed */ }
  }
}

function clearStallTimer(requestId: string) {
  const timer = stallTimers.get(requestId)
  if (timer) {
    clearTimeout(timer)
    stallTimers.delete(requestId)
  }
}

function observe(info: { tabId: number; url: string; type: string; initiator?: string }, failed: boolean) {
  if (info.tabId < 0) return
  let domain = ''
  try {
    domain = new URL(info.url).hostname.toLowerCase().replace(/\.$/, '')
  } catch {
    return
  }
  if (!domain) return
  let forTab = observed.get(info.tabId)
  if (!forTab || (info.type === 'main_frame' && !failed)) {
    if (observed.size >= 64) observed.delete(observed.keys().next().value!)
    forTab = new Map()
    observed.set(info.tabId, forTab)
  }
  const entry = forTab.get(domain)
  if (entry) {
    entry.failed ||= failed
    if (!entry.types.includes(info.type)) entry.types.push(info.type)
  } else if (forTab.size < 80) {
    forTab.set(domain, { domain, failed, types: [info.type] })
  }

  if (info.type === 'main_frame' && !failed) {
    tabMainDomain.set(info.tabId, domain)
    return
  }

  if (!tabMainDomain.has(info.tabId) && info.initiator && (info.initiator.startsWith('http://') || info.initiator.startsWith('https://'))) {
    try {
      const initHost = new URL(info.initiator).hostname.toLowerCase().replace(/\.$/, '')
      if (validDomain(initHost)) tabMainDomain.set(info.tabId, initHost)
    } catch { /* ignore invalid initiator */ }
  }

  const checkAutoCapture = (snap: { state: BrowserState; agent: AgentStatus | null }) => {
    const mainDomain = tabMainDomain.get(info.tabId)
    if (!mainDomain || !snap.state.autoCaptureSites[mainDomain]) return
    const pattern = normalizeSubresourcePattern(domain, mainDomain)
    if (pattern && pattern !== originHostFromSnapshot(snap)) {
      const policy = orderedForState(snap.state, snap.agent)
      const covered = policy.some(r => matchesRule(r, domain) || matchesRule(r, pattern))
      if (!covered) {
        scheduleAutoCapture(mainDomain, pattern)
      }
    }
  }

  if (runtimeSnapshot) {
    checkAutoCapture(runtimeSnapshot)
  } else {
    void ensureRuntimeSnapshot().then(checkAutoCapture)
  }
}

function maybeScheduleAutoBypass(
  snap: { state: BrowserState; agent: AgentStatus | null },
  domain: string,
  tabId: number,
  isMainFrame: boolean
): boolean {
  if (!isAutoBypassActive(snap) || isIpOrLocalHost(domain) || domain === originHostFromSnapshot(snap)) {
    return false
  }
  const policy = orderedForState(snap.state, snap.agent)
  return !(policy.some(r => matchesRule(r, domain)) || isCoveredByAutoProxy(snap, domain))
}

const filter = { urls: ['http://*/*', 'https://*/*'] }
chrome.webRequest.onBeforeRequest.addListener(info => {
  observe(info, false)
  if ((info.type === 'main_frame' || info.type === 'sub_frame') && info.tabId >= 0) {
    let domain = ''
    try {
      domain = new URL(info.url).hostname.toLowerCase().replace(/\.$/, '')
    } catch { /* ignore invalid url */ }
    if (domain) {
      const armTimer = (snap: { state: BrowserState; agent: AgentStatus | null }) => {
        if (!maybeScheduleAutoBypass(snap, domain, info.tabId, info.type === 'main_frame')) return
        clearStallTimer(info.requestId)
        stallTimers.set(info.requestId, setTimeout(() => {
          stallTimers.delete(info.requestId)
          scheduleAutoProxyFallback(domain, info.tabId, info.type === 'main_frame')
        }, 3500))
      }
      if (runtimeSnapshot) {
        armTimer(runtimeSnapshot)
      } else {
        void ensureRuntimeSnapshot().then(armTimer)
      }
    }
  }
  return undefined
}, filter)

chrome.webRequest.onBeforeRedirect.addListener(info => { clearStallTimer(info.requestId) }, filter)
chrome.webRequest.onHeadersReceived.addListener(info => { clearStallTimer(info.requestId); return undefined }, filter)
chrome.webRequest.onResponseStarted.addListener(info => { clearStallTimer(info.requestId) }, filter)

chrome.webRequest.onErrorOccurred.addListener(info => {
  clearStallTimer(info.requestId)
  observe(info, true)
  const cleanErr = info.error.replace(/^net::/, '')
  if (AUTO_FALLBACK_ERRORS.has(cleanErr) &&
      (info.type === 'main_frame' || info.type === 'sub_frame' || info.type === 'xmlhttprequest')) {
    let domain = ''
    try {
      domain = new URL(info.url).hostname.toLowerCase().replace(/\.$/, '')
    } catch { /* ignore */ }
    if (domain) {
      const handleError = (snap: { state: BrowserState; agent: AgentStatus | null }) => {
        if (maybeScheduleAutoBypass(snap, domain, info.tabId, info.type === 'main_frame')) {
          scheduleAutoProxyFallback(domain, info.tabId, info.type === 'main_frame')
        }
      }
      if (runtimeSnapshot) {
        handleError(runtimeSnapshot)
      } else {
        void ensureRuntimeSnapshot().then(handleError)
      }
    }
  }
}, filter)

chrome.webRequest.onCompleted.addListener(info => {
  clearStallTimer(info.requestId)
  retriedAuth.delete(info.requestId)
}, filter)
chrome.webRequest.onAuthRequired.addListener(
  (details, callback) => {
    if (!details.isProxy) {
      callback?.({})
      return
    }
    void (async () => {
      try {
        const state = await load()
        if (!state.enabled || retriedAuth.has(details.requestId)) {
          callback?.({})
          return
        }
        let username = ''
        let password = ''
        if (state.mode === 'standalone') {
          username = state.standaloneProxy.username
          password = state.standaloneProxy.password
        } else if (state.mode === 'subscription' && state.subscriptionProxies[0]?.username) {
          username = state.subscriptionProxies[0].username ?? ''
          password = state.subscriptionProxies[0].password ?? ''
        }
        if (!username) {
          callback?.({})
          return
        }
        if (retriedAuth.size > 100) retriedAuth.clear()
        retriedAuth.add(details.requestId)
        callback?.({ authCredentials: { username, password } })
      } catch {
        callback?.({})
      }
    })()
  },
  filter,
  ['asyncBlocking']
)
chrome.tabs.onRemoved.addListener(id => {
  observed.delete(id)
  tabMainDomain.delete(id)
})

void ensureRuntimeSnapshot()
