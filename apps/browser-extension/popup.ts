import type { AutoBaseRoute, RoutingMode, Rule } from '../../packages/shared/models'
import type { ExtensionUpdateInfo, ManagedRuleItem, Observed, RuleScope, SiteRoute } from './background'
import type { ExtensionMode, StandaloneScheme } from './pac'

const get = <T extends HTMLElement>(id: string) => document.getElementById(id) as T
const notice = get<HTMLParagraphElement>('notice')
const link = get<HTMLInputElement>('link')
const settingsLink = get<HTMLInputElement>('settings-link')

const elements = {
  status: get('status'),
  statusText: get('status-text'),
  viewToggle: get<HTMLButtonElement>('view-toggle'),
  updateBanner: get('update-banner'),
  updateBannerText: get('update-banner-text'),
  bannerApplyUpdate: get<HTMLButtonElement>('banner-apply-update'),
  bannerDismissUpdate: get<HTMLButtonElement>('banner-dismiss-update'),
  crxWarning: get('crx-warning'),
  crxDirPreview: get('crx-dir-preview'),
  crxCopyDir: get<HTMLButtonElement>('crx-copy-dir'),
  viewHome: get('view-home'),
  viewSettings: get('view-settings'),
  rmOff: get<HTMLButtonElement>('rm-off'),
  rmAuto: get<HTMLButtonElement>('rm-auto'),
  rmAll: get<HTMLButtonElement>('rm-all'),
  baseRouteBar: get('base-route-bar'),
  baseAuto: get<HTMLButtonElement>('base-auto'),
  baseDirect: get<HTMLButtonElement>('base-direct'),
  baseProxy: get<HTMLButtonElement>('base-proxy'),
  agentMissingCard: get('agent-missing-card'),
  agentMissingTitle: get('agent-missing-title'),
  agentMissingDesc: get('agent-missing-desc'),
  retryAgent: get<HTMLButtonElement>('retry-agent'),
  openSettingsAgent: get<HTMLButtonElement>('open-settings-agent'),
  connect: get<HTMLFormElement>('connect'),
  standaloneMissingCard: get('standalone-missing-card'),
  openSettingsStandalone: get<HTMLButtonElement>('open-settings-standalone'),
  route: get('route'),
  domain: get('domain'),
  modePill: get('mode-pill'),
  srAuto: get<HTMLButtonElement>('sr-auto'),
  srProxy: get<HTMLButtonElement>('sr-proxy'),
  srDirect: get<HTMLButtonElement>('sr-direct'),
  srBlock: get<HTMLButtonElement>('sr-block'),
  scopeBar: get('scope-bar'),
  scopeLocal: get<HTMLButtonElement>('scope-local'),
  scopeServer: get<HTMLButtonElement>('scope-server'),
  quickSite: get<HTMLButtonElement>('quick-site'),
  homeVersion: get('home-version'),
  homeCheckUpdate: get<HTMLButtonElement>('home-check-update'),
  modeAgent: get<HTMLButtonElement>('mode-agent'),
  modeSubscription: get<HTMLButtonElement>('mode-subscription'),
  modeStandalone: get<HTMLButtonElement>('mode-standalone'),
  agentPanel: get('agent-panel'),
  agentStateLine: get('agent-state-line'),
  agentStateText: get('agent-state-text'),
  agentMetaText: get('agent-meta-text'),
  agentRefresh: get<HTMLButtonElement>('agent-refresh'),
  portForm: get<HTMLFormElement>('port-form'),
  agentControlPort: get<HTMLInputElement>('agent-control-port'),
  subscriptionPanel: get('subscription-panel'),
  subStateLine: get('sub-state-line'),
  subStateText: get('sub-state-text'),
  subProxyText: get('sub-proxy-text'),
  subActions: get('sub-actions'),
  sync: get<HTMLButtonElement>('sync'),
  forget: get<HTMLButtonElement>('forget'),
  settingsConnect: get<HTMLFormElement>('settings-connect'),
  standalonePanel: get('standalone-panel'),
  saForm: get<HTMLFormElement>('sa-form'),
  saScheme: get<HTMLSelectElement>('sa-scheme'),
  saHost: get<HTMLInputElement>('sa-host'),
  saPort: get<HTMLInputElement>('sa-port'),
  saUser: get<HTMLInputElement>('sa-user'),
  saPass: get<HTMLInputElement>('sa-pass'),
  saPassToggle: get<HTMLButtonElement>('sa-pass-toggle'),
  rulesBox: get('rules-box'),
  rulesTitle: get('rules-title'),
  rulesCount: get('rules-count'),
  rulesList: get('rules-list'),
  extVersion: get('ext-version'),
  checkUpdate: get<HTMLButtonElement>('check-update'),
  updateStatusText: get('update-status-text'),
  extDirRow: get('ext-dir-row'),
  extDirPath: get('ext-dir-path'),
  copyExtDir: get<HTMLButtonElement>('copy-ext-dir'),
  updateActions: get('update-actions'),
  applyUpdate: get<HTMLButtonElement>('apply-update'),
  updateGithubLink: get<HTMLAnchorElement>('update-github-link')
}

type Status = {
  mode: ExtensionMode
  routingMode: RoutingMode
  autoBaseRoute: AutoBaseRoute
  preferredScope: RuleScope
  agentConnected: boolean
  agentOutdated: boolean
  agentControlPort: number
  agentPort: number
  agentTun: boolean
  installType?: string
  crxInstallWarning?: boolean
  browserExtensionDir?: string
  dismissedUpdateVersion?: string
  autoCaptureActive?: boolean
  siteAutoProxied?: boolean
  standaloneProxy: {
    scheme: StandaloneScheme
    host: string
    port: number
    username: string
    hasPassword: boolean
    defaultDirect: boolean
  }
  subscriptionProxy: {
    name: string
    host: string
    port: number
    tls: boolean
  } | null
  linked: boolean
  canEditGlobal: boolean
  enabled: boolean
  online: boolean
  revision: number
  pending: number
  error: string
  rule?: Rule
  siteRoute: SiteRoute
  siteRuleSource: 'auto' | 'local' | 'personal' | 'shared' | 'locked'
  managedRules: ManagedRuleItem[]
  resources: Observed[]
  update: ExtensionUpdateInfo
  updateActionResult?: { action: 'reloading' | 'download' | 'current' | 'reinstall-unpacked'; message: string; path?: string }
}

let current: Status | undefined
let confirmed: Status | undefined
let tabId: number | undefined
let host: string | undefined
let view: 'home' | 'settings' = 'home'
let showPass = false
let busy = false
let latestSeq = 0
let sendChain: Promise<void> = Promise.resolve()
let routingInFlight = false
let pendingRouting: { seq: number; values: Record<string, unknown> } | null = null

const OPTIMISTIC_COMMANDS = new Set([
  'set-routing-mode',
  'set-preferred-scope',
  'set-site-route',
  'toggle-rule',
  'cycle-rule',
  'delete-rule'
])

function svgIcon(kind: 'gear' | 'back' | 'eye' | 'eye-off'): SVGSVGElement {
  const ns = 'http://www.w3.org/2000/svg'
  const svg = document.createElementNS(ns, 'svg')
  svg.setAttribute('width', '15')
  svg.setAttribute('height', '15')
  svg.setAttribute('viewBox', '0 0 24 24')
  svg.setAttribute('fill', 'none')
  svg.setAttribute('stroke', 'currentColor')
  svg.setAttribute('stroke-width', '2')
  svg.setAttribute('stroke-linecap', 'round')
  svg.setAttribute('stroke-linejoin', 'round')
  svg.setAttribute('aria-hidden', 'true')
  const paths: Record<typeof kind, string[]> = {
    gear: [
      'M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z',
      'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z'
    ],
    back: ['M19 12H5', 'M12 19l-7-7 7-7'],
    eye: ['M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z', 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z'],
    'eye-off': [
      'M9.88 9.88a3 3 0 1 0 4.24 4.24',
      'M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68',
      'M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61',
      'M2 2l20 20'
    ]
  }
  for (const d of paths[kind]) {
    const p = document.createElementNS(ns, 'path')
    p.setAttribute('d', d)
    svg.append(p)
  }
  return svg
}

function alertMsg(message: string) {
  notice.textContent = message
  notice.hidden = !message
}

function setStatusBadge(kind: 'online' | 'offline', label: string) {
  elements.status.className = 'signal-bars ' + kind
  const icon = elements.status.firstElementChild as HTMLElement
  if (kind === 'online') {
    icon.className = 'signal-bars-graph'
    icon.replaceChildren(document.createElement('span'), document.createElement('span'), document.createElement('span'))
  } else {
    icon.className = 'signal-dot'
    icon.replaceChildren()
  }
  elements.statusText.textContent = label
}

function routeBtnLabel(item: ManagedRuleItem): string {
  if (item.action === 'BLOCK') return 'Блок'
  if (item.action === 'LOCAL_DIRECT' || item.action === 'SERVER_DIRECT') return 'Прямой'
  return 'Прокси'
}

function scopeLabel(scope: ManagedRuleItem['scope']): string {
  if (scope === 'local' || scope === 'local-group') return 'Лок.'
  if (scope === 'personal') return 'Перс.'
  if (scope === 'shared-group') return 'Общее'
  return 'Сервер'
}

function sourceLabel(src: Status['siteRuleSource']): string {
  if (src === 'local') return 'Локально'
  if (src === 'personal') return 'Персонально'
  if (src === 'shared') return 'Общее'
  if (src === 'locked') return 'Обязательное'
  return 'Авто'
}

function render(state: Status) {
  current = state
  const isAgent = state.mode === 'agent'
  const isSub = state.mode === 'subscription'
  const isStandalone = state.mode === 'standalone'

  elements.viewHome.hidden = view !== 'home'
  elements.viewSettings.hidden = view !== 'settings'
  elements.viewToggle.replaceChildren(svgIcon(view === 'home' ? 'gear' : 'back'))
  elements.viewToggle.title = view === 'home' ? 'Настройки' : 'Назад'
  elements.viewToggle.setAttribute('aria-label', view === 'home' ? 'Настройки' : 'Назад')

  if (isAgent) {
    if (!state.agentConnected) {
      setStatusBadge('offline', 'Нет агента')
    } else if (!state.enabled || state.routingMode === 'off') {
      setStatusBadge('offline', 'Выкл')
    } else {
      setStatusBadge('online', state.online ? 'Агент · Онлайн' : 'Агент')
    }
  } else if (isSub) {
    if (!state.enabled || state.routingMode === 'off') {
      setStatusBadge('offline', 'Выкл')
    } else {
      setStatusBadge('online', state.online ? 'Подписка' : 'Кэш подписки')
    }
  } else {
    setStatusBadge(state.enabled && state.routingMode !== 'off' ? 'online' : 'offline', state.enabled && state.routingMode !== 'off' ? 'Свой прокси' : 'Выкл')
  }

  // Routing mode switcher
  elements.rmOff.className = state.routingMode === 'off' ? 'active-muted' : ''
  elements.rmAuto.className = state.routingMode === 'auto' ? 'active' : ''
  elements.rmAll.className = state.routingMode === 'all' ? 'active' : ''
  const controlsDisabled = isAgent && !state.agentConnected
  elements.rmOff.disabled = controlsDisabled
  elements.rmAuto.disabled = controlsDisabled
  elements.rmAll.disabled = controlsDisabled
  elements.baseRouteBar.hidden = state.routingMode !== 'auto'
  elements.baseAuto.className = state.autoBaseRoute === 'auto' ? 'active' : ''
  elements.baseDirect.className = state.autoBaseRoute === 'direct' ? 'active-muted' : ''
  elements.baseProxy.className = state.autoBaseRoute === 'proxy' ? 'active-soft' : ''
  elements.baseAuto.disabled = controlsDisabled
  elements.baseDirect.disabled = controlsDisabled
  elements.baseProxy.disabled = controlsDisabled

  const subReady = isSub && state.linked && state.revision > 0 && Boolean(state.subscriptionProxy)
  const standaloneReady = isStandalone && Boolean(state.standaloneProxy.host)
  const modeReady = isAgent ? state.agentConnected : isSub ? subReady : standaloneReady

  elements.agentMissingCard.hidden = !(isAgent && !state.agentConnected)
  if (isAgent && !state.agentConnected) {
    elements.agentMissingTitle.textContent = state.agentOutdated
      ? 'Нужно обновить ПК-агент'
      : 'ПК-агент не запущен'
    elements.agentMissingDesc.textContent = state.agentOutdated
      ? 'Локальный агент запущен, но его версия устарела и не поддерживает автоподключение расширения. Обновите HomeProxy на ПК до новой версии.'
      : 'Запустите приложение HomeProxy на компьютере — расширение подключится автоматически без ввода ссылок.'
  }
  elements.connect.hidden = !(isSub && !state.linked)
  elements.standaloneMissingCard.hidden = !(isStandalone && !standaloneReady)
  elements.route.hidden = !host || !modeReady

  if (host) elements.domain.textContent = host
  if (state.siteAutoProxied) {
    elements.modePill.textContent = 'Авто → Прокси'
    elements.modePill.className = 'mode-pill auto-proxy'
  } else {
    elements.modePill.className = 'mode-pill'
    elements.modePill.textContent = isAgent
      ? sourceLabel(state.siteRuleSource)
      : isSub
        ? sourceLabel(state.siteRuleSource)
        : 'Локально'
  }

  elements.srAuto.className = state.siteRoute === 'auto' ? 'active' : ''
  elements.srProxy.className = state.siteRoute === 'proxy' ? 'active' : ''
  elements.srDirect.className = state.siteRoute === 'direct' ? 'active' : ''
  elements.srBlock.className = state.siteRoute === 'block' ? 'sr-block-active' : ''

  const canSaveServer = !isStandalone && state.linked
  elements.scopeBar.hidden = !canSaveServer
  const effectiveScope: RuleScope = canSaveServer ? state.preferredScope : 'local'
  elements.scopeLocal.className = effectiveScope === 'local' ? 'active-muted' : ''
  elements.scopeServer.className = effectiveScope === 'server' ? 'active-soft' : ''
  elements.scopeServer.textContent = state.canEditGlobal ? 'Общее' : 'На сервер'

  const subResources = state.resources.filter(item => item.domain !== host)
  elements.quickSite.className = 'site-all-btn' + (state.autoCaptureActive ? ' capturing' : '')
  elements.quickSite.textContent = state.autoCaptureActive
    ? `Автозахват внешних (${subResources.length}) · Выкл`
    : `Весь сайт + внешние (${subResources.length})`

  // Settings screen
  elements.modeAgent.className = isAgent ? 'active' : ''
  elements.modeSubscription.className = isSub ? 'active' : ''
  elements.modeStandalone.className = isStandalone ? 'active' : ''
  elements.agentPanel.hidden = !isAgent
  elements.subscriptionPanel.hidden = !isSub
  elements.standalonePanel.hidden = !isStandalone

  elements.agentStateLine.className = 'agent-state' + (state.agentConnected ? ' ready' : '')
  elements.agentStateText.textContent = state.agentConnected
    ? `ПК-агент подключён (прокси :${state.agentPort})`
    : state.agentOutdated
      ? 'ПК-агент запущен, но требуется обновление (v0.3.11+)'
      : 'ПК-агент не обнаружен — запустите приложение HomeProxy'
  if (state.agentConnected) {
    const parts = [
      state.linked ? `подписка v${state.revision}` : 'без подписки',
      state.agentTun ? 'TUN активен' : 'прикладной прокси'
    ]
    elements.agentMetaText.textContent = `Состояние агента: ${parts.join(' · ')}`
    elements.agentMetaText.hidden = false
  } else {
    elements.agentMetaText.hidden = true
  }
  elements.agentControlPort.value = String(state.agentControlPort || 17771)

  elements.subStateLine.className = 'agent-state' + (state.linked ? ' ready' : '')
  elements.subStateText.textContent = state.linked
    ? `Подписка активна · v${state.revision}`
    : 'Подписка не подключена (не зависит от агента)'
  if (state.linked) {
    elements.subProxyText.textContent = state.subscriptionProxy
      ? `Прокси сервера: ${state.subscriptionProxy.name} (${state.subscriptionProxy.host}:${state.subscriptionProxy.port})`
      : 'В подписке нет назначенного HTTP/HTTPS прокси — назначьте узел в панели сервера.'
    elements.subProxyText.hidden = false
  } else {
    elements.subProxyText.hidden = true
  }
  elements.subActions.hidden = !state.linked
  elements.settingsConnect.hidden = state.linked

  elements.saScheme.value = state.standaloneProxy.scheme
  elements.saHost.value = state.standaloneProxy.host
  elements.saPort.value = String(state.standaloneProxy.port || 8443)
  elements.saUser.value = state.standaloneProxy.username
  elements.saPass.value = ''
  elements.saPass.type = showPass ? 'text' : 'password'
  elements.saPass.placeholder = state.standaloneProxy.hasPassword ? 'Сохранён (оставьте пустым)' : 'Пароль прокси'
  elements.saPassToggle.replaceChildren(svgIcon(showPass ? 'eye-off' : 'eye'))

  // Managed rules list
  elements.rulesTitle.textContent = isAgent
    ? 'Правила агента'
    : isSub
      ? 'Правила подписки и локальные'
      : 'Список сайтов'
  elements.rulesCount.textContent = String(state.managedRules.length)
  if (!state.managedRules.length) {
    const empty = document.createElement('p')
    empty.className = 'rule-empty'
    empty.textContent = isAgent && !state.agentConnected
      ? 'Запустите ПК-агент, чтобы увидеть и редактировать его правила.'
      : 'Правил пока нет.'
    elements.rulesList.replaceChildren(empty)
  } else {
    elements.rulesList.replaceChildren(...state.managedRules.map(item => {
      const row = document.createElement('div')
      row.className = 'between local-rule-item'

      const left = document.createElement('div')
      left.className = 'flex min-0 flex-1'

      const domainEl = document.createElement('span')
      domainEl.className = 'mono rule-domain' + (!item.enabled ? ' off' : '')
      domainEl.textContent = (item.kind === 'suffix' ? '*.' : '') + item.pattern
      domainEl.title = item.groupName ? `${item.groupName}: ${domainEl.textContent}` : domainEl.textContent

      const scopeChip = document.createElement('span')
      scopeChip.className = 'scope-chip' + (item.scope === 'shared-group' ? ' shared' : '')
      scopeChip.textContent = scopeLabel(item.scope)

      left.append(domainEl, scopeChip)

      const actionsBox = document.createElement('div')
      actionsBox.className = 'flex'

      const routeBtn = document.createElement('button')
      routeBtn.type = 'button'
      routeBtn.className = 'route-chip'
      routeBtn.textContent = routeBtnLabel(item)
      routeBtn.disabled = !item.editable
      if (item.editable) {
        routeBtn.addEventListener('click', () => void send('cycle-rule', {
          itemScope: item.scope,
          kind: item.kind,
          pattern: item.pattern,
          id: item.id,
          groupId: item.groupId ?? item.groupName
        }))
      }

      actionsBox.append(routeBtn)

      if (item.editable) {
        const toggleBtn = document.createElement('button')
        toggleBtn.type = 'button'
        toggleBtn.className = 'hp-toggle'
        toggleBtn.setAttribute('role', 'switch')
        toggleBtn.setAttribute('aria-checked', String(item.enabled))
        const thumb = document.createElement('span')
        thumb.className = 'hp-toggle-thumb'
        toggleBtn.append(thumb)
        toggleBtn.addEventListener('click', () => void send('toggle-rule', {
          itemScope: item.scope,
          kind: item.kind,
          pattern: item.pattern,
          id: item.id,
          groupId: item.groupId ?? item.groupName
        }))

        const delBtn = document.createElement('button')
        delBtn.type = 'button'
        delBtn.className = 'x-del'
        delBtn.textContent = '×'
        delBtn.ariaLabel = 'Удалить ' + item.pattern
        delBtn.addEventListener('click', () => void send('delete-rule', {
          itemScope: item.scope,
          kind: item.kind,
          pattern: item.pattern,
          id: item.id,
          groupId: item.groupId ?? item.groupName
        }))

        actionsBox.append(toggleBtn, delBtn)
      }

      row.append(left, actionsBox)
      return row
    }))
  }

  // Updates (always visible before login / subscription)
  const upd = state.update
  elements.homeVersion.textContent = `v${upd.installed}`
  elements.extVersion.textContent = `v${upd.installed}`
  elements.updateGithubLink.href = upd.releaseUrl
  const dir = state.browserExtensionDir || state.updateActionResult?.path || ''
  elements.crxWarning.hidden = !state.crxInstallWarning
  if (state.crxInstallWarning) {
    elements.crxDirPreview.textContent = dir
    elements.crxDirPreview.title = dir
    elements.crxDirPreview.hidden = !dir
  }
  if (isAgent && dir) {
    elements.extDirPath.textContent = dir
    elements.extDirPath.title = `Папка расширения: ${dir}`
    elements.extDirRow.hidden = false
  } else {
    elements.extDirRow.hidden = true
  }
  if (upd.available) {
    elements.updateBannerText.textContent = `Доступно обновление v${upd.latest}`
    elements.updateBanner.hidden = upd.latest === state.dismissedUpdateVersion
    elements.updateStatusText.textContent = `Доступна новая версия v${upd.latest} (установлена v${upd.installed}).`
    elements.applyUpdate.textContent = isAgent && state.agentConnected ? `Обновить до v${upd.latest}` : `Скачать v${upd.latest}`
    elements.updateActions.hidden = false
  } else {
    elements.updateBanner.hidden = true
    elements.updateActions.hidden = true
    if (upd.error) {
      elements.updateStatusText.textContent = `Не удалось проверить обновления: ${upd.error}`
    } else if (upd.checkedAt) {
      elements.updateStatusText.textContent = `Установлена актуальная версия v${upd.installed}.`
    } else {
      elements.updateStatusText.textContent = 'Проверка обновлений доступна до входа и ввода подписки.'
    }
  }

  const infoMsg = state.updateActionResult?.message
    || state.error
    || (state.pending ? 'Ожидают отправки: ' + state.pending : '')
  alertMsg(infoMsg)
}

function matchesManagedTarget(item: ManagedRuleItem, values: Record<string, unknown>): boolean {
  if (item.scope !== values.itemScope || item.kind !== values.kind || item.pattern !== values.pattern) {
    return false
  }
  if (values.id && item.id !== values.id) return false
  if (values.groupId && (item.groupId ?? item.groupName) !== values.groupId) return false
  return true
}

function applyOptimistic(state: Status, command: string, values: Record<string, unknown>): Status {
  const next = structuredClone(state)
  if (command === 'set-routing-mode') {
    if (typeof values.routingMode === 'string') {
      next.routingMode = values.routingMode as RoutingMode
    }
    if (typeof values.autoBaseRoute === 'string') {
      next.autoBaseRoute = values.autoBaseRoute as AutoBaseRoute
    }
    next.enabled = next.routingMode !== 'off'
  } else if (command === 'set-preferred-scope') {
    next.preferredScope = values.preferredScope === 'server' ? 'server' : 'local'
  } else if (command === 'set-site-route') {
    const route = values.siteRoute as SiteRoute
    const scope: RuleScope = next.mode === 'standalone'
      ? 'local'
      : ((values.ruleScope as RuleScope | undefined) ?? next.preferredScope)
    next.preferredScope = scope
    next.siteRoute = route
    if (route !== 'proxy') {
      next.siteAutoProxied = false
    }
    if (route === 'auto') {
      next.siteRuleSource = 'auto'
    } else if (next.mode === 'standalone' || scope === 'local') {
      next.siteRuleSource = 'local'
    } else {
      next.siteRuleSource = next.canEditGlobal ? 'shared' : 'personal'
    }
  } else if (command === 'delete-rule') {
    next.managedRules = next.managedRules.filter(item => !matchesManagedTarget(item, values))
  } else if (command === 'toggle-rule') {
    for (const item of next.managedRules) {
      if (matchesManagedTarget(item, values)) {
        item.enabled = !item.enabled
      }
    }
  } else if (command === 'cycle-rule') {
    const order = ['PROXY', 'LOCAL_DIRECT', 'BLOCK'] as const
    for (const item of next.managedRules) {
      if (matchesManagedTarget(item, values)) {
        const idx = order.indexOf(item.action as typeof order[number])
        item.action = order[(idx + 1) % order.length]
      }
    }
  }
  return next
}

async function send(command: string, values: Record<string, unknown> = {}) {
  if (OPTIMISTIC_COMMANDS.has(command) && current && !busy) {
    const optimistic = applyOptimistic(current, command, values)
    render(optimistic)
    const mySeq = ++latestSeq
    if (command === 'set-routing-mode') {
      pendingRouting = { seq: mySeq, values }
      if (routingInFlight) return
      routingInFlight = true
      sendChain = sendChain.then(async () => {
        try {
          while (pendingRouting) {
            const next = pendingRouting
            pendingRouting = null
            const result = await chrome.runtime.sendMessage({ command: 'set-routing-mode', tabId, host, ...next.values })
            if (!result || result.error) throw new Error(result?.error ?? 'Нет ответа от расширения')
            confirmed = result.value
            if (next.seq === latestSeq && !pendingRouting) {
              render(result.value)
            }
          }
        } catch (e) {
          pendingRouting = null
          if (confirmed && mySeq === latestSeq) {
            render(confirmed)
          }
          alertMsg(e instanceof Error ? e.message : 'Ошибка расширения')
        } finally {
          routingInFlight = false
        }
      })
      return
    }
    sendChain = sendChain.then(async () => {
      try {
        const result = await chrome.runtime.sendMessage({ command, tabId, host, ...values })
        if (!result || result.error) throw new Error(result?.error ?? 'Нет ответа от расширения')
        confirmed = result.value
        if (mySeq === latestSeq) {
          render(result.value)
        }
      } catch (e) {
        if (mySeq === latestSeq) {
          if (confirmed) {
            render(confirmed)
          }
          alertMsg(e instanceof Error ? e.message : 'Ошибка расширения')
        }
      }
    })
    return
  }

  if (busy) return
  busy = true
  const mySeq = ++latestSeq
  const buttons = [...document.querySelectorAll('button')]
  const enabledButtons = buttons.filter(button => !button.disabled)
  buttons.forEach(button => button.disabled = true)
  try {
    await sendChain
    const result = await chrome.runtime.sendMessage({ command, tabId, host, ...values })
    if (!result || result.error) throw new Error(result?.error ?? 'Нет ответа от расширения')
    if (command === 'connect') {
      link.value = ''
      settingsLink.value = ''
    }
    confirmed = result.value
    if (mySeq === latestSeq) {
      render(result.value)
    }
  } catch (e) {
    alertMsg(e instanceof Error ? e.message : 'Ошибка расширения')
  } finally {
    busy = false
    enabledButtons.forEach(button => button.disabled = false)
    if (current) {
      const ctrlDisabled = current.mode === 'agent' && !current.agentConnected
      elements.rmOff.disabled = ctrlDisabled
      elements.rmAuto.disabled = ctrlDisabled
      elements.rmAll.disabled = ctrlDisabled
      elements.baseAuto.disabled = ctrlDisabled
      elements.baseDirect.disabled = ctrlDisabled
      elements.baseProxy.disabled = ctrlDisabled
      if (mySeq === latestSeq) {
        render(current)
      }
    }
  }
}

elements.viewToggle.addEventListener('click', () => {
  view = view === 'home' ? 'settings' : 'home'
  if (current) render(current)
})

elements.rmOff.addEventListener('click', () => void send('set-routing-mode', { routingMode: 'off' }))
elements.rmAuto.addEventListener('click', () => void send('set-routing-mode', { routingMode: 'auto' }))
elements.rmAll.addEventListener('click', () => void send('set-routing-mode', { routingMode: 'all' }))
elements.baseAuto.addEventListener('click', () => void send('set-routing-mode', { routingMode: 'auto', autoBaseRoute: 'auto' }))
elements.baseDirect.addEventListener('click', () => void send('set-routing-mode', { routingMode: 'auto', autoBaseRoute: 'direct' }))
elements.baseProxy.addEventListener('click', () => void send('set-routing-mode', { routingMode: 'auto', autoBaseRoute: 'proxy' }))

elements.retryAgent.addEventListener('click', () => void send('status'))
elements.openSettingsAgent.addEventListener('click', () => {
  view = 'settings'
  if (current) render(current)
})
elements.openSettingsStandalone.addEventListener('click', () => {
  view = 'settings'
  if (current) render(current)
})
elements.agentRefresh.addEventListener('click', () => void send('status'))

elements.srAuto.addEventListener('click', () => void send('set-site-route', { siteRoute: 'auto', ruleScope: current?.preferredScope }))
elements.srProxy.addEventListener('click', () => void send('set-site-route', { siteRoute: 'proxy', ruleScope: current?.preferredScope }))
elements.srDirect.addEventListener('click', () => void send('set-site-route', { siteRoute: 'direct', ruleScope: current?.preferredScope }))
elements.srBlock.addEventListener('click', () => void send('set-site-route', { siteRoute: 'block', ruleScope: current?.preferredScope }))

elements.scopeLocal.addEventListener('click', () => void send('set-preferred-scope', { preferredScope: 'local' }))
elements.scopeServer.addEventListener('click', () => void send('set-preferred-scope', { preferredScope: 'server' }))

elements.quickSite.addEventListener('click', () => {
  if (!host) return
  if (current?.autoCaptureActive) {
    void send('toggle-auto-capture')
    return
  }
  const all = [host, ...(current?.resources.map(r => r.domain).filter(d => d !== host) ?? [])].slice(0, 60)
  void send('rule', { action: 'PROXY', ruleScope: current?.preferredScope ?? 'local', domains: all, includeSubdomains: true, autoCapture: true })
})

elements.connect.addEventListener('submit', e => {
  e.preventDefault()
  void send('connect', { link: link.value })
})
elements.settingsConnect.addEventListener('submit', e => {
  e.preventDefault()
  void send('connect', { link: settingsLink.value })
})

elements.modeAgent.addEventListener('click', () => void send('set-mode', { mode: 'agent' }))
elements.modeSubscription.addEventListener('click', () => void send('set-mode', { mode: 'subscription' }))
elements.modeStandalone.addEventListener('click', () => void send('set-mode', { mode: 'standalone' }))

elements.portForm.addEventListener('submit', e => {
  e.preventDefault()
  void send('set-agent-port', { agentControlPort: Number(elements.agentControlPort.value) })
})
elements.sync.addEventListener('click', () => void send('sync'))
elements.forget.addEventListener('click', () => {
  if (confirm('Отвязать подписку от расширения?')) void send('forget')
})

elements.saPassToggle.addEventListener('click', () => {
  showPass = !showPass
  elements.saPass.type = showPass ? 'text' : 'password'
  elements.saPassToggle.replaceChildren(svgIcon(showPass ? 'eye-off' : 'eye'))
})

elements.saForm.addEventListener('submit', e => {
  e.preventDefault()
  void send('save-standalone', {
    standaloneProxy: {
      scheme: elements.saScheme.value,
      host: elements.saHost.value,
      port: Number(elements.saPort.value),
      username: elements.saUser.value,
      password: elements.saPass.value,
      keepPassword: Boolean(current?.standaloneProxy.hasPassword && !elements.saPass.value),
      defaultDirect: current ? current.autoBaseRoute === 'direct' : true
    }
  })
})

elements.homeCheckUpdate.addEventListener('click', () => {
  view = 'settings'
  void send('check-update')
})
elements.checkUpdate.addEventListener('click', () => void send('check-update'))
elements.applyUpdate.addEventListener('click', () => void send('apply-update'))
elements.bannerApplyUpdate.addEventListener('click', () => void send('apply-update'))
elements.bannerDismissUpdate.addEventListener('click', () => void send('dismiss-update'))
elements.copyExtDir.addEventListener('click', () => {
  const path = elements.extDirPath.textContent?.trim()
  if (!path) return
  void navigator.clipboard.writeText(path).then(() => {
    alertMsg('Путь к папке расширения скопирован. В chrome://extensions выберите «Загрузить распакованное расширение» и укажите эту папку для автообновлений.')
  }).catch(() => {})
})
elements.crxCopyDir.addEventListener('click', () => {
  void (async () => {
    let dir = current?.browserExtensionDir || current?.updateActionResult?.path || ''
    if (!dir && current?.mode === 'agent' && current.agentConnected) {
      await send('apply-update')
      dir = current?.browserExtensionDir || current?.updateActionResult?.path || ''
    }
    if (!dir) {
      alertMsg('Запустите HomeProxy на ПК или откройте Настройки агента, чтобы подготовить папку расширения.')
      return
    }
    await navigator.clipboard.writeText(dir).catch(() => {})
    alertMsg(`Путь ${dir} скопирован. Откройте browser://extensions → «Загрузить распакованное» и удалите .crx.`)
  })()
})

async function initPopup() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
    tabId = tab?.id
    if (tab?.url) {
      const url = new URL(tab.url)
      if (url.protocol === 'http:' || url.protocol === 'https:') {
        host = url.hostname.toLowerCase().replace(/\.$/, '')
      }
    }
  } catch {
    // Active tab may have no HTTP(S) URL.
  }
  await send('status')
}

void initPopup()
