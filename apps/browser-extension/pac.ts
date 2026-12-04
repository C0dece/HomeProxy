import type { Action, AutoBaseRoute, RoutingMode, Rule, ServiceGroup } from '../../packages/shared/models'

export type ExtensionMode = 'agent' | 'subscription' | 'standalone'
export type StandaloneScheme = 'http' | 'https' | 'socks5'
export type StandaloneProxy = {
  scheme: StandaloneScheme
  host: string
  port: number
  username: string
  password: string
  defaultDirect: boolean
}
export type SubscriptionProxy = {
  id: string
  name: string
  host: string
  port: number
  tls: boolean
  username?: string
  password?: string
}

export function validDomain(value: string): boolean {
  return Boolean(value) && value.length <= 253 &&
    value.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
}

function scopeOrder(rule: Rule): number {
  return rule.locked ? 0 : !rule.id ? 1 : rule.userId ? 2 : 3
}

function expandGroups(groups: ServiceGroup[], localScope: boolean): Rule[] {
  const expanded: Rule[] = []
  for (const group of groups) {
    if (group.enabled === false || group.action === 'INHERIT') continue
    for (const entry of group.entries) {
      if (entry.enabled === false) continue
      if (entry.kind !== 'domain' && entry.kind !== 'suffix') continue
      expanded.push({
        id: localScope ? undefined : group.id,
        userId: localScope ? undefined : group.userId,
        kind: entry.kind,
        pattern: entry.pattern,
        action: group.action,
        enabled: true,
        locked: localScope ? false : group.locked,
        revision: localScope ? 0 : group.revision
      })
    }
  }
  return expanded
}

export function effectiveBrowserRules(
  remote: Rule[],
  groups: ServiceGroup[],
  local: Rule[],
  localGroups: ServiceGroup[] = []
): Rule[] {
  return [
    ...remote,
    ...expandGroups(groups, false),
    ...expandGroups(localGroups, true),
    ...local
  ]
    .filter(r => r.enabled !== false && r.action !== 'INHERIT' && validDomain(r.pattern) && (r.kind === 'domain' || r.kind === 'suffix'))
    .sort((a, b) => scopeOrder(a) - scopeOrder(b) || Number(a.kind === 'suffix') - Number(b.kind === 'suffix') || b.pattern.length - a.pattern.length)
}

export function matchesRule(rule: Rule, domain: string): boolean {
  return domain === rule.pattern || (rule.kind === 'suffix' && domain.endsWith('.' + rule.pattern))
}

function formatPacHost(host: string): string {
  const trimmed = host.trim()
  if (trimmed.includes(':') && !trimmed.startsWith('[')) return `[${trimmed}]`
  return trimmed
}

function buildDirectProxyPac(params: {
  routingMode: RoutingMode
  autoBaseRoute: AutoBaseRoute
  target: string
  rules: [string, boolean, Action][]
  originHost?: string
}): string {
  const allTraffic = params.routingMode === 'all'
  const fallback = allTraffic || params.autoBaseRoute === 'proxy' ? params.target : 'DIRECT'
  const authority = params.originHost ?? ''
  return `
function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.$/, '');
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return 'DIRECT';
  if (${JSON.stringify(authority)} && url.split('/')[2] === ${JSON.stringify(authority)}) return 'DIRECT';
  var rules = ${JSON.stringify(params.rules)};
  var proxyTarget = ${JSON.stringify(params.target)};
  var allTraffic = ${JSON.stringify(allTraffic)};
  for (var i = 0; i < rules.length; i++) {
    var rule = rules[i], suffix = '.' + rule[0];
    if (host === rule[0] || (rule[1] && host.slice(-suffix.length) === suffix)) {
      var act = rule[2];
      if (act === 'BLOCK') return 'PROXY 127.0.0.1:1';
      if (allTraffic) return proxyTarget;
      if (act === 'LOCAL_DIRECT' || act === 'SERVER_DIRECT') return 'DIRECT';
      return proxyTarget;
    }
  }
  return ${JSON.stringify(fallback)};
}`
}

export function buildPacScript(params: {
  mode: ExtensionMode
  routingMode?: RoutingMode
  autoBaseRoute?: AutoBaseRoute
  linked?: boolean
  rules: Rule[]
  autoProxied?: string[]
  agentPort: number
  originHost?: string
  standaloneProxy?: StandaloneProxy
  subscriptionProxy?: SubscriptionProxy
}): string {
  const routingMode: RoutingMode = params.routingMode ?? 'auto'
  const values = params.rules.map(r => [r.pattern, r.kind === 'suffix', r.action] as [string, boolean, Action])
  const extraAuto: [string, boolean, Action][] = (params.autoProxied ?? [])
    .filter(domain => validDomain(domain) && !values.some(v => v[0] === domain && v[1]))
    .map(domain => [domain, true, 'PROXY'])
  const allValues = [...values, ...extraAuto]

  if (params.mode === 'standalone') {
    const proxy = params.standaloneProxy
    if (!proxy || !proxy.host.trim() || !Number.isInteger(proxy.port) || proxy.port < 1 || proxy.port > 65535) {
      throw new Error('Укажите адрес и порт прокси для режима «Свой прокси»')
    }
    const keyword = proxy.scheme === 'https' ? 'HTTPS' : proxy.scheme === 'socks5' ? 'SOCKS5' : 'PROXY'
    const target = `${keyword} ${formatPacHost(proxy.host)}:${proxy.port}`
    const baseRoute = params.autoBaseRoute ?? (proxy.defaultDirect ? 'direct' : 'proxy')
    return buildDirectProxyPac({
      routingMode,
      autoBaseRoute: baseRoute,
      target,
      rules: allValues
    })
  }

  if (params.mode === 'subscription') {
    const proxy = params.subscriptionProxy
    if (!proxy || !proxy.host.trim() || !Number.isInteger(proxy.port) || proxy.port < 1 || proxy.port > 65535) {
      throw new Error('В подписке не назначен HTTP/HTTPS прокси для работы без агента')
    }
    const keyword = proxy.tls ? 'HTTPS' : 'PROXY'
    const target = `${keyword} ${formatPacHost(proxy.host)}:${proxy.port}`
    return buildDirectProxyPac({
      routingMode,
      autoBaseRoute: params.autoBaseRoute ?? 'direct',
      target,
      rules: allValues,
      originHost: params.originHost
    })
  }

  const base = params.agentPort
  const authority = params.originHost ?? ''
  const autoBase = params.autoBaseRoute ?? 'direct'
  const defaultPort = routingMode === 'all' || autoBase === 'proxy'
    ? base + 2
    : (params.linked ? base : base + 3)
  return `
function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.$/, '');
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return 'DIRECT';
  if (${JSON.stringify(authority)} && url.split('/')[2] === ${JSON.stringify(authority)}) return 'DIRECT';
  var rules = ${JSON.stringify(allValues)};
  var ports = {PROXY:${base + 2}, LOCAL_DIRECT:${base + 3}, SERVER_DIRECT:${base + 4}, AUTO:${base}, BLOCK:1};
  var allTraffic = ${JSON.stringify(routingMode === 'all')};
  for (var i = 0; i < rules.length; i++) {
    var rule = rules[i], suffix = '.' + rule[0];
    if (host === rule[0] || (rule[1] && host.slice(-suffix.length) === suffix)) {
      if (allTraffic && rule[2] !== 'BLOCK') return 'PROXY 127.0.0.1:${base + 2}';
      return 'PROXY 127.0.0.1:' + ports[rule[2]];
    }
  }
  return 'PROXY 127.0.0.1:${defaultPort}';
}`
}
