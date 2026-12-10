export type Action = 'PROXY' | 'AUTO' | 'LOCAL_DIRECT' | 'SERVER_DIRECT' | 'BLOCK' | 'INHERIT'
export type Profile = 'AUTO' | 'HOME_SERVER' | 'DIRECT_HTTP' | 'DIRECT_INTERNET' | 'CUSTOM'
export type RuleKind = 'domain' | 'suffix' | 'ip_cidr' | 'process' | 'package'
export type RoutingMode = 'off' | 'auto' | 'all'
export type AutoBaseRoute = 'auto' | 'direct' | 'proxy'
export type ConfigMode = 'subscription' | 'custom'
export type CustomProxyProtocol = 'HTTP' | 'SOCKS5' | 'VLESS'

export type CustomProxy = {
  protocol: CustomProxyProtocol
  host: string
  port: number
  username: string
  password?: string
  hasPassword?: boolean
  tls?: boolean
  serverName?: string
}

export type TunStack = 'mixed' | 'system' | 'gvisor'
export type DnsStrategy = 'ipv4_only' | 'prefer_ipv4' | 'prefer_ipv6' | 'auto'
export type ProxyDnsPreset = 'cloudflare' | 'quad9' | 'google'
export type CoreLogLevel = 'error' | 'warn' | 'info' | 'debug'

export type CoreSettings = {
  tunStack: TunStack
  tunMtu: number
  blockQuic: boolean
  sniffTimeoutMs: number
  tcpKeepAliveSec: number
  tcpKeepAliveIntervalSec: number
  connectTimeoutSec: number
  tcpFastOpen: boolean
  dnsStrategy: DnsStrategy
  bootstrapDns: string
  proxyDnsPreset: ProxyDnsPreset
  dnsCacheCapacity: number
  blockBrowserDoh: boolean
  stripHttpsDns: boolean
  logLevel: CoreLogLevel
  probeIntervalSec: number
  probeTimeoutMs: number
  probeFailuresThreshold: number
  interruptOnSwitch: boolean
  syncIntervalSec: number
  probeUrl: string
}

export const DEFAULT_CORE_SETTINGS: CoreSettings = {
  tunStack: 'mixed',
  tunMtu: 1400,
  blockQuic: true,
  sniffTimeoutMs: 150,
  tcpKeepAliveSec: 20,
  tcpKeepAliveIntervalSec: 10,
  connectTimeoutSec: 5,
  tcpFastOpen: true,
  dnsStrategy: 'ipv4_only',
  bootstrapDns: '8.8.8.8',
  proxyDnsPreset: 'cloudflare',
  dnsCacheCapacity: 4096,
  blockBrowserDoh: true,
  stripHttpsDns: true,
  logLevel: 'info',
  probeIntervalSec: 20,
  probeTimeoutMs: 4500,
  probeFailuresThreshold: 3,
  interruptOnSwitch: false,
  syncIntervalSec: 10,
  probeUrl: ''
}

export function defaultCoreSettings(android = false): CoreSettings {
  return {
    ...DEFAULT_CORE_SETTINGS,
    tunStack: android ? 'gvisor' : 'mixed',
    tcpFastOpen: !android
  }
}

export type Rule = {
  id?: string
  userId?: string
  pattern: string
  kind: RuleKind
  action: Action
  enabled?: boolean
  locked?: boolean
  revision?: number
}

export type ServiceGroupEntry = {
  id?: string
  kind: RuleKind
  pattern: string
  enabled?: boolean
}

export type ServiceGroup = {
  id?: string
  name: string
  userId?: string
  action: Action
  enabled: boolean
  locked?: boolean
  revision?: number
  entries: ServiceGroupEntry[]
}

export const actionNames: Record<Action, string> = {
  PROXY: 'Через прокси',
  AUTO: 'Автоматически',
  LOCAL_DIRECT: 'Напрямую с устройства',
  SERVER_DIRECT: 'Напрямую с сервера',
  BLOCK: 'Блокировать',
  INHERIT: 'Наследовать'
}

export const profileNames: Record<Profile, string> = {
  AUTO: 'Автоматически',
  HOME_SERVER: 'Только через сервер',
  DIRECT_HTTP: 'Сразу к прокси провайдера',
  DIRECT_INTERNET: 'Интернет устройства',
  CUSTOM: 'Выбрать маршрут вручную'
}

export function scopeOf(rule: Rule): string {
  return rule.locked ? 'Обязательное' : !rule.id ? 'LOCAL' : rule.userId ? 'PERSONAL' : 'GLOBAL'
}

export function entryBadge(kind: RuleKind): string {
  if (kind === 'ip_cidr') return 'ip'
  if (kind === 'process') return 'win'
  if (kind === 'package') return 'apk'
  if (kind === 'suffix') return '*.'
  return 'url'
}

export function formatEntryDisplay(entry: { kind: RuleKind; pattern: string }): string {
  if (entry.kind === 'suffix') return `*.${entry.pattern}/*`
  if (entry.kind === 'package') return `app:${entry.pattern}`
  return entry.pattern
}

export function detectEntryKind(raw: string, options?: { android?: boolean }): { kind: RuleKind; pattern: string } {
  let trimmed = raw.trim()
  if (/^app:/i.test(trimmed)) {
    return { kind: 'package', pattern: trimmed.slice(4).trim() }
  }
  if (/\.exe$/i.test(trimmed)) return { kind: 'process', pattern: trimmed }
  if (
    options?.android &&
    /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+){2,}$/.test(trimmed) &&
    /^(com|org|ru|net|io|dev|app)\./i.test(trimmed)
  ) {
    return { kind: 'package', pattern: trimmed }
  }
  if (/^[a-z]+:\/\//i.test(trimmed)) {
    try {
      trimmed = new URL(trimmed).hostname
    } catch {
      trimmed = trimmed.replace(/^[a-z]+:\/\//i, '').split(/[/?#:]/)[0] ?? trimmed
    }
  }
  trimmed = trimmed.replace(/\/\*+$/, '').replace(/\/+$/, '').trim()
  let isWildcard = false
  if (trimmed.startsWith('*.')) {
    isWildcard = true
    trimmed = trimmed.slice(2)
  } else if (trimmed.startsWith('.')) {
    isWildcard = true
    trimmed = trimmed.slice(1)
  } else if (trimmed.startsWith('*')) {
    isWildcard = true
    trimmed = trimmed.replace(/^\*+\.?/, '')
  }
  trimmed = trimmed.replace(/\*+$/, '').trim()
  if (
    trimmed.includes('/') &&
    !/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(trimmed) &&
    !/^[0-9a-f:]+\/\d{1,3}$/i.test(trimmed)
  ) {
    trimmed = trimmed.split('/')[0] ?? trimmed
  }
  if (!trimmed.includes('[') && trimmed.split(':').length === 2) {
    trimmed = trimmed.replace(/:\d+$/, '')
  }
  trimmed = trimmed.replace(/^\[|\]$/g, '').trim().toLowerCase()
  if (
    !isWildcard &&
    (/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/.test(trimmed) ||
      (trimmed.includes(':') && /^[0-9a-f:]+(?:\/\d{1,3})?$/i.test(trimmed)))
  ) {
    return { kind: 'ip_cidr', pattern: trimmed }
  }
  trimmed = trimmed.replace(/\.+$/, '')
  return { kind: isWildcard ? 'suffix' : 'domain', pattern: trimmed }
}
