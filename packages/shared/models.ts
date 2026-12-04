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
