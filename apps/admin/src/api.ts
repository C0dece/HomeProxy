import { invoke, isTauri } from '@tauri-apps/api/core'
import type { Rule, ServiceGroup } from '../../../packages/shared/models'

export type User = { id: string; name: string; canEditGlobal?: boolean }
export type Proxy = { id: string; name: string; host: string; port: number; tls: number; headers?: Record<string, string> }
export type Device = {
  id: string; userId: string; label: string; transport: string; ackRevision: number; status: string; seen: number; expires: number
  linkType?: 'permanent' | 'temp'
  linkDurationSec?: number
  accessExpires?: number
  accessEnabled?: boolean
  expired?: boolean
  closedReason?: string
  closedAt?: number
  canEditGlobal?: boolean
  universal?: boolean
  subUrl?: string
  subActive?: boolean
  platform?: 'windows' | 'android' | 'browser' | 'ios' | ''
  installedVersion?: string
  reportedAt?: number
  online?: boolean
  activeConnections?: number
}
export type Event = { revision: number; event: string; time: number }
export type UpdatePolicy = { managed: boolean; paused: boolean }
export type UpdateEntry = {
  startedAt: number
  finishedAt: number
  outcome: 'installed' | 'no-update' | 'completed' | 'failed' | 'paused'
  phase: 'prerequisites' | 'recovery' | 'apply' | 'policy'
  version?: string
  exitCode?: number
}
export type ServerUpdateCheck = {
  current: string
  dbSchema?: number
  latest?: string
  available: boolean
  canApply: boolean
  notes?: string
  releaseUrl?: string
  reason?: string
}
export type State = {
  revision: number
  users: User[]
  devices: Device[]
  proxies: Proxy[]
  routes: { userId: string; proxyId: string; priority: number }[]
  rules: Rule[]
  groups: ServiceGroup[]
  audit: Event[]
}

const errors: Record<string, string> = {
  update_policy_disabled: 'Управление автообновлением на сервере отключено.',
  update_policy_unavailable: 'Не удалось сохранить политику обновлений.',
  server_update_unavailable: 'Обновление из панели недоступно: рядом с сервером нет homeproxy-verify-release.exe или release-public.pem.',
  update_check_failed: 'Не удалось проверить релиз на GitHub.',
  no_update_available: 'На сервере уже установлена актуальная совместимая версия.',
  update_launch_failed: 'Не удалось запустить процесс обновления сервера.',
  unauthorized: 'Проверьте ключ администратора.',
  name_taken: 'Это имя уже используется.',
  proxy_unreachable: 'Контрольный запрос через прокси не прошёл. Проверьте адрес, учётные данные и заголовки.',
  invalid_proxy: 'Проверьте адрес, порт, учётные данные и заголовки.',
  invalid_rule: 'Проверьте шаблон и действие правила.',
  invalid_group: 'Проверьте название группы, маршрут и записи.',
  invalid_invite: 'Проверьте название устройства и срок действия ссылки.',
  invalid_device: 'Проверьте имя устройства и срок действия ссылки.',
  invalid_name: 'Укажите имя пользователя.',
  rule_conflict: 'Пока вы редактировали правило, оно изменилось. Обновите панель.',
  group_conflict: 'Пока вы редактировали группу, она изменилась. Обновите панель.',
  forbidden_group: 'Недостаточно прав для изменения общих ресурсов.',
  not_found: 'Запись не найдена. Обновите панель.',
  invalid_network_mode: 'Некорректный режим сетевого доступа.',
  invalid_public_url: 'Укажите корректный HTTPS Public URL (например, https://myhome.ddns.net:8443).',
  invalid_api_port: 'Порт API должен быть от 1 до 65535.',
  invalid_tunnel_host: 'Укажите корректный хост или домен для туннеля.',
  invalid_tunnel_port: 'Порт туннеля должен быть от 1 до 65535.',
  invalid_ddns_url: 'DDNS URL должен начинаться с https://.',
  invalid_reality_handshake: 'Проверьте Reality SNI, хост и порт маскировки (handshake).',
  invalid_probe_url: 'Проверьте HTTPS URL проверки узлов.',
  https_probe_required: 'В рабочем режиме URL проверки должен начинаться с https://.',
  loopback_handshake_required: 'В режиме отладки handshake должен использовать loopback IP.',
  invalid_destination_dns: 'DNS назначения требует публичный IP и корректное TLS-имя.',
  core_config_rejected: 'sing-box отклонил новые параметры ядра. Прежняя конфигурация сохранена.',
  invalid_autobackup_dir: 'Выберите папку для сохранения автобэкапов.',
  autobackup_failed: 'Не удалось сохранить автобэкап в выбранную папку.',
  invalid_backup_file: 'Некорректный файл резервной копии.'
}

export function isDesktopGui(): boolean {
  return isTauri()
}

export async function ensureDesktopServer(): Promise<{ started: boolean; token: string }> {
  return invoke<{ started: boolean; token: string }>('ensure_server_started')
}

export type HealthBody = { version: string; api: number; dbSchema: number; pid?: number }
export type ServerGuiSettings = {
  autostart: boolean
  startMinimized: boolean
  autoRestart: boolean
  serverDir: string
}

export async function getServerGuiSettings(): Promise<ServerGuiSettings> {
  return invoke<ServerGuiSettings>('server_gui_settings_get')
}

export async function setServerGuiSettings(patch: Partial<Pick<ServerGuiSettings, 'autostart' | 'startMinimized' | 'autoRestart'>>): Promise<ServerGuiSettings> {
  return invoke<ServerGuiSettings>('server_gui_settings_set', { data: patch })
}

export type LocalLinkResult = {
  status: 'linked_local' | 'already_linked_local' | 'linked_remote'
  deviceId?: string
  serverUrl?: string
  agentStatus?: unknown
}

export async function restartDesktopServer(): Promise<{ restarted: boolean; token: string }> {
  return invoke<{ restarted: boolean; token: string }>('server_restart')
}

export async function stopDesktopServer(): Promise<void> {
  return invoke<void>('server_stop')
}

export async function linkLocalAgent(force = false): Promise<LocalLinkResult> {
  return invoke<LocalLinkResult>('link_local_agent', { force })
}

export async function openServerFolder(): Promise<void> {
  return invoke<void>('open_server_folder')
}

export type NetworkDiagnosis = {
  lanIps: string[]
  hostname: string
  publicIp?: string
  routerWanIp?: string
  natType: 'public' | 'cgnat' | 'unknown'
  upnpAvailable: boolean
  upnpMappedPorts?: number[]
  upnpError?: string
  apiPort: number
  tunnelPort: number
  effectivePublicUrl: string
  effectiveTunnelHost: string
  effectiveTunnelPort: number
  recommendedMode: 'lan' | 'upnp' | 'direct'
  lastDdnsAt?: number
  lastDdnsError?: string
}

export type NetworkConfig = {
  mode: 'lan' | 'direct' | 'upnp'
  upnpEnabled: boolean
  publicUrl: string
  apiPort: number
  tunnelHost: string
  tunnelPort: number
  ddnsUrl: string
  restartRequired?: boolean
  diagnosis: NetworkDiagnosis
}

export type AutoBackupConfig = {
  enabled: boolean
  dir: string
  intervalHours: number
  keepCount: number
  lastBackupAt?: number
  lastFile?: string
  lastError?: string
}

export type BackupBundleResult = {
  file: string
  path: string
  size: number
  revision: number
}

export type ServerFirewallStatus = {
  allowed: boolean
  apiPort: number
  tunnelPort?: number | null
}

export type ServerCoreSettings = {
  logLevel: 'disabled' | 'error' | 'warn' | 'info' | 'debug'
  allowUdp: boolean
  dnsCacheCapacity: number
  tcpKeepAliveSec: number
  tcpKeepAliveIntervalSec: number
  connectTimeoutSec: number
  tcpFastOpen: boolean
  destinationDns: { address: string; serverName: string } | null
  serverName: string
  handshakeHost: string
  handshakePort: number
  probeUrl: string
  tunnelPort?: number
  loopbackDev?: boolean
}

export async function getCoreSettings(token: string): Promise<ServerCoreSettings> {
  return admin<ServerCoreSettings>(token, 'core-settings')
}

export async function saveCoreSettings(token: string, payload: Omit<ServerCoreSettings, 'tunnelPort' | 'loopbackDev'>): Promise<ServerCoreSettings> {
  return admin<ServerCoreSettings>(token, 'core-settings', 'PUT', payload)
}

export async function pickFolder(): Promise<string | null> {
  return invoke<string | null>('pick_folder')
}

export async function pickBackupFile(): Promise<string | null> {
  return invoke<string | null>('pick_backup_file')
}

export async function saveBackupFile(defaultName: string): Promise<string | null> {
  return invoke<string | null>('save_backup_file', { defaultName })
}

export async function exportServerBundle(destPath: string): Promise<BackupBundleResult> {
  return invoke<BackupBundleResult>('export_server_bundle', { destPath })
}

export async function restoreServerBundle(bundlePath: string): Promise<{ restored: boolean; token?: string; linkError?: string | null }> {
  return invoke('restore_server_bundle', { bundlePath })
}

export async function getServerFirewallStatus(): Promise<ServerFirewallStatus> {
  return invoke<ServerFirewallStatus>('server_firewall_status')
}

export async function allowServerFirewall(): Promise<boolean> {
  return invoke<boolean>('server_firewall_allow')
}

export async function fetchHealth(): Promise<{ ok: boolean; status: number; body: HealthBody | null }> {
  if (isDesktopGui()) {
    return invoke<{ ok: boolean; status: number; body: HealthBody | null }>('server_health')
  }
  const res = await fetch('/healthz', { signal: AbortSignal.timeout(2000) })
  const body = res.ok || res.status === 503 ? await res.json() : null
  return { ok: res.ok, status: res.status, body }
}

export async function checkPublicServerUpdate(): Promise<ServerUpdateCheck> {
  if (isDesktopGui()) {
    return admin<ServerUpdateCheck>('', 'public/updates/check')
  }
  const res = await fetch('/api/v1/updates/check', {
    redirect: 'error',
    signal: AbortSignal.timeout(15_000)
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw Object.assign(
      new Error(errors[data?.error] ?? 'Войдите с ключом доступа, чтобы проверить обновления'),
      { code: data?.error ?? 'http_error', status: res.status }
    )
  }
  return data as ServerUpdateCheck
}

export async function applyPublicServerUpdate(): Promise<{ started: boolean; target?: string }> {
  if (isDesktopGui()) {
    return admin<{ started: boolean; target?: string }>('', 'public/updates/apply', 'POST')
  }
  const res = await fetch('/api/v1/updates/apply', {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(25_000)
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    throw Object.assign(
      new Error(errors[data?.error] ?? 'Операция не завершилась. Проверьте сервер.'),
      { code: data?.error ?? 'http_error', status: res.status }
    )
  }
  return data as { started: boolean; target?: string }
}

export async function admin<T>(token: string, path: string, method = 'GET', body?: object): Promise<T> {
  if (isDesktopGui()) {
    const res = await invoke<{ status: number; body: { error?: string } & T }>('server_api', {
      token,
      path,
      method,
      body: body ?? null
    })
    if (res.status === 204) return undefined as T
    if (res.status < 200 || res.status >= 300) {
      const errCode = res.body?.error
      throw new Error((errCode && errors[errCode]) ?? 'Операция не завершилась. Проверьте сервер.')
    }
    return res.body
  }
  const res = await fetch('/api/v1/admin/' + path, {
    method,
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    ...(body ? { body: JSON.stringify(body) } : {}),
    redirect: 'error',
    signal: AbortSignal.timeout(25_000)
  })
  if (res.status === 204) return undefined as T
  const data = await res.json()
  if (!res.ok) throw new Error(errors[data.error] ?? 'Операция не завершилась. Проверьте сервер.')
  return data
}
