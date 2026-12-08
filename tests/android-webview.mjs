import { readFileSync } from 'node:fs'

const port = Number(process.argv[2])
const input = JSON.parse(readFileSync(0, 'utf8'))
const pages = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json()
const app = pages.find(page => page.type === 'page' && page.webSocketDebuggerUrl)
if (!app) throw new Error('HomeProxy WebView is not visible')

async function invoke({ command, data }) {
  const settle = (ms = 80) => new Promise(resolve => setTimeout(resolve, ms))
  if (command === 'ui-connect') {
    let field = document.querySelector('input[type=password]')
    if (!field) {
      const subBtn = [...document.querySelectorAll('button')].find(item => item.textContent.includes('По подписке'))
      subBtn?.click()
      for (let i = 0; i < 20 && !field; i++) {
        await settle(50)
        field = document.querySelector('input[type=password]')
      }
    }
    if (!(field instanceof HTMLInputElement) || !field.form) throw new Error('Pairing screen is missing')
    field.value = data.link
    field.dispatchEvent(new Event('input', { bubbles: true }))
    await settle(30)
    field.form.requestSubmit()
    return true
  }
  if (command === 'ui-text') return document.body.innerText
  if (command === 'ui-updates') {
    const tab = [...document.querySelectorAll('nav button')].find(item => item.textContent.includes('Настройки'))
    if (!tab || tab.disabled) return false
    tab.click()
    await settle()
    const sub = [...document.querySelectorAll('[role="tab"]')].find(item => item.textContent.includes('Обновления'))
    sub?.click()
    await settle()
    return true
  }
  if (command === 'ui-vpn-policy') {
    const tab = [...document.querySelectorAll('nav button')].find(item => item.textContent.includes('Настройки'))
    tab?.click()
    await settle()
    return document.body.innerText
  }
  if (command === 'ui-vpn-settings') {
    const tab = [...document.querySelectorAll('nav button')].find(item => item.textContent.includes('Настройки'))
    tab?.click()
    await settle()
    const button = [...document.querySelectorAll('button')].find(item => item.textContent.includes('Настройки VPN'))
    if (!button || button.disabled) return false
    button.click()
    return true
  }
  if (command === 'ui-apps') {
    const tab = [...document.querySelectorAll('nav button')].find(item => item.textContent.includes('Ресурсы'))
    if (!tab) return false
    tab.click()
    await settle()
    const addBtn = [...document.querySelectorAll('button')].find(item => item.textContent.includes('Добавить ресурс'))
    addBtn?.click()
    await settle()
    return true
  }
  if (command === 'ui-package') {
    const items = document.querySelectorAll('.app-pick')
    const item = [...items].find(button => button.querySelector('.app-path')?.textContent === data.package)
    if (!item || item.disabled || !item.querySelector('img')?.naturalWidth) return false
    const text = item.innerText
    item.click()
    await settle(150)
    return text
  }
  if (command === 'ui-group-route') {
    const tab = [...document.querySelectorAll('nav button')].find(item => item.textContent.includes('Ресурсы'))
    tab?.click()
    await settle()
    const trigger = [...document.querySelectorAll('.res-trigger')].find(el => el.innerText.includes(data.name))
    if (!trigger) return false
    if (!trigger.closest('div')?.parentElement?.querySelector('.res-body')) {
      trigger.click()
      await settle()
    }
    const body = trigger.closest('div')?.parentElement?.querySelector('.res-body')
    const btn = [...(body?.querySelectorAll('button.route-choice') ?? [])].find(b => b.textContent.trim() === data.label)
    if (!btn || btn.disabled) return false
    btn.click()
    await settle(100)
    return true
  }
  if (command === 'ui-mode') {
    const tab = [...document.querySelectorAll('nav button')].find(item => item.textContent.includes('Главная'))
    tab?.click()
    await settle()
    const btn = [...document.querySelectorAll('.mode-box .hp-segmented button, .hero-mode button')].find(b => b.textContent.trim() === data.mode)
    if (!btn || btn.disabled) return false
    btn.click()
    await settle(100)
    return true
  }
  if (command === 'ui-app-search') {
    const field = document.querySelector('dialog input[type=search]')
    if (!field) return false
    field.value = data.query
    field.dispatchEvent(new Event('input', { bubbles: true }))
    return true
  }
  if (command === 'ui-exclusions') {
    const tab = [...document.querySelectorAll('nav button')].find(item => item.textContent.includes('Настройки'))
    tab?.click()
    await settle()
    const details = [...document.querySelectorAll('details')].find(d => d.textContent.includes('Исключения из VPN'))
    if (!details) return ''
    if (!details.open) {
      details.open = true
      await settle()
    }
    return details.innerText
  }
  if (command === 'ui-exclusion-change') {
    const details = [...document.querySelectorAll('details')].find(d => d.textContent.includes('Исключения из VPN'))
    if (details && !details.open) details.open = true
    const button = [...(details?.querySelectorAll('button') ?? [])].find(item =>
      item.textContent.trim() === (data.excluded ? 'Исключить' : 'Вернуть') &&
      item.parentElement?.innerText.includes(data.package)
    )
    if (!button || button.disabled) return false
    button.click()
    return true
  }
  if (command === 'ui-vpn') {
    const label = data.enabled ? 'Включить' : 'Выключить'
    const button = document.querySelector(`button[aria-label="${label}"]`)
    if (!button || button.disabled) return false
    button.click()
    return true
  }
  return window.__TAURI_INTERNALS__.invoke('agent_command', { command, data })
}

const socket = new WebSocket(app.webSocketDebuggerUrl)
const result = new Promise((resolve, reject) => {
  socket.addEventListener('open', () => socket.send(JSON.stringify({
    id: 1,
    method: 'Runtime.evaluate',
    params: { expression: '(' + invoke.toString() + ')(' + JSON.stringify(input) + ')', awaitPromise: true, returnByValue: true }
  })), { once: true })
  socket.addEventListener('error', () => reject(new Error('WebView debug connection failed')), { once: true })
  socket.addEventListener('message', ({ data }) => {
    const reply = JSON.parse(data)
    if (reply.id !== 1) return
    const failure = reply.result?.exceptionDetails
    if (reply.error || failure) {
      reject(new Error(failure?.exception?.description ?? failure?.exception?.value ?? reply.error?.message ?? 'Android command failed'))
    }
    else resolve(reply.result.result.value)
  })
})
const timer = setTimeout(() => socket.close(), input.command === 'update-install' ? 195000 : 25000)
try { process.stdout.write(JSON.stringify(await result)) }
finally { clearTimeout(timer); socket.close() }
