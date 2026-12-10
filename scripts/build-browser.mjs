import { createPublicKey } from 'node:crypto'
import { build } from 'esbuild'
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises'

const storeBuild = process.argv.includes('--store')
const from = new URL('../apps/browser-extension/', import.meta.url)
const output = new URL(storeBuild ? '../dist/browser-store/' : '../dist/browser/', import.meta.url)
await mkdir(output, { recursive: true })
await build({
  entryPoints: ['background', 'popup'].map(name => new URL(name + '.ts', from).pathname.replace(/^\/(?=[A-Za-z]:)/, '')),
  outdir: output.pathname.replace(/^\/(?=[A-Za-z]:)/, ''),
  bundle: true,
  format: 'esm',
  target: 'chrome124'
})
await Promise.all(['popup.html', 'popup.css'].map(name => copyFile(new URL(name, from), new URL(name, output))))
const manifest = JSON.parse(await readFile(new URL('manifest.json', from), 'utf8'))
let releaseVersion = process.env.HOMEPROXY_RELEASE_VERSION?.trim()
if (!releaseVersion) {
  try {
    releaseVersion = (await readFile(new URL('../VERSION', import.meta.url), 'utf8')).trim()
  } catch { /* optional VERSION file */ }
}
if (releaseVersion) {
  if (!/^\d+\.\d+\.\d+$/.test(releaseVersion)) throw new Error(`Invalid version: ${releaseVersion}`)
  manifest.version = releaseVersion
}
if (!storeBuild) {
  if (process.env.HOMEPROXY_BROWSER_UPDATE_URL) manifest.update_url = process.env.HOMEPROXY_BROWSER_UPDATE_URL
  let publicKey = process.env.HOMEPROXY_BROWSER_PUBLIC_KEY?.trim()
  if (!publicKey) {
    try {
      const pem = await readFile(new URL('../keys/browser-private.pem', import.meta.url))
      publicKey = createPublicKey(pem).export({ type: 'spki', format: 'der' }).toString('base64')
    } catch { /* optional local signing key */ }
  }
  if (publicKey) manifest.key = publicKey
} else {
  delete manifest.key
  delete manifest.update_url
  delete manifest.minimum_chrome_version
  manifest.icons = { '64': 'icon-64.png', '128': 'icon-128.png' }
}
await writeFile(new URL('manifest.json', output), JSON.stringify(manifest, null, 2) + '\n')
await copyFile(new URL('../packages/ui/theme.css', import.meta.url), new URL('theme.css', output))
await copyFile(new URL('../apps/client/src-tauri/icons/icon.png', import.meta.url), new URL('icon.png', output))
