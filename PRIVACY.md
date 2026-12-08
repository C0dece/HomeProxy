# Privacy Policy — HomeProxy Browser

Last updated: 2026-12-09

HomeProxy Browser is an open-source browser extension (`https://github.com/C0dece/HomeProxy`) for routing websites through your local HomeProxy desktop agent or your own self-hosted proxy server.

## Data Collection

HomeProxy Browser **does not** collect, store, sell, or share any personal data, browsing history, telemetry, or analytics with the developer or any third parties.

## Local Storage & Network Requests

- **Local settings and routing rules** (domain rules, proxy mode, and connection state) are stored locally in the browser (`chrome.storage.local`).
- **Network communication** happens only with endpoints explicitly configured by the user:
  - the local HomeProxy desktop agent on `127.0.0.1` (when using Agent mode), or
  - the user's own HomeProxy / proxy server (when using Subscription or Standalone mode).

## Permissions Usage

- `proxy`: Configures browser PAC proxy rules so only user-selected domains are routed through the proxy.
- `webRequest`, `webRequestAuthProvider`, `host_permissions` (`http://*/*`, `https://*/*`): Identifies failed or blocked page resource domains to help users create routing rules and supplies proxy authentication credentials configured by the user.
- `declarativeNetRequestWithHostAccess`: Enforces user-configured domain block rules locally in the browser.
- `storage`, `alarms`, `activeTab`: Saves local extension settings, runs periodic sync with the user's agent/server, and displays the active tab's hostname in the popup.

## Contact

For questions or security reports, open an issue at `https://github.com/C0dece/HomeProxy/issues`.
