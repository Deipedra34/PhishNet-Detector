# PhishNet Detector browser extension: privacy policy

Effective date: 2026-12-19

This policy covers the PhishNet Detector browser extension for Chrome, Edge, and
Firefox, as published on the Chrome Web Store and addons.mozilla.org. The extension is
open source; everything it does can be checked in the
[`browser-extension/`](https://github.com/Deipedra34/PhishNet-Detector/tree/main/browser-extension)
folder of this repository.

**In short:** the extension sends the address of a page you choose to check to the
PhishNet Detector server *you* configure, and nowhere else. The developer receives
nothing. There is no analytics, tracking, or advertising.

## What data the extension processes

| Data | When | Why |
| --- | --- | --- |
| The address (URL) of the current tab | Only when you click the PhishNet toolbar icon on that tab | It's what gets checked for phishing |
| The API address you enter in the options | When you save it or test the connection | To know where to send the check |
| The API key you enter in the options | With every request to your server | Your server requires it to accept requests |
| Your interface language choice | When you open the popup or options | To show the extension, and ask the server to answer, in that language |

The extension does **not** read page content, form fields, passwords, cookies, your
browsing history, bookmarks, or other tabs. It has no content script and no background
script, so it does nothing while you browse; it only runs while its popup or options
page is open.

## Where the data goes

When you click the icon, the extension sends one request to the **PhishNet Detector API
address set in its options**: a `POST /api/scan/url` with the page address, your API key
in the `X-API-Key` header, and your language in the `Accept-Language` header. **Test
connection** in the options calls `GET /api/health` and `GET /api/auth/check` on the
same address. No cookies or other browser credentials are sent with these requests.

That server is software you run yourself: by default `http://localhost:8080` on your
own computer, or any other address you enter. It is not operated by the developer of
the extension, and the developer has no access to it or to anything sent to it.

The extension makes no other network requests. Specifically:

- no analytics, telemetry, crash reporting, or usage statistics
- no advertising or tracking of any kind
- no requests to the developer, to the browser stores, or to any third-party service

## What the extension stores

Only its settings: the API address, the API key, and the language choice. They are kept
in the browser's local extension storage (`storage.local`) on your device and are not
synced to other devices or sent anywhere except as described above.

The extension keeps **no scan history and no record of the pages you check**. Each
result is shown in the popup and discarded when the popup closes.

## Your PhishNet server

What happens to a page address after it reaches your server depends on how you run
PhishNet Detector, which is under your control. By default, `phishnet serve` records
each scan in its local scan history database on the machine it runs on; start it with
`--no-history-db` to turn that off. See the
[project README](https://github.com/Deipedra34/PhishNet-Detector#scan-history) for
details. Depending on its configuration, the server may also look up the checked
domain, for example with WHOIS or threat feeds; those lookups are made by your server,
not by the extension.

## Permissions

| Permission | What it's used for |
| --- | --- |
| `activeTab` | Read the address of the current tab, only after you click the icon |
| `storage` | Keep the settings listed above on your device |
| Host access to `localhost` and `127.0.0.1` | Reach a PhishNet server on your own computer |
| Optional host access | Asked for one host at a time, only when you save a server address on another host |

## Sharing and sale of data

The developer collects no data from the extension, so there is nothing to share, sell,
or transfer. Data is never used for advertising, profiling, creditworthiness, or any
purpose other than the phishing check you ask for.

## Removing your data

- To delete all stored settings, remove the extension: the browser deletes its storage
  on uninstall.
- To delete just the API key, clear the **API key** box in the options and click
  **Save**. **Reset to default** puts the API address back to `http://localhost:8080`.
- Scan history kept by your PhishNet server is deleted on that server (for example by
  removing its history database file).

## Children

The extension is a security tool for general audiences. It collects no personal
information from anyone, including children.

## Changes to this policy

Changes are made in this file, and its history is public in the repository. The
effective date above is updated when the policy changes. A change that affects what
data is sent or where would come with a new extension version and be described in the
[changelog](https://github.com/Deipedra34/PhishNet-Detector/blob/main/CHANGELOG.md).

## Contact

Questions about this policy: open an issue at
https://github.com/Deipedra34/PhishNet-Detector/issues.
