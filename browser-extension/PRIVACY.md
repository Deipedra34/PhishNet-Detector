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
