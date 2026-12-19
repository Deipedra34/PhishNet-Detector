# Store listing copy

Text and answers to paste into the Chrome Web Store and addons.mozilla.org (AMO)
dashboards. PUBLISHING.md says where each part goes.

## Name

PhishNet Detector

## Short description

Chrome Web Store summary, at most 132 characters. The store reads it from the manifest's
`description` (`extDescription` in `_locales/*/messages.json`), so it can't be typed
into the dashboard. Change it there if you want different wording.

> Checks the page you're on with your own PhishNet Detector API (phishnet serve) and shows its phishing risk score.

(113 characters. Turkish, from `_locales/tr/messages.json`, is 119 characters.)

## AMO summary

At most 250 characters. AMO fills it in from the manifest too, but you can edit it on
the listing.

> One-click phishing check for the page you're on, scored by your own self-hosted PhishNet Detector server. Shows the risk level, a 0-100 score, and the reasons. No tracking: the page address goes only to the server you configure.

(228 characters.)
