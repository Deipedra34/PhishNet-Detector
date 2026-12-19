# Publishing the browser extension

How to publish the extension to the **Chrome Web Store** and **Firefox Add-ons**
(addons.mozilla.org, "AMO"). Everything that can live in the repository is ready:

| What | Where |
| --- | --- |
| The package to upload (same zip for both stores) | `./build.sh` makes `dist/phishnet-extension-v<version>.zip` |
| Listing text, permission justifications, reviewer notes | [store-listing.md](store-listing.md) |
| Privacy policy | [PRIVACY.md](PRIVACY.md) |
| Screenshots (1280x800) | `store-assets/screenshots/` |
| Chrome store icon and promo tiles | `store-assets/chrome/` |

What's left is done by hand in each store's dashboard, as described below: creating
the developer accounts, uploading, filling in the forms, and submitting for review.

## Before you start

1. **Build the package** from a clean checkout of the version you're publishing:

   ```bash
   git checkout v3.4.0          # the release tag
   browser-extension/build.sh
   ```

   It prints the zip's path, version, and SHA-256. Upload exactly that file.
2. **Try the zip** before uploading: unzip it to a temporary folder and load that
   folder as an unpacked extension (Chrome: `chrome://extensions` → Developer mode →
   **Load unpacked**; Firefox: `about:debugging` → **Load Temporary Add-on**, pick
   its `manifest.json`). Open a page, click the icon, and check the popup and the
   options page work against a running `phishnet serve`.
3. **Check the privacy policy link** works:
   https://github.com/Deipedra34/PhishNet-Detector/blob/main/browser-extension/PRIVACY.md
   (it has to be live on `main` before you submit).
4. Keep [store-listing.md](store-listing.md) open: the dashboards ask for its
   sections one by one.
