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

## Chrome Web Store

### 1. Register as a developer (once)

1. Go to the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole)
   and sign in with the Google account that will own the extension. Consider a
   dedicated account: the owner can't easily be changed later.
2. Accept the developer agreement and pay the **one-time US$5 registration fee**.
3. Fill in the account: publisher name (shown on the listing), and a contact email,
   which must be verified before you can publish.
4. Declare whether you are a **trader** under EU rules. For a free, non-commercial
   open-source project this is usually "non-trader"; traders have to publish contact
   and address details.
5. Make sure the Google account has **2-Step Verification** turned on; publishing
   requires it.

### 2. Upload the package

1. In the dashboard, click **New item** and upload
   `phishnet-extension-v<version>.zip`.
2. The dashboard reads the name, summary (the manifest `description`), version, and
   icons from the zip. If it reports a manifest error, fix it, rebuild, and upload
   again.

### 3. Store listing tab

From [store-listing.md](store-listing.md):

- **Description**: the *Full description* block.
- **Category**: Privacy & Security. **Language**: English. To add Turkish, use the
  *Turkish listing* section (the Turkish summary comes from the package).
- **Store icon**: `store-assets/chrome/store-icon-128.png`.
- **Screenshots**: the three files in `store-assets/screenshots/`, in order.
- **Small promo tile**: `store-assets/chrome/small-promo-440x280.png`.
- **Marquee promo tile**: `store-assets/chrome/marquee-1400x560.png`.
  `large-promo-920x680.png` is there too in case your dashboard still has that field.
- **Official URL / homepage**: https://github.com/Deipedra34/PhishNet-Detector
- **Support URL**: https://github.com/Deipedra34/PhishNet-Detector/issues

### 4. Privacy tab

From the *Chrome Web Store: Privacy practices tab* section of store-listing.md:

- the **single purpose** statement
- a **justification for each permission** (`activeTab`, `storage`, host permissions)
- **Remote code**: "No, I am not using remote code"
- **Data usage**: tick *Web history* and *Authentication information*, leave the
  rest unticked, and certify the three statements
- **Privacy policy URL**: the PRIVACY.md link above

### 5. Distribution tab

- **Payments**: free.
- **Visibility**: *Public*. Choose *Unlisted* for a soft launch: installable by
  link, but not shown in search.
- **Regions**: all regions.

### 6. Submit

1. Click **Submit for review**. Paste the *Test instructions for reviewers* block
   into the test instructions field if the dashboard asks for it (it's on the
   Privacy tab or shown at submission, depending on the dashboard version).
2. You can choose to publish automatically once approved, or to publish by hand
   afterwards.

**Review time:** most extensions are reviewed within a few days, but it can take
up to a few weeks. If it's still pending after three weeks, contact Chrome Web Store
developer support. Promotional images are reviewed separately, usually within a week.
A rejection email says which policy was hit; fix it, rebuild, and resubmit.

## Firefox Add-ons (AMO)

### 1. Create a developer account (once, free)

1. Go to the [Add-on Developer Hub](https://addons.mozilla.org/developers/) and sign
   in with a Mozilla account (create one if needed; it's free).
2. Accept the **Firefox Add-on Distribution Agreement** and the review policies when
   asked, and fill in your developer profile (display name, optional homepage).
3. Turn on two-step authentication for the Mozilla account. AMO requires it for
   submitting add-ons.

### 2. Upload the package

1. Click **Submit a New Add-on**.
2. Choose **On this site** (a listed add-on, published on addons.mozilla.org).
3. Upload the same `phishnet-extension-v<version>.zip`. AMO validates it right away.
   Warnings are fine to read through; errors have to be fixed first.
4. **Compatible platforms**: Firefox for desktop. Leave Android unticked: the
   extension hasn't been tested there, and the manifest sets no Android minimum version.
5. **Source code**: answer **No**. The package is the unminified source, with no
   build step, so AMO doesn't need separate sources.

### 3. Describe the add-on

From [store-listing.md](store-listing.md):

- **Name**: PhishNet Detector (pre-filled from the package).
- **Add-on URL**: AMO suggests one from the name; `phishnet-detector` is fine.
- **Summary**: the *AMO summary* (250 characters at most).
- **Description**: the *Full description* block.
- **Categories**: Privacy & Security.
- **Support email / website**: https://github.com/Deipedra34/PhishNet-Detector/issues
- **License**: MIT License (the repository's license).
- **Privacy policy**: tick *This add-on has a privacy policy* and paste the
  contents of PRIVACY.md.
- **Notes to reviewer**: the *Test instructions for reviewers* block.

AMO lists the data collection the manifest declares (`browsingActivity`) on its own;
there's nothing to fill in for it. After submitting, add the screenshots from
`store-assets/screenshots/` on the listing's **Images** page (the icon comes from the
package), and a Turkish translation from the *Turkish listing* section if you like.

### 4. Review

Every listed add-on gets an automated review when it's uploaded. It's usually
published within hours to a day, and can also be picked for a manual review before
or after publication. New add-ons, especially ones that send data off the device,
can take a few days and sometimes longer. Reviewers may ask questions by email:
reply in the Developer Hub. An AMO rejection says which policy was hit; upload a
fixed version to the same listing.

## Microsoft Edge Add-ons (optional)

The same zip works for Edge. Registering in [Partner Center](https://partner.microsoft.com/dashboard/microsoftedge/)
is free. Create a new extension, upload the zip, and fill in the listing from
store-listing.md (Edge's category for this is also *Privacy & Security*). Edge
reviews usually take a few business days, up to about a week.

## Publishing an update

1. Release a new version as usual (the version in `manifest.json` is bumped together
   with the rest of the project), and tag it.
2. Check out the tag and run `browser-extension/build.sh`.
3. **Chrome**: open the item in the dashboard → **Package** → **Upload new package** →
   **Submit for review**.
4. **AMO**: open the add-on in the Developer Hub → **Upload New Version**, then add
   release notes (the version's section of CHANGELOG.md works well).
5. If a release changes what data is sent or where, update PRIVACY.md and the store
   privacy answers **before** submitting it.

Each store refuses a version number it has already seen, so every upload needs a
new version.

## After the first approval

- Add the store links to `browser-extension/README.md` (*Load the extension*) and
  to the main README's *Browser extension* section, so users can install from the
  stores instead of loading the folder by hand.
- Optionally add the store badges to the main README.
