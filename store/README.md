# Serve and Protect browser extension — store package

This folder has `serve-and-protect-extension.zip`, the unpacked extension ready to upload to the Chrome Web Store and Microsoft Edge Add-ons.

## Why a store listing is required for automatic install

On current Chrome and Edge for Windows:

- `--load-extension` is ignored or blocked in current stable builds.
- Force-install through policy (`ExtensionInstallForcelist`) works for **store-hosted** extensions, including on a home PC, by writing a machine policy. The browser then shows that it is managed by the organization (this program).
- Self-hosted `.crx` force-install generally requires an HTTPS update URL and, on many consumer systems, a managed or domain-joined device. A local unpacked folder cannot be force-installed through policy.

Until the zip is published and the store IDs are pasted into `BrowserExtensionSetup` (`ChromeStoreId` and `EdgeStoreId`), Serve and Protect registers the policy keys only when those IDs are present. The setup page keeps an **Open extension folder** fallback so the extension can still be loaded unpacked in developer mode.

## Publish

1. Chrome Web Store: upload `serve-and-protect-extension.zip` as a new item, fill in the listing, and submit. Copy the 32-character extension ID.
2. Edge Add-ons: upload the same zip, submit, and copy the Edge extension ID (it can differ from the Chrome ID).
3. Set `BrowserExtensionSetup.ChromeStoreId` and `BrowserExtensionSetup.EdgeStoreId` to those IDs, then ship a new Serve and Protect build.

After that, setup writes:

- `HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist`
- `HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist`

Each value is `{id};{store update URL}`. Chrome or Edge installs the extension on the next browser start.
