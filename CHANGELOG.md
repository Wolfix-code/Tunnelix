# Changelog

## Unreleased

### New
- **Download speed test** (all platforms, SSTP, L2TP/IPsec, OpenVPN and V2Ray): the *Test* menu, the server menu and the
  V2Ray *Test* menu can measure the real download speed through each server. Servers are tested one at a time for up to
  10 seconds each (Cloudflare speed test, OVH as fallback); the result appears as a *↓ … Mbps* badge and can be used for sorting.
- **Discover → L2TP/IPsec: multi-select import** like MS-SSTP – check boxes, *Select all*, *Unselect all*, *Add selected*
  and *Add all*. Double-click (desktop) adds one server; right-click (desktop) or long-press (Android) still offers *Check active*.
- **Discover → Clear list** on the L2TP/IPsec and OpenVPN tabs too: empty the list, pick another mirror and fetch again.

### Changed
- The VPN Gate fetch ticks only the protocol of the current tab (MS-SSTP, L2TP/IPsec or OpenVPN), unticks the others and
  presses *Refresh Servers List*; the status line and the log now say so.
- `tools/setup-toolchains-linux.sh` installs the .NET 10 SDK.

## 2.1.1
### Changed

- **Auto-update moved to Settings** (both platforms): a new *Auto-update* section sets one interval (off, 3, 6, 12 or 24 hours) for the V2Ray subscriptions and the mirror list.
- some bug fixed
