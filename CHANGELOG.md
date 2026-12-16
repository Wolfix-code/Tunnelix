# Changelog

## 2.2.1

### Fixed
- **V2Ray real-delay test** could stop finding working servers partway through a long list. Android
  now uses AndroidLibXrayLite v26.12.11 (one 12-second limit per server, no leftover test instances)
  and frees a stuck test slot after 16 seconds. On the desktop, a test Xray that fails to start is
  retried with other ports instead of marking up to 64 servers as failed, and requests no longer
  block worker threads.
- Testing one server from its menu no longer cancels a running test.

### Changed
- After a real-delay test, the log shows how many servers timed out and how many failed.

## 2.2.0

### New
- **Download speed test** (all platforms, SSTP, L2TP/IPsec, OpenVPN and V2Ray): the *Test* menu, the server menu and the
  V2Ray *Test* menu can measure the real download speed through each server. Servers are tested one at a time for up to
  10 seconds each (Cloudflare speed test, OVH as fallback); the result appears as a *↓ … Mbps* badge and can be used for sorting.
- **Discover → L2TP/IPsec: multi-select import** like MS-SSTP – check boxes, *Select all*, *Unselect all*, *Add selected*
  and *Add all*. Double-click (desktop) adds one server; right-click (desktop) or long-press (Android) still offers *Check active*.
- **Discover → Clear list** on the L2TP/IPsec and OpenVPN tabs too: empty the list, pick another mirror and fetch again.
- **V2Ray QR codes** (all platforms): *Scan QR code* reads share links with the camera (Android) or from
  the screen (Windows); a saved picture or screenshot works too (desktop: also the clipboard). A QR code
  with a subscription address adds the subscription after confirmation. *Show QR code* shares a server.
- **Edit V2Ray servers** (all platforms): *Edit* in the server menu; *Add a server by hand…* creates one without a link.
- **Mirror test** (all platforms): shows which mirrors are available (with response time) or unavailable
  (with the reason); unavailable mirrors can be deleted one by one or all at once.

### Changed
- The VPN Gate fetch ticks only the protocol of the current tab (MS-SSTP, L2TP/IPsec or OpenVPN), unticks the others and
  presses *Refresh Servers List*; the status line and the log now say so.
- `tools/setup-toolchains-linux.sh` installs the .NET 10 SDK.
- Android asks for the camera permission only when the QR scanner is opened.

### Fixed
- Connecting no longer moves the server to the top of the list. The order changes only when you sort or
  move servers yourself; desktop sorting is now a one-time action, as on Android.

## 2.1.1
### Changed

- **Auto-update moved to Settings** (both platforms): a new *Auto-update* section sets one interval (off, 3, 6, 12 or 24 hours) for the V2Ray subscriptions and the mirror list.
- some bug fixed
