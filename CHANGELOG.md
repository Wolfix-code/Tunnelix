# Changelog

## 2.3.1

### Fixed
- **WireGuard: connected but no internet.** Configs without a `DNS =` line (most shared `wireguard://` links,
  e.g. the public lists in Discover) left the tunnel without a DNS server, so websites did not load. Such configs
  now use Cloudflare DNS (1.1.1.1 / 1.0.0.1), and the *Custom DNS* setting now also applies to WireGuard.
- **WireGuard data check.** After the handshake Tunnelix sends a DNS query and a ping through the tunnel. When
  nothing comes back it retries once with a new handshake and then reports that the network drops WireGuard data
  to this endpoint, instead of showing *Connected* with no traffic. Tests, the Discover list test and the
  WARP generator use the same check (*works · 120 ms*, or *handshake only – no data*).
- **Quad9** is now reached over DNS-over-TLS (`tls://9.9.9.9`) on the desktop as well, like on Android. Existing
  server lists get the entry once.
- Two `wireguard://` links stuck together without a line break are now read as two configs.
- Desktop: on smaller windows the IP scanner's results table slid over the options; the page now grows
  and scrolls instead.
- Desktop: dialogs taller than the screen (the WireGuard editor) now scroll, with Save / Cancel always visible.
- Desktop: the encrypted-DNS switches no longer overlap the server list on narrow windows; the server list
  shows all seven default entries.

### Changed
- **IP scanner – WireGuard mode**: endpoints that answer the handshake also get the data check; the *Data*
  column shows the round trip or ✗ (handshake only). *Only working* hides endpoints without data, and the
  speed test takes endpoints that pass data first.
- Discover → WireGuard: the action bar is hidden until lists are fetched; tested configs are sorted
  working → handshake only → untested.
- DoH test results show the provider (Cloudflare, Google, Quad9, OpenDNS, AdGuard).
- Desktop: scanner texts and tooltips match the mode (WireGuard / CDN); the WireGuard editor shows that an empty
  DNS field means 1.1.1.1.

## 2.3.0

### New
- **WireGuard** (all platforms) with Tunnelix's own engine – no driver, no external library, no system VPN profile.
  Import `.conf` files (several at once), `wireguard://` links (paste) and QR codes; export as `.conf`, link or QR code.
  The editor covers every field (private key with *Generate*, address, DNS, MTU, peer key, preshared key, endpoint,
  allowed IPs, keepalive) plus anti-filter options: Cloudflare WARP *reserved* bytes, noise packets before each
  handshake (`wnoise`) and AmneziaWG (Jc/Jmin/Jmax, S1/S2, H1–H4, I1–I5). Test connection and download speed test
  work as for the other protocols.
- **Discover → WireGuard**: *Generate & add* creates a free Cloudflare WARP config (optional WARP+ key, choice of
  endpoint and port). The private key is created on the device; Cloudflare only receives the public key. Public
  `wireguard://` lists from GitHub can be fetched, tested by handshake and added with multi-select; *Clear list* empties them.
- **Encrypted DNS for servers** (Settings): server names are resolved over DNS-over-HTTPS / DNS-over-TLS when the
  system DNS fails or returns a filtered address (*Auto*), for every name (*Always*) or never (*Off*). It can be turned
  on or off for SSTP, L2TP/IPsec, OpenVPN, V2Ray and WireGuard separately. The server list (Cloudflare, Google, Quad9,
  OpenDNS, AdGuard by default) is editable and has a *Test* button. The original name stays as TLS SNI / Host header.
- **IP scanner** (new page, last in the navigation): finds working IPs in CDN ranges (Cloudflare, Fastly, Gcore,
  CloudFront presets) or any list of CIDRs, ranges, single IPs and IPv6 – pasted, from a file or a URL, and saved as
  named lists. Stages: TCP → TLS / HTTP with your SNI → real delay through a V2Ray config → optional speed test.
  Results can be sorted, copied, exported (CSV / TXT), turned into servers (*Name @ IP*, added at the end of the list)
  or used as a config's address. Open it from a V2Ray server's menu to fill in SNI, Host and port.
- **IP scanner – WireGuard mode**: finds Cloudflare WARP addresses and ports that answer a real WireGuard handshake on
  your network; a result can become a new server or the endpoint of an existing one.

### Changed
- `wireguard://` links are no longer counted as unsupported; pasted or scanned in the V2Ray tab they go to the
  WireGuard list.
- The V2Ray ping, real-delay and speed tests and the connection use the encrypted DNS setting.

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
