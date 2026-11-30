# africavpn-feed

This job downloads the public VPN Gate server list, keeps the TCP servers that answer the SSTP opening request, and writes them to a small JSON file, `servers.json`. GitHub Actions runs it twice an hour and publishes the file on the `gh-pages` branch, so the Africa VPN app can download a fresh list without a server of our own. A run that cannot produce a healthy feed (fewer than 10 servers) publishes nothing, so the last good file stays online.

The servers come from [VPN Gate](https://www.vpngate.net/), the academic project of the University of Tsukuba, and from the volunteers who run them. Thank you.

## Feed format

```json
{"v":1,"generated_at":"2026-11-30T12:00:00Z","cert":"<64 hex>","servers":[
 {"h":"219.100.37.5","p":443,"c":"JP","s":2500000,"m":264.0,"ms":310}
]}
```

| Field | Meaning |
| --- | --- |
| `cert` | SHA-256 of the certificate (DER) that most passing servers presented, lower-case hex, empty when no server passed. |
| `h` | IPv4 address from the `remote` line of the server's OpenVPN config. |
| `p` | TCP port from the same line. |
| `c` | Two-letter country code as VPN Gate lists it, upper case (the real exit country can differ; the app checks it after connecting). |
| `s` | VPN Gate's score. |
| `m` | VPN Gate's measured speed in Mbps, one decimal. |
| `ms` | How long the check took from the runner, in milliseconds. |

Servers are sorted by country code, then score from high to low.

## Commands

Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

Build the feed locally:

```bash
python3 build_feed.py --out public/servers.json
```
