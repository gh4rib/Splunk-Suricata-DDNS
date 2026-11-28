# DDNS detection rules - rev 2

Dynamic DNS (DDNS) and "expose localhost" services: No-IP, DuckDNS, ChangeIP, Dynu, vendor DDNS
(Synology, QNAP, Hikvision ...), ngrok, Cloudflare quick tunnels, localtunnel, and so on.
Suricata 6 and 7, Lua rules. Separate from the DNS tunnel / anomaly rules. Sids 1000301-1000312.

Tested on Suricata 7.0.3 and 6.0.4. All 17 test hosts raised exactly the expected alert, once each. Seven look-alikes stayed silent:
- DDNS on DNS port 5300, TLS 8443 and HTTP 8080
- an approved exception host, on DNS and TLS
- normal sites (www.example.com) on DNS, TLS and HTTP
- three repeat TLS connections within 10 minutes (no second alert)

## Ports: is 80 / 443 enough?

80 and 443 are enough for the **web** side, so the TLS and HTTP rules now run only there. They are not
enough on their own: DDNS names are used on many other ports. Some examples:

- remote-access trojans (njRAT 5552 / 1177, Remcos 2404, DarkComet 1604)
- cameras and DVRs (8000, 37777)
- NAS (5000 / 5001)
- RDP 3389 and SSH

Every one of those connections starts with a DNS lookup on port 53, so the DNS rules stay on and catch them
whatever port follows. The answer rule (1000306) gives you the IP addresses, so you can see the connection
in your flow logs.

| Rules | Protocol | Port | Sees |
|---|---|---|---|
| 1000301-1000306 | DNS | 53 only | every DDNS lookup, whatever port the connection then uses |
| 1000307, 1000309, 1000311 | TLS | 443 only | server name (SNI) in the ClientHello |
| 1000308, 1000310, 1000312 | HTTP | 80 only | Host header, and the update request |

To run DDNS on 80 / 443 only, comment out 1000301-1000306. You will then miss DDNS traffic on every other port, and DNS tunnels under DDNS names (1000305).

## Files

| File | Goes to |
|---|---|
| local-ddns.rules | rule-files in suricata.yaml |
| ddns_lib.lua + the 12 ddns_*.lua wrappers | the default-rule-path directory, all together (wrappers load ddns_lib.lua from their own folder) |
| ddns-domains.txt | /etc/suricata/ddns-domains.txt (484 zones: ddns 402, expose 29, device 29, update 24) |
| ddns-exceptions.txt | /etc/suricata/ddns-exceptions.txt (your approved hosts) |

New wrappers in rev 2: ddns_sni_expose.lua, ddns_sni_update.lua, ddns_http.lua, ddns_http_expose.lua,
ddns_http_update.lua.

## Install

```yaml
rule-files:
  - local-ddns.rules
security:            # Suricata 7.0.3 and later only
  lua:
    allow-rules: true
outputs:
  - eve-log:
      types:
        - alert:
            metadata: yes    # default; puts the ddns_* fields in the alert
```

```
suricata -T -c /etc/suricata/suricata.yaml
```

## Rules

| SID | Fires on | Priority |
|---|---|---|
| 1000301 | DNS query for a public DDNS host | 2 |
| 1000302 | DNS query for a tunnel / expose service (ngrok, trycloudflare ...) | 1 |
| 1000303 | DNS query for vendor device DDNS (NAS, router, camera) | 3 |
| 1000304 | DNS query for a DDNS update or check-IP service (a DDNS client runs on this host) | 2 |
| 1000305 | encoded data (25+ characters, entropy 3.5+) or TXT / NULL under a DDNS host: DNS tunnel | 1 |
| 1000306 | DDNS name resolved: addresses, and whether they are public, private or loopback | 3 |
| 1000307 | TLS (443) to a public or vendor DDNS host | 2 |
| 1000308 | HTTP (80) to a public or vendor DDNS host | 2 |
| 1000309 | TLS (443) to a tunnel / expose service | 1 |
| 1000310 | HTTP (80) to a tunnel / expose service | 1 |
| 1000311 | TLS (443) to a DDNS update / check-IP API | 2 |
| 1000312 | HTTP (80) DDNS update or check-IP request, with the host names being updated | 1 |

Alert volume: every rule except 1000305 alerts once per client and host every 10 minutes. The rule threshold
is only a cap of 5 alerts per client per minute. 1000305 alerts once a minute after 3 matches.

## What changed in rev 2

- **Ports**: DNS rules on 53, TLS rules on 443, HTTP rules on 80. They used to run on any port.
- **Multi-org**: `any` instead of `$HOME_NET`, so every business unit and organisation is covered without address groups.
- **New HTTP rules** (1000308, 1000310, 1000312), reading the Host header (a `:port` suffix is ignored).
- **Web rules split by category**: expose services are priority 1 and update / check-IP APIs have their own rules.
  1000307 now covers public and vendor DDNS hosts only.
- **Update requests decoded (1000312)**: for example `action=update path=/nic/update hosts=myhost.ddns.net ip=203.0.113.5`.
  This shows which DDNS name the client updates and to which address. That name is usually what you need, because the
  same name is then used for C2 or remote access. Plain check-IP requests show `action=check-ip`.
- **Answers classified (1000306)**: `ddns_answer_kind` is `public`, `private`, `loopback` (sinkholed or parked) or `mixed`.

## Alert fields (metadata)

| Field | Meaning |
|---|---|
| ddns_client, ddns_server | client, and the DNS / TLS / HTTP server |
| ddns_provider, ddns_category, ddns_zone | from ddns-domains.txt |
| ddns_host | the registered host, e.g. myhost.duckdns.org |
| ddns_name | full query name / server name / Host |
| ddns_qtype | DNS record type (DNS rules) |
| ddns_hosts_seen, ddns_hosts | up to 5 recent hosts of this category for the client, and how many |
| ddns_lookups, ddns_first_seen | times this client used the host in 10 minutes, and when it first did |
| ddns_reason, ddns_sub_len | 1000305: why it matched |
| ddns_resolved, ddns_ttl, ddns_answer_kind | 1000306: the answer |
| ddns_http | HTTP rules: `path=...` (no query string), and for updates `action= hosts= ip=` |

Example (1000312):

```
provider=No-IP category=update host=dynupdate.no-ip.com
http=action=update path=/nic/update hosts=myhost.ddns.net ip=203.0.113.5
```

## Secrets

- **ddns_* fields**: these never contain tokens, passwords or Authorization headers. `ddns_http` keeps the path without the
  query string, and only host-name and IP parameters.
- **Suricata's own HTTP logging**: this is separate from the DDNS rules. The eve `http` event, and the `http` section Suricata
  adds to any HTTP alert, contain the full URL. For DuckDNS that URL includes `token=`.
  Suricata logs it for every HTTP request, whatever rules are loaded. If that matters, mask `http.url` for DDNS update hosts in Splunk.

## Tuning (top of ddns_lib.lua)

| Setting | Default | Meaning |
|---|---|---|
| WINDOW | 600 | seconds of history, and pause before the same client + host alerts again |
| SUB_MIN_LEN / SUB_MIN_ENTROPY | 25 / 3.5 | 1000305: data in front of a DDNS host |
| TUNNEL_QTYPES | TXT, NULL | 1000305: record types that match on their own |
| MAX_CLIENTS | 5000 | memory guard per thread |

To approve your own DDNS hosts, add them to ddns-exceptions.txt. List the exact host (`branch-office.ddns.net`), never
the provider zone. Then run `suricatasc -c reload-rules`.

## Limits

- **Encrypted DNS and ECH**: DNS over HTTPS / TLS isn't seen by the DNS rules. TLS with Encrypted Client Hello hides the server name from 1000307 / 09 / 11.
- **HTTP on other ports**: HTTP on ports other than 80, and TLS on ports other than 443, are not checked by the web rules (by design). The DNS rules still see their lookups.
- **The list**: FreeDNS alone has thousands of shared zones, so no list is complete. Add what you see in your own traffic.
- **Counters**: they are per worker thread (see the DNS pack README, "Threads").
