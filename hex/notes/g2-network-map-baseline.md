# G2 — the sandbox network mapping baseline

Date: 2026-12-11. Window 14 (Hex platform gap line).

One G2 gap closed here. Every number below was MEASURED on this host
during the work; the measurements are the evidence, and the ones that
contradict the obvious guess are the ones worth writing down.

---

## 1. `G2-sandbox-network-map-nmap-masscan-docker-dns` — CLOSED

> "Sandbox network mapping baseline: nmap host discovery + service
> scan + masscan, filter Docker embedded-DNS port-53 false
> positives"

**Closed by** `g2.netmap.embedded.dns.is.filtered` (the closing test;
the whole group is 7/7).

### What was built

| file | what it is |
|---|---|
| `tools/network_map.py` | the baseline: discovery, service scan, masscan cross-check, the port-53 filter |
| `tests/cases/g2_network_map.py` | 6 regression items, including two controls |

### THE FALSE POSITIVE, AND WHERE IT ACTUALLY LIVES

Docker's embedded DNS resolver makes a port-53 hit look like an open
service. The mechanism, measured:

* a container's `/etc/resolv.conf` names `nameserver 127.0.0.11`;
* inside the container's network namespace the host's NAT table
  carries

  ```
  -A DOCKER_OUTPUT -d 127.0.0.11/32 -p tcp -m tcp --dport 53 \
     -j DNAT --to-destination 127.0.0.11:44719
  ```

  so `127.0.0.11:53` is a REAL, CONNECTABLE socket — dockerd owns it;
* `nmap -sT -p53 127.0.0.11` from inside that namespace reports
  `53/tcp open domain syn-ack`.

**The false positive is VANTAGE-DEPENDENT.** This is the measurement
that makes the filter correct rather than merely plausible:

| target | from inside a container netns | from the host |
|---|---|---|
| `127.0.0.11:53` | `open syn-ack` | `closed port-unreach` |
| `172.18.0.1:53` (bridge gateway) | `filtered host-unreach` | `closed port-unreach` |
| `172.18.0.2:53` (container) | `closed conn-refused` | `closed port-unreach` |

The host cannot see the resolver AT ALL — it lives in the container's
namespace. So the filter cannot be "is the address 127.0.0.11?"; it
has to be a measurement of the RESPONDER.

### THE FILTER: THE RESPONDER IS FINGERPRINTED BY ITS ANSWER

Two independent fingerprints, both measured:

1. **the root SOA.** The embedded resolver answers a name that cannot
   exist (`nonexistent-xyz-12345.example`) with NXDOMAIN and the ROOT
   servers' SOA in the authority section. A public resolver forwards
   the query and gets the same NXDOMAIN, but with the *queried zone's*
   SOA, not the root's.
2. **Docker service names.** The embedded resolver answers a DOCKER
   SERVICE NAME with NOERROR and an A record. Nothing else resolves
   those names. Measured, from inside a container netns:

   | name | `127.0.0.11` | `169.254.169.254` |
   |---|---|---|
   | `central-semaphore` | NOERROR, an=1 | NXDOMAIN, an=0 |
   | `central-portainer` | NOERROR, an=1 | NXDOMAIN, an=0 |
   | `nonexistent-xyz-12345.example` | NXDOMAIN, an=0 | NXDOMAIN, an=0 |

A closed port answers neither. That is what makes DNS-REFUSED a real
absence rather than a guess.

### THE RESULT

```
- OPEN: 14
- EMBEDDED-DNS (filtered): 5
- DNS-REFUSED: 23
- MASSCAN-ONLY: 0
```

The five EMBEDDED-DNS findings are the resolver at `127.0.0.11` (once
per bridge vantage) and the external resolver at `169.254.169.254`.
**Without the filter all five would have been reported as OPEN
services** — which is the defect the gap exists to remove.

---

## 2. THE SEVEN DEFECTS FOUND WHILE BUILDING IT

Every one of these was a real, measured failure of the first
version. They are written down because each one is the kind of thing
that looks correct in the source.

### 2.1 `nsenter -n` does not change the mount namespace

`nsenter -t <pid> -n cat /etc/resolv.conf` shows the **HOST's**
resolv.conf (`nameserver 127.0.0.53`), not the container's
(`nameserver 127.0.0.11`). `-n` enters the network namespace only.

The first version read the resolver set that way, so it never knew
where the resolver was, never scanned it, and EMBEDDED-DNS was
**0** — a filter that never fires is not a filter. The fix is
`docker exec <cid> cat /etc/resolv.conf`.

### 2.2 The root-SOA fingerprint had the wrong label lengths

DNS labels are length-prefixed. The fingerprint was written as
`b"\x00\x07a\x06root-servers\x03net\x00"` — lengths 7 and 6 for
"a" and "root-servers". The real bytes are
`b"\x01a\x0croot-servers\x03net\x00"` — lengths 1 and 12.

The wrong bytes never appear in any reply, so the fingerprint never
fired. **A fingerprint that can never match is the same defect as a
parser that silently returns nothing.**

### 2.3 The Docker network join matched NOTHING

`iface_for_cidr` compared the network's address against the
interface's address as strings — `172.18.0.0` against `172.18.0.1` —
so it never matched, and every Docker network was silently dropped
from the scan. The match has to be a real subnet test.

### 2.4 `docker ps --format {{.Networks}}` prints the network NAME

The reuse check matched the network **id** against that column, which
holds the **name** (`central-control_default`), so it never matched
either. The consequence was worse than a no-op: the tool reused
whatever container it found first, so a bridge was scanned from a
container on a DIFFERENT bridge, where it cannot route — and the
scan found only the gateway.

**The vantage must be on the same bridge as the target.** Measured:
scanning `172.18.0.0/24` from a container on `172.26.0.0/16` finds
1 host (the gateway); the same scan from a container on
`172.18.0.0/16` finds all 4.

### 2.5 A fixed vantage name made the bridges kill each other

The vantage container was named `hex-netmap-vantage` for EVERY bridge,
and the setup removed any container with that name before starting a
new one. So the second bridge's setup **removed the first bridge's
container while its nmap was still running** -- and the scan hung
there. The name now carries the network id, so the vantages for the
different bridges coexist, and the run removes them at the end.

### 2.6 A service name alone is not the embedded resolver

The service-name fingerprint was "did the responder answer NOERROR
with an A record for a Docker service name?". A **wildcard stub** -- a
planted responder, a captive portal, a resolver that answers NOERROR
with a fixed address for everything -- passes that test.

Measured, with a planted stub answering `10.0.0.1` for every name:

```
wildcard stub (10.0.0.1): is_embedded_resolver=False
                           service_name_mismatch=['10.0.0.1']
```

The fix is that the name must resolve to an address **the sandbox
could own**: the sandbox's own address or another container's address
on the same bridge. The probe records the resolved addresses, so the
verdict is checkable.

### 2.7 A refusal can never appear in the open-port list

The first classifier walked only the OPEN ports and assigned
DNS-REFUSED inside that loop. A refusal is by definition not an open
port, so **DNS-REFUSED was structurally 0** — the "nothing is
listening here" half of the answer was never stated.

The refused hosts are now classified from the PROBE evidence (a host
that answered no DNS query at all, and was not the resolver) and
reported alongside the open ones.

---

## 3. THE MEASURED LIMITS, REPORTED NOT HIDDEN

### 3.1 masscan's range scan hangs on a Docker bridge FROM THE HOST

```
sudo masscan 172.18.0.0/24 -p8000 --interface br-0d17c0671b66 \
    --router-ip 172.18.0.1
[+] resolving router 172.18.0.1 with ARP (may take some time)...
   (never completes)
```

masscan ARPs for the router and the ARP never resolves on a bridge.
The **per-host** form works from the host, but only with the
TARGET's real MAC: `--router-mac` substitutes the *gateway's* MAC for
the destination's, so passing the bridge's own MAC sends every frame
to the bridge and the target never answers. Verified with tcpdump:

```
12:0c:f3:e2:29:7f > 02:6b:c3:8d:e2:97, ethertype IPv4:
   172.18.0.1.54352 > 172.18.0.2.8000: Flags [S]
   (the destination MAC is wrong: the target is 0a:05:83:0e:09:02)
```

With the target's real MAC, masscan works:

```
sudo masscan 172.18.0.2 -p8000 --router-ip 172.18.0.2 \
    --router-mac 0a:05:83:0e:09:02
Discovered open port 8000/tcp on 172.18.0.2
```

**Inside a container's network namespace masscan's range scan works
as-is**, which is where the baseline runs it — and that is where the
false positive lives anyway.

### 3.2 nmap's reverse-DNS lookups hang the discovery sweep

```
nmap -sn 172.18.0.0/24                  # inside a container netns: hangs
nmap -sn -n 172.18.0.0/24               # 2.02s
```

Without `-n`, nmap does a reverse-DNS lookup for every address it
finds, and inside a container's namespace those lookups go to
Docker's embedded resolver. Every nmap call in the tool therefore
carries `-n`.

### 3.3 The service scan is two passes, because `-sV` is expensive

A `-sV` scan of 35 ports costs **27 s** per host. A plain `-sT`
sweep of the same ports costs **0.06 s** and finds the same open
ports. The baseline sweeps with `-sT` and then runs `-sV` only
against the ports that came back OPEN — one or two per host.

### 3.4 Every leg is bounded, because one bad port can cost 27 s

* the `-sV` version pass is bounded with `--host-timeout 10s`
  (measured: port 3000 costs 26.8 s without it);
* the UDP-53 probe is bounded with `--host-timeout 10s`;
* the DNS probe's socket timeout is 2 s, and a host is probed ONCE
  per run rather than once per bridge;
* the masscan cross-check has its own 180 s ceiling, so one stuck
  bridge cannot take the whole baseline with it.

The bounds are REPORTED in the report, because a scan that silently
gave up early is the failure this whole baseline is about.

### 3.5 The scan range is bounded, and the bound is REPORTED

The lab's bridges are `/16` on this host — 65,536 addresses each,
tens of minutes per bridge. The baseline bounds each to a `/24` and
says so in the report, because a scan that quietly covered less than
it claims is the failure this whole baseline is about.

---

## 4. THE CONTROLS

Two of the six regression items are controls, and both are
non-vacuous:

* **the negative control** (`g2.netmap.port.53.refusal.is.not.a.service`)
  — a host that answered NO DNS query at all must not be classified
  EMBEDDED-DNS. If the filter fires on everything it is not a filter.
  The item also requires at least one DNS-REFUSED verdict, so the
  "nothing is listening here" half of the answer must actually be
  stated;
* **the non-vacuity control** (`g2.netmap.a.wildcard.resolver.is.not.the.embedded.one`)
  -- a planted responder that answers NOERROR with an A record for
  EVERYTHING, at an address the sandbox does not own, must be
  REJECTED. Without this item the filter's service-name test could
  pass on a wildcard stub and the filter would call a non-resolver
  the embedded resolver;
* **the identity control** (`g2.netmap.embedded.dns.is.filtered`)
  — the port-53 hit that IS the embedded resolver must be EMBEDDED-DNS
  and NOT OPEN. The item additionally requires that the verdict was
  reached from an answer that shows it (the root SOA, or a resolved
  Docker service name), so the classification cannot be a bare
  address test.

---

## 5. THE LESSON

**A filter has to be measured against the thing it filters.**

The obvious implementation — "is the address `127.0.0.11`?" — is
wrong twice over: it is wrong because the resolver's address depends
on the vantage, and it is wrong because a filter keyed on an address
cannot distinguish the resolver from any other DNS service.

Measuring the RESPONDER's answer fixes both, and it is what makes
the negative control possible: a filter that reads the answer can
distinguish "the embedded resolver answered" from "nothing answered
at all", which an address test cannot do.
