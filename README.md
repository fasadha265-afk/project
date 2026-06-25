# mdnsmap

`mdnsmap` is a Go CLI for mapping mDNS/DNS-SD assets. It accepts an IPv4 CIDR and a port filter, sends DNS-SD multicast queries, parses mDNS answers, and prints service banners with fields such as IP, port, host, TTL, IPv6 address, and TXT metadata.

The project targets Linux and uses only the Go standard library. The module is pinned to `go 1.24`, so Go 1.24 or earlier compatible toolchains can build it.

## Build

```bash
go build -o mdnsmap .
```

For a Linux binary from another OS:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o mdnsmap-linux-amd64 .
```

## Usage

Scan a local CIDR and keep only selected service ports:

```bash
./mdnsmap scan -cidr 192.168.1.0/24 -ports 9,445,548,5000 -timeout 4s
```

Use FOFA real data. The command reads credentials from flags or environment variables:

```bash
export FOFA_EMAIL='you@example.com'
export FOFA_KEY='your-api-key'
./mdnsmap fofa -query 'protocol=="mdns"' -size 20
```

Parse a stored FOFA banner sample:

```bash
./mdnsmap parse -file testdata/sample_fofa_banner.txt
```

JSON output is available for all commands:

```bash
./mdnsmap scan -cidr 192.168.1.0/24 -ports 1-65535 -format json
```

## Output

Text output follows the requested deep banner shape:

```text
services:
  5000/tcp qdiscover:
    Name=slw-nas
    IPv4=192.0.2.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
    accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
  answers:
    PTR:
      _qdiscover._tcp.local
```

## FOFA validation

The `fofa` command calls `https://fofa.info/api/v1/search/all` with `qbase64`, `fields=ip,port,host,protocol,banner`, and `full=true`. Because FOFA credentials are private, automated CI should provide:

```bash
FOFA_EMAIL=...
FOFA_KEY=...
```

Then run:

```bash
go test ./...
go run . fofa -query 'protocol=="mdns"' -size 5
```

The unit tests include a parser fixture matching the required sample depth. Live FOFA execution is intentionally credential-gated.

## Notes

- mDNS normally uses UDP/5353 for discovery; the `-ports` flag filters the service ports discovered inside SRV/TXT records.
- Default service queries include `_services._dns-sd._udp.local`, `_workstation`, `_http`, `_smb`, `_qdiscover`, `_device-info`, and `_afpovertcp`.
- The scanner reads multicast responses from the local network and filters responders by the requested CIDR.
