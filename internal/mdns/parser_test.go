package mdns

import (
	"strings"
	"testing"

	"mdnsmap/internal/fofa"
)

const sampleBanner = `services:
  9/tcp workstation:
    Name=slw-nas [24:5e:be:69:a3:13]
    IPv4=192.0.2.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
  5000/tcp http:
    Name=slw-nas
    IPv4=192.0.2.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
    path=/
  445/tcp smb:
    Name=slw-nas
    IPv4=192.0.2.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
  5000/tcp qdiscover:
    Name=slw-nas
    IPv4=192.0.2.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
    accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
  device-info:
    Name=slw-nas(AFP)
    IPv4=192.0.2.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
    model=Xserve
  548/tcp afpovertcp:
    Name=slw-nas(AFP)
    IPv4=192.0.2.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
  answers:
    PTR:
      _workstation._tcp.local
      _http._tcp.local
      _smb._tcp.local
      _qdiscover._tcp.local
      _device-info._tcp.local
      _afpovertcp._tcp.local`

func TestFromFOFARecordsParsesDeepBanner(t *testing.T) {
	asset := FromFOFARecords([]fofa.Record{{Banner: sampleBanner}})
	if len(asset.Services) != 6 {
		t.Fatalf("expected 6 services, got %d", len(asset.Services))
	}
	foundQdiscover := false
	foundDevice := false
	for _, service := range asset.Services {
		if service.Type == "qdiscover" {
			foundQdiscover = true
			if service.Metadata["accessType"] != "https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214" {
				t.Fatalf("unexpected qdiscover metadata: %#v", service.Metadata)
			}
		}
		if service.Type == "device-info" {
			foundDevice = true
			if service.Metadata["model"] != "Xserve" {
				t.Fatalf("unexpected device metadata: %#v", service.Metadata)
			}
		}
	}
	if !foundQdiscover || !foundDevice {
		t.Fatalf("expected qdiscover and device-info in %#v", asset.Services)
	}
	if got := strings.Join(asset.Answers.PTR, ","); !strings.Contains(got, "_qdiscover._tcp.local") {
		t.Fatalf("missing PTR data: %s", got)
	}
}

func TestParsePortSpec(t *testing.T) {
	ps, err := ParsePortSpec("80,443,5000-5002")
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{80, 443, 5000, 5001, 5002} {
		if !ps.Contains(port) {
			t.Fatalf("expected port %d", port)
		}
	}
	if ps.Contains(22) {
		t.Fatal("did not expect port 22")
	}
}

