package mdns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

const mdnsPort = 5353

var defaultServices = []string{
	"_services._dns-sd._udp.local",
	"_workstation._tcp.local",
	"_http._tcp.local",
	"_smb._tcp.local",
	"_qdiscover._tcp.local",
	"_device-info._tcp.local",
	"_afpovertcp._tcp.local",
}

type Scanner struct {
	Timeout      time.Duration
	Retries      int
	IncludeIPv6  bool
	ServiceTypes []string
}

func DefaultServiceCSV() string {
	return strings.Join(defaultServices, ",")
}

func (s Scanner) Scan(ctx context.Context, cidr string, ports PortSet) (Asset, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return Asset{}, err
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	retries := s.Retries
	if retries <= 0 {
		retries = 1
	}
	serviceTypes := s.ServiceTypes
	if len(serviceTypes) == 0 {
		serviceTypes = defaultServices
	}

	var asset Asset
	conn4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return Asset{}, err
	}
	defer conn4.Close()

	mcast4 := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: mdnsPort}
	for attempt := 0; attempt < retries; attempt++ {
		for _, service := range serviceTypes {
			packet := buildQuery(normalizeServiceType(service))
			if _, err := conn4.WriteToUDP(packet, mcast4); err != nil {
				return Asset{}, err
			}
		}
	}
	if s.IncludeIPv6 {
		conn6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero, Port: 0})
		if err == nil {
			defer conn6.Close()
			mcast6 := &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: mdnsPort}
			for attempt := 0; attempt < retries; attempt++ {
				for _, service := range serviceTypes {
					packet := buildQuery(normalizeServiceType(service))
					_, _ = conn6.WriteToUDP(packet, mcast6)
				}
			}
		}
	}

	deadline := time.Now().Add(timeout)
	buf := make([]byte, 65535)
	for {
		select {
		case <-ctx.Done():
			asset.Sort()
			return asset, nil
		default:
		}
		if err := conn4.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			return Asset{}, err
		}
		n, addr, err := conn4.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if time.Now().After(deadline) {
					asset.Sort()
					return asset, nil
				}
				continue
			}
			return Asset{}, err
		}
		if !ipInNet(addr.IP, ipnet) {
			continue
		}
		parsed, err := ParsePacket(buf[:n], addr.IP, ports)
		if err != nil {
			continue
		}
		mergeAsset(&asset, parsed)
	}
}

func buildQuery(name string) []byte {
	var id [2]byte
	_, _ = rand.Read(id[:])
	msg := make([]byte, 12, 512)
	copy(msg[0:2], id[:])
	binary.BigEndian.PutUint16(msg[4:6], 1)
	for _, label := range strings.Split(trimDot(name), ".") {
		if len(label) > 63 {
			label = label[:63]
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, dnsTypePTR)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassINET)
	return msg
}

func mergeAsset(dst *Asset, src Asset) {
	seen := map[string]struct{}{}
	for _, existing := range dst.Services {
		seen[serviceKey(existing)] = struct{}{}
	}
	for _, service := range src.Services {
		key := serviceKey(service)
		if _, ok := seen[key]; ok {
			continue
		}
		dst.Services = append(dst.Services, service)
		seen[key] = struct{}{}
	}
	for _, ptr := range src.Answers.PTR {
		dst.AddPTR(ptr)
	}
	dst.Sort()
}

func serviceKey(s Service) string {
	return fmt.Sprintf("%s|%d|%s|%s|%s", s.SourceIP, s.Port, s.Network, s.Type, s.Name)
}
