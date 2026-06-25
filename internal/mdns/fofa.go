package mdns

import (
	"net"
	"regexp"
	"strconv"
	"strings"

	"mdnsmap/internal/fofa"
)

var serviceHeaderRE = regexp.MustCompile(`(?m)^\s*(?:(\d+)/(tcp|udp)\s+)?([A-Za-z0-9_.-]+):\s*$`)
var nameWithMACRE = regexp.MustCompile(`^(.+)\s+\[([0-9A-Fa-f:.-]{11,})\]$`)

func FromFOFARecords(records []fofa.Record) Asset {
	var out Asset
	for _, rec := range records {
		asset := parseBannerRecord(rec)
		mergeAsset(&out, asset)
	}
	out.Sort()
	return out
}

func parseBannerRecord(rec fofa.Record) Asset {
	var asset Asset
	sections := splitBannerSections(rec.Banner)
	for _, section := range sections {
		if section.Kind == "PTR" {
			for _, line := range section.Lines {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "_") {
					asset.AddPTR(line)
				}
			}
			continue
		}
		if section.Type == "" {
			continue
		}
		meta := map[string]string{}
		service := Service{
			Port:     section.Port,
			Network:  section.Network,
			Type:     section.Type,
			SourceIP: ipString(rec.IP),
			Host:     rec.Host,
		}
		if service.Network == "" && service.Port > 0 {
			service.Network = "tcp"
		}
		if p, err := strconv.Atoi(rec.Port); err == nil && service.Port == 0 {
			service.Port = p
		}
		for _, line := range section.Lines {
			key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch strings.ToLower(key) {
			case "name":
				service.Name = value
				if name, mac, ok := splitNameMAC(value); ok {
					service.Name = name
					meta["mac"] = mac
				}
			case "ipv4":
				service.IPv4 = value
			case "ipv6":
				service.IPv6 = value
			case "hostname", "host":
				service.Host = value
			case "ttl":
				if ttl, err := strconv.ParseUint(value, 10, 32); err == nil {
					service.TTL = uint32(ttl)
				}
			default:
				meta[key] = value
			}
		}
		if service.IPv4 == "" && rec.IP != nil && rec.IP.To4() != nil {
			service.IPv4 = rec.IP.String()
		}
		if service.Host == "" {
			service.Host = rec.Host
		}
		if len(meta) > 0 {
			service.Metadata = meta
		}
		asset.AddService(service)
	}
	if len(asset.Services) == 0 && strings.TrimSpace(rec.Banner) != "" {
		port, _ := strconv.Atoi(rec.Port)
		asset.AddService(Service{
			Port:     port,
			Network:  "tcp",
			Type:     firstNonEmpty(rec.Protocol, "mdns"),
			SourceIP: ipString(rec.IP),
			IPv4:     ipString(rec.IP),
			Host:     rec.Host,
			Metadata: map[string]string{"banner": strings.TrimSpace(rec.Banner)},
		})
	}
	asset.Sort()
	return asset
}

type bannerSection struct {
	Kind    string
	Port    int
	Network string
	Type    string
	Lines   []string
}

func splitBannerSections(banner string) []bannerSection {
	var sections []bannerSection
	var current *bannerSection
	inPTR := false

	for _, raw := range strings.Split(strings.ReplaceAll(banner, "\r\n", "\n"), "\n") {
		line := strings.TrimRight(raw, " \t")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.EqualFold(trimmed, "services:") || strings.EqualFold(trimmed, "answers:") {
			continue
		}
		if strings.EqualFold(trimmed, "PTR:") {
			sections = appendCurrent(sections, current)
			current = &bannerSection{Kind: "PTR"}
			inPTR = true
			continue
		}
		if matches := serviceHeaderRE.FindStringSubmatch(trimmed); matches != nil && !strings.HasPrefix(trimmed, "_") {
			sections = appendCurrent(sections, current)
			port := 0
			if matches[1] != "" {
				port, _ = strconv.Atoi(matches[1])
			}
			current = &bannerSection{
				Kind:    "service",
				Port:    port,
				Network: matches[2],
				Type:    matches[3],
			}
			inPTR = false
			continue
		}
		if current == nil {
			continue
		}
		if inPTR || strings.HasPrefix(trimmed, "_") {
			current.Lines = append(current.Lines, trimmed)
		} else {
			current.Lines = append(current.Lines, trimmed)
		}
	}
	sections = appendCurrent(sections, current)
	return sections
}

func appendCurrent(sections []bannerSection, current *bannerSection) []bannerSection {
	if current != nil {
		sections = append(sections, *current)
	}
	return sections
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func splitNameMAC(value string) (string, string, bool) {
	matches := nameWithMACRE.FindStringSubmatch(strings.TrimSpace(value))
	if matches == nil {
		return value, "", false
	}
	return strings.TrimSpace(matches[1]), matches[2], true
}
