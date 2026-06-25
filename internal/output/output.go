package output

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"mdnsmap/internal/mdns"
)

func Write(w io.Writer, asset mdns.Asset, format string) error {
	switch strings.ToLower(format) {
	case "", "text":
		return writeText(w, asset)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(asset)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func writeText(w io.Writer, asset mdns.Asset) error {
	if _, err := fmt.Fprintln(w, "services:"); err != nil {
		return err
	}
	for _, service := range asset.Services {
		header := "  " + service.Type + ":"
		if service.Port > 0 {
			network := service.Network
			if network == "" {
				network = "tcp"
			}
			header = fmt.Sprintf("  %d/%s %s:", service.Port, network, service.Type)
		}
		if _, err := fmt.Fprintln(w, header); err != nil {
			return err
		}
		lines := fieldLines(service)
		for _, line := range lines {
			if _, err := fmt.Fprintln(w, "    "+line); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintln(w, "  answers:"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "    PTR:"); err != nil {
		return err
	}
	for _, ptr := range asset.Answers.PTR {
		if _, err := fmt.Fprintln(w, "      "+ptr); err != nil {
			return err
		}
	}
	return nil
}

func fieldLines(s mdns.Service) []string {
	var lines []string
	if s.Name != "" {
		lines = append(lines, "Name="+s.Name)
	}
	if s.IPv4 != "" {
		lines = append(lines, "IPv4="+s.IPv4)
	} else if s.SourceIP != "" {
		lines = append(lines, "IPv4="+s.SourceIP)
	}
	if s.IPv6 != "" {
		lines = append(lines, "IPv6="+s.IPv6)
	}
	if s.Host != "" {
		lines = append(lines, "Hostname="+s.Host)
	}
	if s.TTL > 0 {
		lines = append(lines, fmt.Sprintf("TTL=%d", s.TTL))
	}
	keys := make([]string, 0, len(s.Metadata))
	for key := range s.Metadata {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if s.Metadata[key] == "" {
			lines = append(lines, key)
		} else {
			lines = append(lines, key+"="+s.Metadata[key])
		}
	}
	return lines
}

