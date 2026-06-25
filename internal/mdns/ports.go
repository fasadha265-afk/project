package mdns

import (
	"fmt"
	"strconv"
	"strings"
)

type PortSet struct {
	all   bool
	ports map[int]struct{}
}

func ParsePortSpec(spec string) (PortSet, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" || spec == "1-65535" {
		return PortSet{all: true}, nil
	}

	ps := PortSet{ports: map[int]struct{}{}}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err := parsePort(bounds[0])
			if err != nil {
				return ps, err
			}
			end, err := parsePort(bounds[1])
			if err != nil {
				return ps, err
			}
			if start > end {
				return ps, fmt.Errorf("invalid port range %q", part)
			}
			for port := start; port <= end; port++ {
				ps.ports[port] = struct{}{}
			}
			continue
		}
		port, err := parsePort(part)
		if err != nil {
			return ps, err
		}
		ps.ports[port] = struct{}{}
	}
	return ps, nil
}

func (ps PortSet) Contains(port int) bool {
	if ps.all {
		return true
	}
	_, ok := ps.ports[port]
	return ok
}

func parsePort(s string) (int, error) {
	port, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return port, nil
}

