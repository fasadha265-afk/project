package mdns

import (
	"net"
	"sort"
)

type Asset struct {
	Services []Service `json:"services"`
	Answers  Answers   `json:"answers"`
}

type Service struct {
	Port     int               `json:"port,omitempty"`
	Network  string            `json:"network,omitempty"`
	Type     string            `json:"type"`
	Name     string            `json:"name,omitempty"`
	IPv4     string            `json:"ipv4,omitempty"`
	IPv6     string            `json:"ipv6,omitempty"`
	Host     string            `json:"host,omitempty"`
	TTL      uint32            `json:"ttl,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
	SourceIP string            `json:"source_ip,omitempty"`
}

type Answers struct {
	PTR []string `json:"ptr,omitempty"`
}

func (a *Asset) AddService(s Service) {
	if s.Network == "" && s.Port > 0 {
		s.Network = "tcp"
	}
	a.Services = append(a.Services, s)
	if stringsHasPrefixUnderscore(s.Type) {
		a.AddPTR("_" + s.Type + "._" + s.Network + ".local")
	}
}

func (a *Asset) AddPTR(ptr string) {
	if ptr == "" {
		return
	}
	ptr = trimDot(ptr)
	for _, item := range a.Answers.PTR {
		if item == ptr {
			return
		}
	}
	a.Answers.PTR = append(a.Answers.PTR, ptr)
	sort.Strings(a.Answers.PTR)
}

func (a *Asset) Sort() {
	sort.SliceStable(a.Services, func(i, j int) bool {
		if a.Services[i].Port == a.Services[j].Port {
			return a.Services[i].Type < a.Services[j].Type
		}
		if a.Services[i].Port == 0 {
			return false
		}
		if a.Services[j].Port == 0 {
			return true
		}
		return a.Services[i].Port < a.Services[j].Port
	})
	sort.Strings(a.Answers.PTR)
}

func ipInNet(ip net.IP, ipnet *net.IPNet) bool {
	if ip == nil || ipnet == nil {
		return false
	}
	return ipnet.Contains(ip)
}

