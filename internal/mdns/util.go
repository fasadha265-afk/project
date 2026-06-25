package mdns

import "strings"

func trimDot(s string) string {
	return strings.TrimSuffix(strings.TrimSpace(s), ".")
}

func stringsHasPrefixUnderscore(s string) bool {
	return strings.HasPrefix(s, "_")
}

func serviceShortName(serviceType, network string) string {
	serviceType = trimDot(serviceType)
	serviceType = strings.TrimPrefix(serviceType, "_")
	network = strings.TrimPrefix(network, "_")
	suffix := "._" + network + ".local"
	serviceType = strings.TrimSuffix(serviceType, suffix)
	serviceType = strings.TrimSuffix(serviceType, "._tcp.local")
	serviceType = strings.TrimSuffix(serviceType, "._udp.local")
	return strings.TrimPrefix(serviceType, "_")
}

func normalizeServiceType(service string) string {
	service = trimDot(service)
	if service == "" {
		return ""
	}
	if !strings.HasPrefix(service, "_") {
		service = "_" + service
	}
	if !strings.Contains(service, "._tcp.") && !strings.Contains(service, "._udp.") {
		service += "._tcp"
	}
	if !strings.HasSuffix(service, ".local") {
		service += ".local"
	}
	return service
}

func baseInstanceName(instance, serviceType string) string {
	instance = trimDot(instance)
	serviceType = trimDot(serviceType)
	if serviceType != "" {
		instance = strings.TrimSuffix(instance, "."+serviceType)
	}
	return instance
}

