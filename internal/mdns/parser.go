package mdns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	dnsTypeA     uint16 = 1
	dnsTypePTR   uint16 = 12
	dnsTypeTXT   uint16 = 16
	dnsTypeAAAA  uint16 = 28
	dnsTypeSRV   uint16 = 33
	dnsClassINET uint16 = 1
)

type dnsMessage struct {
	Answers []resourceRecord
}

type resourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
	Text  string
}

func parseDNSMessage(packet []byte) (dnsMessage, error) {
	if len(packet) < 12 {
		return dnsMessage{}, errors.New("short dns packet")
	}
	qd := int(binary.BigEndian.Uint16(packet[4:6]))
	an := int(binary.BigEndian.Uint16(packet[6:8]))
	ns := int(binary.BigEndian.Uint16(packet[8:10]))
	ar := int(binary.BigEndian.Uint16(packet[10:12]))
	offset := 12
	var err error
	for i := 0; i < qd; i++ {
		_, offset, err = readName(packet, offset)
		if err != nil {
			return dnsMessage{}, err
		}
		if offset+4 > len(packet) {
			return dnsMessage{}, errors.New("short question")
		}
		offset += 4
	}

	total := an + ns + ar
	msg := dnsMessage{Answers: make([]resourceRecord, 0, total)}
	for i := 0; i < total; i++ {
		name, next, err := readName(packet, offset)
		if err != nil {
			return dnsMessage{}, err
		}
		if next+10 > len(packet) {
			return dnsMessage{}, errors.New("short resource record")
		}
		rrType := binary.BigEndian.Uint16(packet[next : next+2])
		class := binary.BigEndian.Uint16(packet[next+2: next+4]) & 0x7fff
		ttl := binary.BigEndian.Uint32(packet[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(packet[next+8 : next+10]))
		dataStart := next + 10
		dataEnd := dataStart + rdLen
		if dataEnd > len(packet) {
			return dnsMessage{}, errors.New("short rdata")
		}
		rr := resourceRecord{
			Name:  trimDot(name),
			Type:  rrType,
			Class: class,
			TTL:   ttl,
			Data:  append([]byte(nil), packet[dataStart:dataEnd]...),
		}
		switch rrType {
		case dnsTypePTR:
			rr.Text, _, err = readName(packet, dataStart)
		case dnsTypeSRV:
			if rdLen >= 6 {
				rr.Text, _, err = readName(packet, dataStart+6)
			}
		case dnsTypeTXT:
			rr.Text = parseTXT(packet[dataStart:dataEnd])
		}
		if err != nil {
			return dnsMessage{}, err
		}
		msg.Answers = append(msg.Answers, rr)
		offset = dataEnd
	}
	return msg, nil
}

func readName(packet []byte, offset int) (string, int, error) {
	var labels []string
	original := offset
	next := offset
	jumped := false
	seen := map[int]struct{}{}

	for {
		if offset >= len(packet) {
			return "", 0, errors.New("name exceeds packet")
		}
		length := int(packet[offset])
		if length == 0 {
			offset++
			if !jumped {
				next = offset
			}
			break
		}
		if length&0xc0 == 0xc0 {
			if offset+1 >= len(packet) {
				return "", 0, errors.New("short compression pointer")
			}
			ptr := int(binary.BigEndian.Uint16(packet[offset:offset+2]) & 0x3fff)
			if _, ok := seen[ptr]; ok {
				return "", 0, errors.New("compression pointer loop")
			}
			seen[ptr] = struct{}{}
			if !jumped {
				next = offset + 2
			}
			offset = ptr
			jumped = true
			continue
		}
		if length&0xc0 != 0 {
			return "", 0, fmt.Errorf("unsupported label marker at %d", offset)
		}
		offset++
		if offset+length > len(packet) {
			return "", 0, errors.New("short label")
		}
		labels = append(labels, string(packet[offset:offset+length]))
		offset += length
		if !jumped {
			next = offset
		}
	}

	if next == original {
		next = offset
	}
	return strings.Join(labels, "."), next, nil
}

func parseTXT(data []byte) string {
	var parts []string
	for i := 0; i < len(data); {
		l := int(data[i])
		i++
		if i+l > len(data) {
			break
		}
		if l > 0 {
			parts = append(parts, string(data[i:i+l]))
		}
		i += l
	}
	return strings.Join(parts, ",")
}

func ParsePacket(packet []byte, sourceIP net.IP, portSet PortSet) (Asset, error) {
	msg, err := parseDNSMessage(packet)
	if err != nil {
		return Asset{}, err
	}
	return assetFromRecords(msg.Answers, sourceIP, portSet), nil
}

func assetFromRecords(records []resourceRecord, sourceIP net.IP, portSet PortSet) Asset {
	ptrs := map[string]string{}
	txts := map[string]string{}
	hosts := map[string]string{}
	ips4 := map[string]string{}
	ips6 := map[string]string{}
	ttls := map[string]uint32{}
	ports := map[string]int{}

	for _, rr := range records {
		name := trimDot(rr.Name)
		if rr.TTL > 0 {
			ttls[name] = rr.TTL
		}
		switch rr.Type {
		case dnsTypePTR:
			ptrs[trimDot(rr.Text)] = name
		case dnsTypeTXT:
			txts[name] = rr.Text
		case dnsTypeSRV:
			if len(rr.Data) >= 6 {
				ports[name] = int(binary.BigEndian.Uint16(rr.Data[4:6]))
				hosts[name] = trimDot(rr.Text)
			}
		case dnsTypeA:
			if len(rr.Data) == net.IPv4len {
				ips4[name] = net.IP(rr.Data).String()
			}
		case dnsTypeAAAA:
			if len(rr.Data) == net.IPv6len {
				ips6[name] = net.IP(rr.Data).String()
			}
		}
	}

	var asset Asset
	for instance, serviceType := range ptrs {
		port := ports[instance]
		if port > 0 && !portSet.Contains(port) {
			continue
		}
		host := hosts[instance]
		typ := serviceShortName(serviceType, "tcp")
		network := "tcp"
		if strings.Contains(serviceType, "._udp.") {
			network = "udp"
			typ = serviceShortName(serviceType, "udp")
		}
		service := Service{
			Port:     port,
			Network:  network,
			Type:     typ,
			Name:     baseInstanceName(instance, serviceType),
			Host:     host,
			TTL:      firstTTL(ttls[instance], ttls[serviceType], ttls[host]),
			Metadata: txtMap(txts[instance]),
		}
		if sourceIP != nil {
			service.SourceIP = sourceIP.String()
		}
		if ip := ips4[host]; ip != "" {
			service.IPv4 = ip
		}
		if ip := ips6[host]; ip != "" {
			service.IPv6 = ip
		}
		asset.AddService(service)
		asset.AddPTR(serviceType)
	}

	for name, txt := range txts {
		if _, ok := ptrs[name]; ok {
			continue
		}
		if strings.Contains(name, "_device-info._tcp.local") || strings.Contains(name, "_device-info._udp.local") {
			service := Service{
				Type:     "device-info",
				Name:     baseInstanceName(name, "_device-info._tcp.local"),
				TTL:      ttls[name],
				Metadata: txtMap(txt),
			}
			if sourceIP != nil {
				service.SourceIP = sourceIP.String()
			}
			asset.AddService(service)
			asset.AddPTR("_device-info._tcp.local")
		}
	}
	asset.Sort()
	return asset
}

func firstTTL(values ...uint32) uint32 {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 0
}

func txtMap(text string) map[string]string {
	if text == "" {
		return nil
	}
	out := map[string]string{}
	for _, item := range strings.Split(text, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		key, value, ok := strings.Cut(item, "=")
		if ok {
			out[key] = value
		} else {
			out[item] = ""
		}
	}
	return out
}

