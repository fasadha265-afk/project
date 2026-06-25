package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"mdnsmap/internal/fofa"
	"mdnsmap/internal/mdns"
	"mdnsmap/internal/output"
)

const version = "0.1.0"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stderr)
		return flag.ErrHelp
	}

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout)
	case "fofa":
		return runFOFA(args[1:], stdout)
	case "parse":
		return runParse(args[1:], stdout)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, version)
		return nil
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runScan(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	cidr := fs.String("cidr", "", "target IPv4 CIDR, for example 192.168.1.0/24")
	ports := fs.String("ports", "1-65535", "port filter such as 5353,80,443,5000-5010")
	timeout := fs.Duration("timeout", 3*time.Second, "query timeout")
	retries := fs.Int("retries", 1, "mDNS query retries")
	services := fs.String("services", mdns.DefaultServiceCSV(), "comma separated DNS-SD service types")
	format := fs.String("format", "text", "output format: text or json")
	ipv6 := fs.Bool("ipv6", false, "include IPv6 multicast responses")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cidr == "" {
		return errors.New("scan requires -cidr")
	}

	portSet, err := mdns.ParsePortSpec(*ports)
	if err != nil {
		return err
	}
	serviceTypes := splitCSV(*services)
	if len(serviceTypes) == 0 {
		return errors.New("at least one service type is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout*time.Duration(max(1, *retries)))
	defer cancel()

	scanner := mdns.Scanner{
		Timeout:      *timeout,
		Retries:      max(1, *retries),
		IncludeIPv6:  *ipv6,
		ServiceTypes: serviceTypes,
	}
	result, err := scanner.Scan(ctx, *cidr, portSet)
	if err != nil {
		return err
	}
	return output.Write(stdout, result, *format)
}

func runFOFA(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("fofa", flag.ContinueOnError)
	query := fs.String("query", `protocol=="mdns"`, "FOFA search query")
	size := fs.Int("size", 10, "maximum records")
	timeout := fs.Duration("timeout", 12*time.Second, "FOFA API timeout")
	format := fs.String("format", "text", "output format: text or json")
	email := fs.String("email", os.Getenv("FOFA_EMAIL"), "FOFA account email, defaults to FOFA_EMAIL")
	key := fs.String("key", os.Getenv("FOFA_KEY"), "FOFA API key, defaults to FOFA_KEY")
	fields := fs.String("fields", "ip,port,host,protocol,banner", "FOFA fields")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" || *key == "" {
		return errors.New("FOFA credentials are required via -email/-key or FOFA_EMAIL/FOFA_KEY")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	client := fofa.Client{Email: *email, Key: *key}
	records, err := client.Search(ctx, *query, splitCSV(*fields), *size)
	if err != nil {
		return err
	}
	result := mdns.FromFOFARecords(records)
	return output.Write(stdout, result, *format)
}

func runParse(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("parse", flag.ContinueOnError)
	file := fs.String("file", "", "file containing FOFA or mDNS banner text; stdin is used when empty")
	ip := fs.String("ip", "", "fallback IP for parsed banner")
	port := fs.Int("port", 0, "fallback port for parsed banner")
	host := fs.String("host", "", "fallback host for parsed banner")
	format := fs.String("format", "text", "output format: text or json")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return err
	}

	var data []byte
	var err error
	if *file == "" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(*file)
	}
	if err != nil {
		return err
	}

	rec := fofa.Record{
		IP:     net.ParseIP(*ip),
		Host:   *host,
		Banner: string(data),
	}
	if *port > 0 {
		rec.Port = strconv.Itoa(*port)
	}
	result := mdns.FromFOFARecords([]fofa.Record{rec})
	return output.Write(stdout, result, *format)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `mdnsmap - mDNS asset mapper

Usage:
  mdnsmap scan  -cidr 192.168.1.0/24 -ports 445,5000-5010
  mdnsmap fofa  -query 'protocol=="mdns" && country="CN"' -size 20
  mdnsmap parse -file banner.txt -ip 192.0.2.10 -port 5353

Commands:
  scan     query DNS-SD/mDNS services and filter by CIDR and port range
  fofa     pull real FOFA records and parse mDNS banners
  parse    parse stored mDNS banner text from stdin or a file
  version  print version`)
}

func splitCSV(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
