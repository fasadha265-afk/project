package fofa

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const endpoint = "https://fofa.info/api/v1/search/all"

type Client struct {
	Email      string
	Key        string
	HTTPClient *http.Client
	BaseURL    string
}

type Record struct {
	IP       net.IP
	Port     string
	Host     string
	Protocol string
	Banner   string
	Raw      map[string]string
}

type response struct {
	Error   bool       `json:"error"`
	ErrMsg  string     `json:"errmsg"`
	Results [][]string `json:"results"`
}

func (c Client) Search(ctx context.Context, query string, fields []string, size int) ([]Record, error) {
	if size <= 0 {
		size = 10
	}
	if len(fields) == 0 {
		fields = []string{"ip", "port", "host", "protocol", "banner"}
	}
	base := c.BaseURL
	if base == "" {
		base = endpoint
	}

	values := url.Values{}
	values.Set("email", c.Email)
	values.Set("key", c.Key)
	values.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(query)))
	values.Set("fields", strings.Join(fields, ","))
	values.Set("size", strconv.Itoa(size))
	values.Set("full", "true")

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+values.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mdnsmap/0.1")

	httpClient := c.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("fofa returned HTTP %d", resp.StatusCode)
	}

	var payload response
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.Error {
		return nil, fmt.Errorf("fofa error: %s", payload.ErrMsg)
	}

	records := make([]Record, 0, len(payload.Results))
	for _, row := range payload.Results {
		raw := map[string]string{}
		for i, field := range fields {
			if i < len(row) {
				raw[field] = row[i]
			}
		}
		records = append(records, Record{
			IP:       net.ParseIP(raw["ip"]),
			Port:     raw["port"],
			Host:     raw["host"],
			Protocol: raw["protocol"],
			Banner:   firstNonEmpty(raw["banner"], raw["body"], raw["title"]),
			Raw:      raw,
		})
	}
	return records, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

