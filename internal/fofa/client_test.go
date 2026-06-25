package fofa

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSearchMapsRecords(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("qbase64") == "" {
			t.Fatal("missing qbase64")
		}
		_ = json.NewEncoder(w).Encode(response{
			Results: [][]string{{"192.0.2.1", "5353", "demo.local", "mdns", "services:\n  device-info:\n    model=Xserve"}},
		})
	}))
	defer server.Close()

	client := Client{Email: "e", Key: "k", BaseURL: server.URL}
	records, err := client.Search(context.Background(), `protocol=="mdns"`, []string{"ip", "port", "host", "protocol", "banner"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].IP.String() != "192.0.2.1" || records[0].Banner == "" {
		t.Fatalf("unexpected records: %#v", records)
	}
}

