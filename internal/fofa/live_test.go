package fofa

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLiveFOFASearch(t *testing.T) {
	email := os.Getenv("FOFA_EMAIL")
	key := os.Getenv("FOFA_KEY")
	if email == "" || key == "" {
		t.Skip("set FOFA_EMAIL and FOFA_KEY to run the live FOFA validation")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	client := Client{Email: email, Key: key}
	records, err := client.Search(ctx, `protocol=="mdns"`, []string{"ip", "port", "host", "protocol", "banner"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) == 0 {
		t.Fatal("expected at least one FOFA mDNS record")
	}
}

