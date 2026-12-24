package alert

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"firewall/pkg/config"
)

func TestAttackStartAndEndAreSentOnce(t *testing.T) {
	got := make(chan map[string]any, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		got <- m
	}))
	defer srv.Close()
	stop := make(chan struct{})
	defer close(stop)
	n := New(stop)
	cfg := config.DefaultConfig()
	cfg.AlertWebhookURL = srv.URL
	now := time.Now()

	next := func(want string) {
		t.Helper()
		select {
		case m := <-got:
			if m["event"] != want {
				t.Fatalf("event = %v, want %s", m["event"], want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no %s notification", want)
		}
	}
	n.Observe(Sample{Mode: "NORMAL", BlockedPerSec: 5}, cfg, now)
	for i := range 10 { // a continuing attack must not repeat the alert
		n.Observe(Sample{Mode: "CRITICAL", BlockedPerSec: 500}, cfg, now.Add(time.Duration(i)*time.Second))
	}
	next("attack_started")
	n.Observe(Sample{Mode: "NORMAL"}, cfg, now.Add(30*time.Second))
	n.Observe(Sample{Mode: "NORMAL"}, cfg, now.Add(70*time.Second))
	next("attack_ended")

	// A second attack inside the minimum interval stays silent.
	n.Observe(Sample{Mode: "NORMAL", XDPDropPPS: 1e6}, cfg, now.Add(80*time.Second))
	select {
	case m := <-got:
		t.Fatalf("unexpected notification %v", m)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestPayloadPerService(t *testing.T) {
	m := message{text: "x", chatID: "42", event: "e"}
	for u, key := range map[string]string{
		"https://discord.com/api/webhooks/1/s":        "content",
		"https://api.telegram.org/bot1:s/sendMessage": "chat_id",
		"https://hooks.slack.com/services/a":          "text",
		"https://example.com/hook":                    "event",
	} {
		m.url = u
		if _, ok := payload(m, "h")[key]; !ok {
			t.Errorf("%s: payload lacks %q", u, key)
		}
	}
}

func TestSendErrorHidesWebhookSecret(t *testing.T) {
	n := &Notifier{client: &http.Client{Timeout: time.Second}}
	for _, u := range []string{"http://127.0.0.1:1/SECRET", "://SECRET"} {
		if err := n.send(message{url: u}); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: err = %v", u, err)
		}
	}
}
