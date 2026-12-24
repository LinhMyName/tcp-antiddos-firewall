// Package alert turns per-second telemetry into "attack started / attack ended" webhook notifications.
package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"firewall/pkg/config"
)

const quietPeriod = 60 * time.Second

// Sample is one telemetry observation.
type Sample struct {
	Mode          string // surge mode: NORMAL, ELEVATED, CRITICAL
	HTTPFlood     bool
	BlockedPerSec int64
	XDPDropPPS    int64
	MbpsIn        float64
	ActiveConns   int64
}

// Notifier tracks attack state. Observe must be called from a single goroutine.
type Notifier struct {
	client *http.Client
	queue  chan message
	host   string

	attacking   bool
	announced   bool
	startedAt   time.Time
	lastHot     time.Time
	lastAlert   time.Time
	peakBlocked int64
	peakXDP     int64
	peakMbps    float64
}

type message struct {
	url, chatID, event, text string
}

// New starts a Notifier whose sender stops when stop is closed.
func New(stop <-chan struct{}) *Notifier {
	host, _ := os.Hostname()
	n := &Notifier{
		client: &http.Client{Timeout: 10 * time.Second},
		queue:  make(chan message, 8),
		host:   host,
	}
	go func() {
		for {
			select {
			case <-stop:
				return
			case m := <-n.queue:
				if err := n.send(m); err != nil {
					fmt.Printf("[ALERT] Webhook delivery failed: %v\n", err)
				}
			}
		}
	}()
	return n
}

func reasons(s Sample, cfg *config.Config) []string {
	var out []string
	if s.Mode != "" && s.Mode != "NORMAL" {
		out = append(out, "chế độ phòng thủ "+s.Mode)
	}
	if s.HTTPFlood {
		out = append(out, "HTTP flood")
	}
	if cfg.AlertBlockedPerSec > 0 && s.BlockedPerSec >= int64(cfg.AlertBlockedPerSec) {
		out = append(out, fmt.Sprintf("%d lượt chặn/giây", s.BlockedPerSec))
	}
	if cfg.AlertXDPDropPPS > 0 && s.XDPDropPPS >= int64(cfg.AlertXDPDropPPS) {
		out = append(out, fmt.Sprintf("XDP loại %d gói/giây", s.XDPDropPPS))
	}
	return out
}

// Observe feeds one sample and queues a notification when an attack starts or has been quiet for a minute.
func (n *Notifier) Observe(s Sample, cfg *config.Config, now time.Time) {
	why := reasons(s, cfg)
	if len(why) > 0 {
		if !n.attacking {
			n.attacking, n.announced, n.startedAt = true, false, now
			n.peakBlocked, n.peakXDP, n.peakMbps = 0, 0, 0
		}
		n.lastHot = now
	}
	if !n.attacking {
		return
	}
	n.peakBlocked = max(n.peakBlocked, s.BlockedPerSec)
	n.peakXDP = max(n.peakXDP, s.XDPDropPPS)
	n.peakMbps = max(n.peakMbps, s.MbpsIn)

	if len(why) > 0 && !n.announced && (n.lastAlert.IsZero() || now.Sub(n.lastAlert) >= cfg.AlertMinIntervalSec) {
		n.announced, n.lastAlert = true, now
		n.enqueue(cfg, "attack_started", fmt.Sprintf("🚨 [%s] Phát hiện tấn công: %s. Lưu lượng vào %.1f Mbps, %d kết nối đang mở.",
			n.host, strings.Join(why, ", "), s.MbpsIn, s.ActiveConns))
	}
	if now.Sub(n.lastHot) >= quietPeriod {
		n.attacking = false
		if n.announced {
			n.enqueue(cfg, "attack_ended", fmt.Sprintf("✅ [%s] Tấn công đã dừng sau %s. Đỉnh: %d lượt chặn/giây, XDP loại %d gói/giây, %.1f Mbps vào.",
				n.host, n.lastHot.Sub(n.startedAt).Round(time.Second), n.peakBlocked, n.peakXDP, n.peakMbps))
		}
	}
}

func (n *Notifier) enqueue(cfg *config.Config, event, text string) {
	fmt.Printf("[ALERT] %s\n", text)
	if cfg.AlertWebhookURL == "" {
		return
	}
	select {
	case n.queue <- message{url: cfg.AlertWebhookURL, chatID: cfg.AlertTelegramChatID, event: event, text: text}:
	default: // a stuck webhook must never block or grow memory
	}
}

func payload(m message, host string) map[string]any {
	if u, err := url.Parse(m.url); err == nil {
		h := strings.ToLower(u.Hostname())
		if h == "discord.com" || h == "discordapp.com" || strings.HasSuffix(h, ".discord.com") {
			return map[string]any{"content": m.text}
		}
		if h == "api.telegram.org" {
			return map[string]any{"chat_id": m.chatID, "text": m.text}
		}
		if h == "hooks.slack.com" {
			return map[string]any{"text": m.text}
		}
	}
	return map[string]any{"event": m.event, "host": host, "text": m.text}
}

// send posts one message. Errors never include the URL, because webhook URLs contain secrets.
func (n *Notifier) send(m message) error {
	body, err := json.Marshal(payload(m, n.host))
	if err != nil {
		return err
	}
	resp, err := n.client.Post(m.url, "application/json", bytes.NewReader(body))
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return errors.New("invalid webhook request")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
