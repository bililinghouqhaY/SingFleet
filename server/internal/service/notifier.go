package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var telegramToken = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

const (
	maxNotifierSent  = 2048
	maxNotifierQueue = 64
)

type Notifier struct {
	DB     *sql.DB
	mu     sync.Mutex
	sent   map[string]time.Time
	queue  chan Alert
	once   sync.Once
	Client *http.Client
}

// AlertCategorySetting maps an Alert.Key prefix to its optional Telegram
// notification preference setting key in system_settings.
func AlertCategorySetting(key string) string {
	switch {
	case strings.HasPrefix(key, "user80/"), strings.HasPrefix(key, "user100/"):
		return "tg_notify_user_quota"
	case strings.HasPrefix(key, "node80/"), strings.HasPrefix(key, "pause/"):
		return "tg_notify_node_quota"
	case strings.HasPrefix(key, "sec-ban:"):
		return "tg_notify_security_ban"
	case strings.HasPrefix(key, "active-ip-share:"):
		return "tg_notify_account_sharing"
	case strings.HasPrefix(key, "traffic-spike:"):
		return "tg_notify_traffic_spike"
	case strings.HasPrefix(key, "sub-leak:"):
		return "tg_notify_sub_leak"
	case strings.HasPrefix(key, "acme-"):
		return "tg_notify_cert_acme"
	case strings.HasPrefix(key, "egress-"):
		return "tg_notify_egress_proxy"
	case strings.HasPrefix(key, "agent-"):
		return "tg_notify_agent_error"
	default:
		return ""
	}
}

func (n *Notifier) startWorker() {
	n.once.Do(func() {
		n.queue = make(chan Alert, maxNotifierQueue)
		go func() {
			for a := range n.queue {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				if err := n.sendAlert(ctx, a, false); err != nil {
					log.Printf("Telegram alert: %v", err)
				}
				cancel()
			}
		}()
	})
}

func (n *Notifier) Notify(a Alert) {
	now := time.Now()
	n.mu.Lock()
	if n.sent == nil {
		n.sent = map[string]time.Time{}
	}
	var oldestKey string
	var oldestTime time.Time
	for k, t := range n.sent {
		if now.Sub(t) > time.Hour {
			delete(n.sent, k)
		} else if oldestKey == "" || t.Before(oldestTime) {
			oldestKey, oldestTime = k, t
		}
	}
	if _, ok := n.sent[a.Key]; ok {
		n.mu.Unlock()
		return
	}
	if len(n.sent) >= maxNotifierSent && oldestKey != "" {
		delete(n.sent, oldestKey)
	}
	n.sent[a.Key] = now
	n.mu.Unlock()
	n.startWorker()
	select {
	case n.queue <- a:
	default:
		log.Printf("Telegram alert queue full; dropped key=%s", a.Key)
	}
}
func (n *Notifier) TestTelegram(ctx context.Context) error {
	return n.sendAlert(ctx, Alert{Message: "测试通知"}, true)
}
func (n *Notifier) sendAlert(ctx context.Context, a Alert, test bool) error {
	s, err := Settings(ctx, n.DB)
	if err != nil {
		return err
	}
	if !test {
		if s["tg_enabled"] != "true" {
			return nil
		}
		if pref := AlertCategorySetting(a.Key); pref != "" && s[pref] == "false" {
			return nil
		}
	}
	if !telegramToken.MatchString(s["tg_bot_token"]) || s["tg_chat_id"] == "" {
		return errors.New("configure a Telegram bot token and chat ID")
	}
	form := url.Values{"chat_id": {s["tg_chat_id"]}, "text": {"SingFleet · " + a.Message}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+s["tg_bot_token"]+"/sendMessage", strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("invalid Telegram request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("Telegram connection failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("Telegram returned HTTP %d", resp.StatusCode)
	}
	var result struct{ OK bool }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil || !result.OK {
		return errors.New("Telegram did not confirm delivery")
	}
	return nil
}
