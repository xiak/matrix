// Package ovhcloud is the source-side meter for anonymous text probes.
// The product process sends only synthetic input to a fixed provider URL.
// Neither IAM credentials nor commercial terms enter that request.
package ovhcloud

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
)

const (
	Provider = "ovhcloud"
	Model    = "Mistral-Small-3.2-24B-Instruct-2506"
	endpoint = "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/chat/completions"
)

// Estimate is deliberately local. The single-message template is an
// approximation and can never replace the provider's usage receipt.
func Estimate(text string) (int64, error) {
	if strings.TrimSpace(text) == "" || len(text) > 8192 || !utf8.ValidString(text) {
		return 0, cost.Invalid
	}
	var ascii, other int64
	for _, r := range text {
		if r < utf8.RuneSelf {
			ascii++
		} else {
			other++
		}
	}
	return 4 + (ascii+3)/4 + other, nil
}

func Complete(ctx context.Context, call, text string, limit int64) (cost.TokenUsage, error) {
	if _, err := Estimate(text); err != nil || limit <= 0 || limit > 1024 || !cost.ValidTokenID(call) {
		return cost.TokenUsage{}, cost.Invalid
	}
	body, _ := json.Marshal(map[string]any{"model": Model, "messages": []map[string]string{{"role": "user", "content": text}}, "stream": false, "temperature": 0, "max_tokens": limit})
	client := http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return complete(ctx, &client, body, call, limit)
}

func complete(ctx context.Context, client *http.Client, body []byte, call string, limit int64) (cost.TokenUsage, error) {
	// Retry explicit rate refusals only. Never regenerate on transport
	// failures or after a malformed success response.
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return cost.TokenUsage{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return cost.TokenUsage{}, cost.Incomplete
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			resp.Body.Close()
			delay := 65 * time.Second
			if v := resp.Header.Get("Retry-After"); v != "" {
				if seconds, err := strconv.ParseUint(v, 10, 32); err == nil {
					delay = max(delay, time.Duration(seconds)*time.Second)
				} else if date, err := http.ParseTime(v); err == nil {
					delay = max(delay, time.Until(date))
				} else {
					return cost.TokenUsage{}, cost.Incomplete
				}
			}
			if attempt == 2 || delay > 2*time.Minute {
				break
			}
			select {
			case <-ctx.Done():
				return cost.TokenUsage{}, ctx.Err()
			case <-time.After(delay):
			}
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return cost.TokenUsage{}, cost.Incomplete
		}
		var fields map[string]json.RawMessage
		if contractjson.DecodeObject(resp.Body, 1<<20, &fields) != nil {
			return cost.TokenUsage{}, cost.Incomplete
		}
		return usage(fields, call, limit)
	}
	return cost.TokenUsage{}, cost.Incomplete
}

func usage(fields map[string]json.RawMessage, call string, limit int64) (cost.TokenUsage, error) {
	var id, model, kind string
	var v struct {
		Input  *int64 `json:"prompt_tokens"`
		Output *int64 `json:"completion_tokens"`
		Total  *int64 `json:"total_tokens"`
		Detail *struct {
			Cached *int64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	}
	// Optional provider metadata must not be added on top of total output.
	if fields["error"] != nil || json.Unmarshal(fields["object"], &kind) != nil || kind != "chat.completion" ||
		json.Unmarshal(fields["model"], &model) != nil || model != Model || json.Unmarshal(fields["id"], &id) != nil || !cost.ValidTokenID(id) ||
		json.Unmarshal(fields["usage"], &v) != nil || v.Input == nil || v.Output == nil || v.Total == nil {
		return cost.TokenUsage{}, cost.Incomplete
	}
	n := cost.Tokens{Input: *v.Input, Output: *v.Output}
	if v.Detail != nil && v.Detail.Cached != nil {
		n.Cached = *v.Detail.Cached
	}
	if n.Input < 1 || n.Input > 1000000 || n.Output < 0 || n.Output > limit || n.Cached < 0 || n.Cached > n.Input || n.Input+n.Output != *v.Total {
		return cost.TokenUsage{}, cost.Invalid
	}
	return cost.TokenUsage{Call: call, Provider: Provider, Model: Model, Receipt: id, Usage: n, Total: *v.Total}, nil
}
