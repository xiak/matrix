package ovhcloud

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
)

type modelTransport func(*http.Request) (*http.Response, error)

func (f modelTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestInputEstimateAndReceipt(t *testing.T) {
	if v, err := Estimate("中文 abc"); err != nil || v != 7 {
		t.Fatal(v, err)
	}
	if _, err := Estimate(" "); err == nil {
		t.Fatal("blank input")
	}
	const valid = `{"id":"abc","object":"chat.completion","model":"` + Model + `","usage":{"prompt_tokens":30,"completion_tokens":8,"total_tokens":38,"prompt_tokens_details":{"cached_tokens":12}},"choices":[{"message":{"content":"not ledger evidence"}}]}`
	for i, body := range []string{
		valid, strings.Replace(valid, Model, "other", 1), strings.Replace(valid, "38", "58", 1),
		strings.Replace(valid, "12", "31", 1), strings.Replace(valid, "30", "null", 1),
		strings.Replace(valid, `"total_tokens":38`, `"total_tokens":38,"total_tokens":38`, 1),
		strings.Replace(valid, `"completion_tokens":8,`, "", 1),
		strings.Replace(valid, `"id":"abc"`, `"id":""`, 1),
	} {
		calls := 0
		client := &http.Client{Transport: modelTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.String() != endpoint || r.Header.Get("Authorization") != "" {
				t.Fatal("credential leak")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		got, err := complete(t.Context(), client, nil, "call", 10)
		if calls != 1 || (i == 0) != (err == nil) {
			t.Fatal("response", i, calls, err)
		}
		if i == 0 && (got.Usage != (cost.Tokens{Input: 30, Cached: 12, Output: 8}) || got.Receipt != "abc") {
			t.Fatal(got)
		}
	}
}

func TestAmbiguousResultNeverGeneratesAgain(t *testing.T) {
	for _, status := range []int{0, 503, 429} {
		calls := 0
		client := &http.Client{Transport: modelTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if status == 0 {
				return nil, errors.New("response lost")
			}
			return &http.Response{StatusCode: status, Body: http.NoBody, Header: http.Header{"Retry-After": {"300"}}}, nil
		})}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, err := complete(ctx, client, nil, "call", 10)
		cancel()
		if calls != 1 || !errors.Is(err, cost.Incomplete) {
			t.Fatal("unconfirmed provider status", status, calls, err)
		}
	}
}
