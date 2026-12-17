// Package iam revalidates each caller with the configured IAM authority.
// This identity lookup never grants commerce or resource permissions.
package iam

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
)

type Authority struct {
	url    string
	client *http.Client
}

func New(endpoint string) (*Authority, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery ||
		!(u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return nil, usecase.Denied
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &Authority{endpoint + "/v1/auth/me", &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (a *Authority) Identity(ctx context.Context, token string) (string, string, error) {
	if token == "" || strings.ContainsAny(token, " \r\n\t,") {
		return "", "", usecase.Denied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.url, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := a.client.Do(req)
	req.Header.Del("Authorization")
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var current iamv1.CurrentIdentity
	if resp.StatusCode != http.StatusOK || contractjson.DecodeObject(resp.Body, 2<<20, &current) != nil || iamv1.ValidateCurrentIdentity(current) != nil {
		return "", "", usecase.Denied
	}
	return string(current.Account.ID), string(current.User.ID), nil
}
