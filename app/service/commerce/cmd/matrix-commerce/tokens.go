package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/xiak/matrix/api/contractjson"
	"github.com/xiak/matrix/app/service/commerce/internal/data/ovhcloud"
	"github.com/xiak/matrix/app/service/commerce/internal/domain/cost"
	"github.com/xiak/matrix/app/service/commerce/internal/usecase"
	"github.com/xiak/matrix/app/service/internal/processconfig"
)

// Run separately from the commercial service. No database access is
// required. A retained receipt can be submitted again without inference.
func meterTokens(ctx context.Context, file, receipt string) error {
	var in struct {
		Endpoint      string `json:"endpoint"`
		Certificate   []byte `json:"certificate"`
		Credential    string `json:"credential"`
		Study         string `json:"study"`
		Call          string `json:"call"`
		Revision      string `json:"revision"`
		SyntheticText string `json:"syntheticText"`
	}
	raw, err := processconfig.ReadFile(file, 65536, true)
	if err != nil {
		return err
	}
	defer clear(raw)
	if contractjson.DecodeObjectBytes(raw, 65536, &in) != nil || !cost.ValidTokenID(in.Study) || !cost.ValidTokenID(in.Call) || len(in.Revision) != 64 || in.Credential == "" || receipt == "" {
		return cost.Invalid
	}
	u, err := url.Parse(in.Endpoint)
	roots := x509.NewCertPool()
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || in.Endpoint != "https://"+u.Host || !roots.AppendCertsFromPEM(in.Certificate) {
		return cost.Invalid
	}
	client := &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	post := func(path string, v, out any) error {
		data, err := json.Marshal(v)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, in.Endpoint+"/v1/token-studies/"+in.Study+"/"+path, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+in.Credential)
		res, err := client.Do(req)
		req.Header.Del("Authorization")
		if err != nil {
			return cost.Incomplete
		}
		defer res.Body.Close()
		if res.StatusCode == 204 && out == nil {
			return nil
		}
		if res.StatusCode != 200 || out == nil {
			return cost.Conflict
		}
		return contractjson.DecodeObject(res.Body, 16384, out)
	}
	var saved struct {
		Study    string          `json:"study"`
		Revision string          `json:"revision"`
		Usage    cost.TokenUsage `json:"usage"`
	}
	if _, err := os.Lstat(receipt); err == nil {
		data, err := processconfig.ReadFile(receipt, 16384, true)
		if err != nil || contractjson.DecodeObjectBytes(data, 16384, &saved) != nil || saved.Study != in.Study || saved.Revision != in.Revision || saved.Usage.Call != in.Call {
			return cost.Conflict
		}
		return post("usage", saved.Usage, nil)
	} else if !os.IsNotExist(err) {
		return err
	}
	n, err := ovhcloud.Estimate(in.SyntheticText)
	if err != nil || strings.TrimSpace(in.Credential) != in.Credential {
		return cost.Invalid
	}
	var ack struct {
		Call     string      `json:"call"`
		Limit    int64       `json:"limit"`
		Expected cost.Tokens `json:"expected"`
	}
	f, err := os.OpenFile(receipt, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	plan := usecase.TokenRequest{Call: in.Call, Revision: in.Revision, Input: n, Model: ovhcloud.Model, Provider: ovhcloud.Provider}
	if err = post("estimates", plan, &ack); err != nil {
		return err
	}
	if ack.Call != in.Call || ack.Expected.Input != n || ack.Limit < ack.Expected.Output || ack.Limit > 1024 {
		return cost.Invalid
	}
	if err = json.NewEncoder(os.Stdout).Encode(ack); err != nil {
		return err
	}
	saved.Study, saved.Revision = in.Study, in.Revision
	saved.Usage, err = ovhcloud.Complete(ctx, in.Call, in.SyntheticText, ack.Limit)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(f).Encode(saved); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return post("usage", saved.Usage, nil)
}
