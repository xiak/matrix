// Package sourcehttp enforces common read transport and response limits
// across the source providers. Provider paths and credentials stay separate.
package sourcehttp

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maximumJSONDepth  = 64
	maximumJSONTokens = 65_536
	ReadTimeout       = 5 * time.Second
)

func ReadClient(roots *x509.CertPool) *http.Client {
	dialer := &net.Dialer{Timeout: ReadTimeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   ReadTimeout,
		ResponseHeaderTimeout: ReadTimeout,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   ReadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("provider redirects are not permitted")
		},
	}
}

func ValidJSONMediaType(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(value)
	if err != nil || mediaType != "application/json" {
		return false
	}
	for name, parameter := range parameters {
		if name != "charset" || !strings.EqualFold(parameter, "utf-8") {
			return false
		}
	}
	return true
}

type jsonBudget struct {
	remaining int
}

func RejectAmbiguousJSON(document []byte) error {
	if !utf8.Valid(document) {
		return errors.New("provider JSON is not UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	budget := &jsonBudget{remaining: maximumJSONTokens}
	if err := walkJSON(decoder, budget, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("provider JSON contains multiple values")
	}
	return nil
}

func walkJSON(decoder *json.Decoder, budget *jsonBudget, depth int) error {
	if depth > maximumJSONDepth || budget.remaining < 1 {
		return errors.New("provider JSON complexity is invalid")
	}
	budget.remaining--
	token, err := decoder.Token()
	if err != nil {
		return errors.New("provider JSON is invalid")
	}
	delimiter, composite := token.(json.Delim)
	if !composite {
		return nil
	}
	switch delimiter {
	case '{':
		keys := make(map[string]struct{})
		for decoder.More() {
			if budget.remaining < 1 {
				return errors.New("provider JSON complexity is invalid")
			}
			budget.remaining--
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok {
				return errors.New("provider JSON object is invalid")
			}
			folded := strings.ToLower(key)
			if _, duplicate := keys[folded]; duplicate {
				return errors.New("provider JSON contains duplicate keys")
			}
			keys[folded] = struct{}{}
			if err := walkJSON(decoder, budget, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("provider JSON object is invalid")
		}
	case '[':
		for decoder.More() {
			if err := walkJSON(decoder, budget, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("provider JSON array is invalid")
		}
	default:
		return errors.New("provider JSON delimiter is invalid")
	}
	return nil
}
