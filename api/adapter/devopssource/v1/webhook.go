// Package devopssourcev1 describes the bounded webhook metadata shared by
// the platform gateway, private relay and DevOps. It has no credentials and
// does not decide which adapter owns a connection.
package devopssourcev1

import (
	"unicode"
	"unicode/utf8"

	devopsv1 "github.com/xiak/matrix/api/devops/v1"
)

const (
	GiteaAdapterID devopsv1.ResourceID = "source-adapter-gitea-v1"
	GiteaEvent                         = "X-Gitea-Event"
	GiteaDelivery                      = "X-Gitea-Delivery"
	GiteaSignature                     = "X-Gitea-Signature"
	GiteaRelayPath                     = "/gitea"
)

type webhookProtocol struct {
	relayPath string
	required  []string
}

// Only reviewed wire contracts belong here. Names use Go's canonical MIME
// spelling. Neither the provider nor the connection supplies this list.
var protocols = map[devopsv1.ResourceID]webhookProtocol{
	GiteaAdapterID: {relayPath: GiteaRelayPath, required: []string{GiteaEvent, GiteaDelivery, GiteaSignature}},
}

// RelayPath is empty for an unknown adapter or one without a managed relay.
// The binding is fixed by the process, never selected by an incoming path.
func RelayPath(adapter devopsv1.ResourceID) string {
	return protocols[adapter].relayPath
}

// ForwardWebhookHeaders copies just the admitted metadata. Keep duplicate
// values intact so the destination cannot mistake them for a single value.
func ForwardWebhookHeaders(dst, src map[string][]string) {
	for _, protocol := range protocols {
		for _, key := range protocol.required {
			if values := src[key]; len(values) != 0 {
				dst[key] = append([]string(nil), values...)
			}
		}
	}
}

// WebhookHeaders contains untrusted alternatives, never a routing decision.
// A sender may also include compatibility headers for another protocol.
type WebhookHeaders map[devopsv1.ResourceID]map[string]string

func ReadWebhookHeaders(headers map[string][]string) WebhookHeaders {
	return collect(headers, protocols)
}

func collect(headers map[string][]string, allowed map[devopsv1.ResourceID]webhookProtocol) WebhookHeaders {
	result := make(WebhookHeaders)
protocol:
	for id, p := range allowed {
		fields := make(map[string]string, len(p.required))
		for _, key := range p.required {
			values := headers[key]
			if len(values) != 1 || !validValue(values[0]) {
				continue protocol
			}
			fields[key] = values[0]
		}
		result[id] = fields
	}
	return result
}

func validValue(value string) bool {
	if len(value) == 0 || len(value) > 256 || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}
