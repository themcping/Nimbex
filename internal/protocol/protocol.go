package protocol

import (
	"net/http"
	"strings"
)

// RelayRequest is the encrypted JSON payload sent from the CLI client to Apps Script.
type RelayRequest struct {
	Action  string              `json:"action"` // "ping" or "fetch"
	Method  string              `json:"method,omitempty"`
	URL     string              `json:"url,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
	BodyB64 string              `json:"body_b64,omitempty"`
	TS      int64               `json:"ts"`
}

// RelayResponse is the encrypted JSON payload returned by Apps Script.
type RelayResponse struct {
	OK      bool                `json:"ok"`
	Action  string              `json:"action,omitempty"`
	Runtime string              `json:"runtime,omitempty"`
	Status  int                 `json:"status,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
	BodyB64 string              `json:"body_b64,omitempty"`
	Error   string              `json:"error,omitempty"`
	TS      int64               `json:"ts,omitempty"`
}

var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"proxy-connection":    true,
	"te":                  true,
	"trailers":            true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

// FilterHeaders strips hop-by-hop headers before forwarding through the relay.
func FilterHeaders(src http.Header) map[string][]string {
	out := make(map[string][]string, len(src))
	for k, vals := range src {
		if hopByHopHeaders[strings.ToLower(k)] {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

// CopyResponseHeaders writes filtered relay headers onto an http.Header map.
func CopyResponseHeaders(dst http.Header, src map[string][]string) {
	for k, vals := range src {
		lower := strings.ToLower(k)
		if hopByHopHeaders[lower] || lower == "content-length" || lower == "content-encoding" {
			// UrlFetchApp automatically decompresses gzip/deflate bodies, so we drop
			// stale Content-Encoding and Content-Length headers and let Go set accurate ones.
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
