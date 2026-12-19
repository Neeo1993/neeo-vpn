package antidpi

import (
	"crypto/tls"
	"errors"
	"io"
	"strings"
)

// ProbeFailure refines only local HTTPS handshake failures. The VPN retry
// policy continues to use FailureCategory. Never export raw error strings,
// which may include hostnames, certificate subjects or response bytes.
func ProbeFailure(stage string, err error) string {
	if err == nil || stage != "tls" {
		return FailureCategory(err)
	}
	var header tls.RecordHeaderError
	msg := strings.ToLower(err.Error())
	switch {
	case errors.As(err, &header), strings.Contains(msg, "first record does not look like a tls handshake"), strings.Contains(msg, "http response to https client"):
		return "tls_header"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "tls_truncated"
	case errors.Is(err, io.EOF):
		return "tls_eof"
	case strings.Contains(msg, "bad record mac"), strings.Contains(msg, "bad record authentication"):
		return "tls_bad_record"
	case strings.Contains(msg, "handshake failure"):
		return "tls_handshake"
	case strings.Contains(msg, "protocol version"), strings.Contains(msg, "unsupported version"):
		return "tls_version"
	case strings.Contains(msg, "no application protocol"), strings.Contains(msg, "alpn"):
		return "tls_alpn"
	case strings.Contains(msg, "unrecognized name"):
		return "tls_name"
	case strings.Contains(msg, "unexpected message"), strings.Contains(msg, "unexpected handshake"), strings.Contains(msg, "unexpected record"):
		return "tls_message"
	case strings.Contains(msg, "remote error: tls:"):
		return "tls_peer_alert"
	case strings.Contains(msg, "local error: tls:"):
		return "tls_local_alert"
	}
	if reason := FailureCategory(err); reason != "other" {
		return reason
	}
	return "tls_unknown"
}
