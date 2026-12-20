package antidpi

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// Classify before storing. Raw errors can include the destination address.
func dialFailure(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETDOWN), errors.Is(err, syscall.EADDRNOTAVAIL):
		return "unreachable"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "denied"
	case errors.Is(err, syscall.ETIMEDOUT):
		return "timeout"
	}
	return FailureCategory(err)
}

// Count actual address attempts separately from the two logical rounds.
// Persist only counts and normalized failure categories, never DNS answers.
type FamilyStats struct {
	Attempts int    `json:"attempts"`
	OK       int    `json:"ok"`
	MS       int64  `json:"best_ms,omitempty"`
	Failure  string `json:"failure,omitempty"`
	Stage    string `json:"stage,omitempty"`
}
type IPResults struct {
	IPv4 FamilyStats `json:"ipv4"`
	IPv6 FamilyStats `json:"ipv6"`
}

func (f *FamilyStats) merge(s FamilyStats) {
	f.Attempts += s.Attempts
	f.OK += s.OK
	if s.MS > 0 && (f.MS == 0 || s.MS < f.MS) {
		f.MS = s.MS
	}
	if s.Failure != "" {
		f.Failure = category(s.Failure)
		f.Stage = category(s.Stage)
	}
}

func (h *HostScore) recordIP(p Probe) {
	if p.OK || p.Stage == "tls" || p.Stage == "http" {
		h.Connected = true
	}
	if p.paths != nil {
		if h.IP == nil {
			h.IP = &IPResults{}
		}
		h.IP.IPv4.merge(p.paths.IPv4)
		h.IP.IPv6.merge(p.paths.IPv6)
	}
	if !p.OK && p.Stage == "tcp" {
		switch p.Failure {
		case "refused", "timeout", "unreachable", "reset", "denied":
			h.BeforeTLS++
		}
	}
}

func (ip *IPResults) sanitized() *IPResults {
	if ip == nil {
		return nil
	}
	var out IPResults
	out.IPv4.merge(ip.IPv4)
	out.IPv6.merge(ip.IPv6)
	return &out
}

// Validate every answer before dialing any of them, including addresses
// outside the sample. Keep the system's order within each family.
func mobileTargets(ips []netip.Addr) ([2][]netip.Addr, string) {
	var groups [2][]netip.Addr
	if len(ips) == 0 {
		return groups, "dns"
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !PublicProbeIP(ip) || ip.Zone() != "" {
			return [2][]netip.Addr{}, "non_public"
		}
		i := 0
		if ip.Is6() {
			i = 1
		}
		if len(groups[i]) == 0 || len(groups[i]) == 1 && groups[i][0] != ip {
			groups[i] = append(groups[i], ip)
		}
	}
	return groups, ""
}

type addressProbe func(context.Context, string) Probe

// An HTTP or TLS failure is evidence that at least one TCP path worked.
// Preserve that evidence even when the last address timed out.
func betterAttempt(p, best Probe) bool {
	if p.OK {
		return !best.OK || p.MS < best.MS
	}
	if best.OK {
		return false
	}
	return best.Failure == "" || best.Stage == "tcp" && p.Stage != "tcp" || p.Stage == "http" && best.Stage == "tls"
}

func probeAddresses(ctx context.Context, start time.Time, ips []netip.Addr, check addressProbe) Probe {
	groups, failure := mobileTargets(ips)
	if failure != "" {
		return Probe{Failure: failure}
	}
	paths := new(IPResults)
	stats := [2]*FamilyStats{&paths.IPv4, &paths.IPv6}
	var best [2]Probe
	var wg sync.WaitGroup
	// Both families share one deadline. Divide the remaining time between
	// same-family fallbacks, stopping at the first verified response per family.
	for family, addrs := range groups {
		if len(addrs) == 0 {
			continue
		}
		wg.Go(func() {
			for j, ip := range addrs {
				if ctx.Err() != nil {
					break
				}
				budget := 5 * time.Second
				if deadline, ok := ctx.Deadline(); ok {
					budget = time.Until(deadline)
				}
				if budget <= 0 {
					break
				}
				attempt, cancel := context.WithTimeout(ctx, budget/time.Duration(len(addrs)-j))
				p := check(attempt, net.JoinHostPort(ip.String(), "443"))
				cancel()
				p.MS = max(1, time.Since(start).Milliseconds())
				stat := FamilyStats{Attempts: 1, Stage: p.Stage, Failure: p.Failure}
				if p.OK {
					stat.OK = 1
					stat.MS = p.MS
				}
				stats[family].merge(stat)
				if betterAttempt(p, best[family]) {
					best[family] = p
				}
				if p.OK {
					break
				}
			}
		})
	}
	wg.Wait()
	result := best[0]
	if (best[1].OK || best[1].Failure != "") && betterAttempt(best[1], result) {
		result = best[1]
	}
	if !result.OK && result.Failure == "" {
		result.Failure = "timeout"
		if errors.Is(ctx.Err(), context.Canceled) {
			result.Failure = "cancelled"
		}
	}
	result.paths = paths
	return result
}
