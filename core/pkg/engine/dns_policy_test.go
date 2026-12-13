//go:build with_core_runtime

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	boxdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

type testResolvers struct {
	adapter.DNSTransportManager
	mu      sync.Mutex
	calls   []string
	replies map[string]int
	final   string
}
type testDNS struct {
	adapter.DNSTransport
	servers *testResolvers
	tag     string
}

func (d *testResolvers) Transport(tag string) (adapter.DNSTransport, bool) {
	return &testDNS{servers: d, tag: tag}, true
}
func (d *testResolvers) Default() adapter.DNSTransport { srv, _ := d.Transport(d.final); return srv }
func (d *testDNS) Tag() string                         { return d.tag }
func (d *testDNS) Type() string                        { return "udp" }
func (d *testDNS) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	d.servers.mu.Lock()
	defer d.servers.mu.Unlock()
	d.servers.calls = append(d.servers.calls, d.tag)
	code := d.servers.replies[d.tag]
	if code < 0 {
		return nil, errors.New("test resolver down")
	}
	return new(dns.Msg).SetRcode(q, code), nil
}
func (d *testDNS) ExchangeAsync(ctx context.Context, q *dns.Msg, cb func(*dns.Msg, error)) {
	cb(d.Exchange(ctx, q))
}

// Exercise the pinned sing-box router, including its response matching and
// negative answers, without opening a socket or using a system resolver.
func TestDNSRuntimePolicy(t *testing.T) {
	const local = "dns-local"
	const main = "dns-remote-0"
	const backup = "dns-fallback-0"
	for _, tc := range []struct {
		name, host, settings string
		replies              map[string]int
		expected             []string
	}{
		{"healthy", "proxy.test", "", nil, []string{main}},
		{"timeout", "proxy.test", "", map[string]int{main: -1}, []string{main, backup}},
		{"servfail", "other.test", "", map[string]int{main: dns.RcodeServerFailure}, []string{main, backup}},
		{"nxdomain", "other.test", "", map[string]int{main: dns.RcodeNameError}, []string{main}},
		{"direct", "direct.test", "", nil, []string{local}},
		{"direct-system-off", "direct.test", "dns-direct-system=false", nil, []string{main}},
		{"fallback-off", "direct.test", "dns-direct-fallback-proxy=false", map[string]int{local: -1}, []string{local}},
		{"direct-fallback", "direct.test", "dns-direct-fallback-proxy=true", map[string]int{local: -1}, []string{local, main}},
		{"bootstrap", "vpn.test", "", nil, []string{local}},
		{"no-system", "proxy.test", "dns-fallback-system=false", map[string]int{main: -1, backup: -1}, []string{main, backup}},
		{"blocked", "blocked.test", "", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, _ := confparser.Parse("[General]\ndns-server=192.0.2.2\nfallback-dns-server=192.0.2.3\ndns-cache=false\ndns-resolver-stale-cache=true\n"+tc.settings+"\n[Rule]\nDOMAIN,proxy.test,PROXY\nDOMAIN,direct.test,DIRECT\nDOMAIN,blocked.test,REJECT\nFINAL,PROXY", "base")
			plan, err := compiler.Compile(compiler.CompileInput{ActiveNode: &subparser.Node{Protocol: subparser.ProtocolTrojan, Server: "vpn.test", Port: 443, Password: "example"}, Merged: confparser.Merge(base, nil), AndroidMode: true, SystemDNSServer: "192.0.2.4"})
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(plan.SingBoxConfig["dns"])
			ctx := include.Context(t.Context())
			opts, err := sjson.UnmarshalExtendedContext[option.DNSOptions](ctx, raw)
			if err != nil {
				t.Fatal(err)
			}
			if !opts.DisableCache || opts.Optimistic != nil {
				t.Fatal("cache should stay disabled")
			}
			servers := &testResolvers{replies: tc.replies, final: opts.Final}
			ctx = service.ContextWith[adapter.DNSTransportManager](ctx, servers)
			factory := log.NewNOPFactory()
			router, err := boxdns.NewRouter(ctx, factory, opts)
			if err != nil {
				t.Fatal(err)
			}
			if err = router.Initialize(opts.Rules); err != nil {
				t.Fatal(err)
			}
			scope := adapter.NewScope(ctx, factory.NewLogger("test"))
			defer scope.Close()
			if err = router.Start(adapter.StartStateStart, scope); err != nil {
				t.Fatal(err)
			}
			answer, err := router.Exchange(ctx, new(dns.Msg).SetQuestion(tc.host+".", dns.TypeA), adapter.DNSQueryOptions{})
			servers.mu.Lock()
			defer servers.mu.Unlock()
			if !slices.Equal(servers.calls, tc.expected) {
				t.Fatalf("DNS servers %v, want %v (%v)", servers.calls, tc.expected, err)
			}
			if len(tc.expected) > 0 && tc.replies[tc.expected[len(tc.expected)-1]] >= 0 &&
				(err != nil || answer == nil || answer.Rcode != tc.replies[tc.expected[len(tc.expected)-1]]) {
				t.Fatalf("unexpected result %v %v", answer, err)
			}
		})
	}
}
