package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/ruleset"
)

func serveText(t *testing.T, initial string) (string, func(string)) {
	t.Helper()
	var body atomic.Value
	body.Store(initial)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		text := body.Load().(string)
		if text == "partial" {
			w.WriteHeader(206)
			text = "[Rule]\nFINAL,PROXY"
		}
		fmt.Fprint(w, text)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func(s string) { body.Store(s) }
}

func TestProfileProtectionAndPolicyChanges(t *testing.T) {
	for _, from := range []string{"DIRECT", "PROXY", "REJECT"} {
		for _, to := range []string{"DIRECT", "PROXY", "REJECT"} {
			if from == to {
				continue
			}
			t.Run(from+"-"+to, func(t *testing.T) {
				m, b := setupSelection(t)
				raw := "[Rule]\nFINAL," + from
				url, set := serveText(t, raw)
				ctx := AllowHTTPSource(t.Context(), url)
				p := m.GetConfig().Configs[0]
				p.Source = url
				p.RawCache = raw
				if _, err := m.UpdateConfigProfile(ctx, p); err != nil {
					t.Fatal(err)
				}
				if _, err := m.Start(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := m.RefreshConfigProfile(t.Context(), "one"); err != nil || b.starts != 1 {
					t.Fatal("unnecessary restart", err, b.starts)
				}
				set("[Rule]\nFINAL," + to)
				if _, err := m.RefreshConfigProfile(t.Context(), "one"); err != nil {
					t.Fatal(err)
				}
				state := diskSettings(t, m).Configs[0]
				if state.RawCache != raw || state.PendingID == "" || string(state.PendingFinal) != to || b.starts != 1 {
					t.Fatal("change applied without consent")
				}
				if _, err := m.changeRoutes(ctx, routeEdit{id: "one", decision: "keep", token: state.PendingID}); err != nil {
					t.Fatal(err)
				}
				if _, err := m.RefreshConfigProfile(ctx, "one"); err != nil {
					t.Fatal(err)
				}
				if _, err := m.changeRoutes(ctx, routeEdit{id: "one", decision: "apply", token: state.PendingID}); err == nil {
					t.Fatal("accepted stale confirmation")
				}
				state = m.GetConfig().Configs[0]
				set("invalid")
				if _, err := m.changeRoutes(ctx, routeEdit{id: "one", decision: "apply", token: state.PendingID}); err != nil {
					t.Fatal(err)
				}
				state = diskSettings(t, m).Configs[0]
				if string(state.EffectiveFinal) != to || state.Pending != nil || b.starts != 2 || state.Previous == nil {
					t.Fatal("did not apply the exact pending version")
				}
				if _, err := m.changeRoutes(ctx, routeEdit{id: "one", decision: "restore", token: state.Revision}); err != nil {
					t.Fatal(err)
				}
				if diskSettings(t, m).Configs[0].RawCache != raw || b.starts != 3 {
					t.Fatal("not restored")
				}
			})
		}
	}
}

func TestRejectedResponsesKeepWorkingTunnel(t *testing.T) {
	m, b := setupSelection(t)
	url, set := serveText(t, "")
	ctx := AllowHTTPSource(t.Context(), url)
	p := m.GetConfig().Configs[0]
	p.Source = url
	if _, err := m.UpdateConfigProfile(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "partial", "<html>no</html>", "[Rule]\nDOMAIN,a.test,DIRECT", "[Rule]\nFINAL,typo", "[Rule]\nFAKE,a,REJECT\nFINAL,DIRECT", "[Rule]\nIP-CIDR,1.2/34,PROXY\nFINAL,PROXY", "[Rule]\nFINAL,REJECT\nFINAL,DIRECT", "[Rule]\nDST-PORT,70000,PROXY\nFINAL,PROXY", "[General]\ndns-server=bad\n[Rule]\nFINAL,PROXY"} {
		set(bad)
		if _, err := m.RefreshConfigProfile(ctx, p.ID); err == nil {
			t.Fatalf("accepted %q", bad)
		}
		got := diskSettings(t, m).Configs[0]
		if b.starts != 1 || b.stops != 0 || got.RawCache != p.RawCache || got.Pending != nil || got.LastAttempt == "" {
			t.Fatalf("overwrote good profile for %q", bad)
		}
	}
}

func TestModulePriorityAndMandatoryCache(t *testing.T) {
	m, b := setupSelection(t)
	url, set := serveText(t, "[Rule]\nDOMAIN,first.test,REJECT\nFINAL,DIRECT")
	ctx := AllowHTTPSource(t.Context(), url)
	modules := []ModuleEntry{{Name: "required", Source: url, Required: true, Enabled: true}}
	if _, err := m.changeRoutes(ctx, routeEdit{modules: &modules}); err != nil {
		t.Fatal(err)
	}
	p := m.GetConfig().Configs[0]
	p.RawCache = "[Rule]\nDOMAIN,base.test,PROXY\nFINAL,REJECT"
	p.CustomRules = []CustomRuleEntry{{Enabled: true, Type: "DOMAIN", Value: "override.test", Policy: "DIRECT"}}
	if _, err := m.UpdateConfigProfile(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Index(b.plan, "first.test") >= strings.Index(b.plan, "override.test") || strings.Index(b.plan, "override.test") >= strings.Index(b.plan, "base.test") {
		t.Fatal("incorrect precedence")
	}
	set("<html>")
	insp, err := m.RefreshConfigProfile(ctx, "one")
	if err != nil || len(insp.Warnings) == 0 || len(insp.WarningMessages) == 0 || insp.WarningMessages[0].Code != "moduleCached" || b.starts != 1 {
		t.Fatal("did not reuse module", err, insp.Warnings)
	}
	set("[Rule]\nFINAL,PROXY")
	if _, err = m.RefreshConfigProfile(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	p = diskSettings(t, m).Configs[0]
	if p.EffectiveFinal != "DIRECT" || p.PendingFinal != "PROXY" || p.ResultCode != resultPending || b.starts != 1 {
		t.Fatal("module change not held")
	}
	set("invalid")
	modules[0].Source = url + "/other"
	if _, err = m.changeRoutes(AllowHTTPSource(ctx, modules[0].Source), routeEdit{modules: &modules}); err == nil || b.starts != 1 {
		t.Fatal("mandatory missing module")
	}
	modules[0].Required = false
	insp, err = m.changeRoutes(AllowHTTPSource(ctx, modules[0].Source), routeEdit{modules: &modules})
	if err != nil || len(insp.Warnings) == 0 {
		t.Fatal("optional module", err)
	}
}

func TestImmutableRuleBundleRollback(t *testing.T) {
	m, b := setupSelection(t)
	list, set := serveText(t, "DOMAIN,a.test")
	ctx := AllowHTTPSource(t.Context(), list)
	p := m.GetConfig().Configs[0]
	p.RawCache = "[Rule]\nRULE-SET," + list + ",REJECT\nFINAL,PROXY"
	if _, err := m.UpdateConfigProfile(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	prev := b.plan
	cached := m.listPath(diskSettings(t, m).Configs[0], list)
	set("DOMAIN,b.test")
	b.failStarts = 1
	if _, err := m.RefreshConfigProfile(ctx, p.ID); err == nil {
		t.Fatal("failed start accepted")
	}
	if b.plan != prev || cached != m.listPath(diskSettings(t, m).Configs[0], list) || !fileExistsNonEmpty(cached) {
		t.Fatal("rollback lost live data")
	}
	set("DOMAIN,b.test\nBOGUS,rule")
	if insp, err := m.RefreshConfigProfile(ctx, p.ID); err != nil || len(insp.Warnings) == 0 || b.plan != prev {
		t.Fatal("bad list overwrote cache", err)
	}
	for _, val := range []string{"b", "c", "d", "e"} {
		set("DOMAIN," + val + ".test")
		if _, err := m.RefreshConfigProfile(ctx, p.ID); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := os.ReadDir(m.storeDir())
	if len(files) != 2 {
		t.Fatalf("expected current and previous list, got %d files", len(files))
	}
	if _, err := m.Stop(); err != nil {
		t.Fatal(err)
	}
	set("no data")
	other, backend := selectionManager(t, m.dataDir)
	if _, err := other.Start(t.Context()); err != nil || backend.starts != 1 {
		t.Fatal("restart without download", err)
	}
}

func TestChooseFinalAndHTTPConsent(t *testing.T) {
	m, _ := setupSelection(t)
	u, _ := serveText(t, "DOMAIN,one.test")
	v, _ := serveText(t, "DOMAIN,two.test")
	text := "[Rule]\nRULE-SET," + u + ",PROXY\nRULE-SET," + v + ",REJECT"
	if _, _, err := m.AddConfigProfile(t.Context(), "x", "", text); !errors.Is(err, errChooseFinal) {
		t.Fatal("no choice", err)
	}
	ctx := context.WithValue(t.Context(), choiceKey{}, choices{final: confparser.PolicyREJECT})
	var prompt *sourceConsent
	if _, _, err := m.AddConfigProfile(ctx, "x", "", text); !errors.As(err, &prompt) || len(prompt.IDs) != 2 {
		t.Fatal("expected one grouped dialog", err)
	}
	ctx = AllowHTTPSource(AllowHTTPSource(ctx, u), v)
	p, _, err := m.AddConfigProfile(ctx, "x", "", text)
	if err != nil || p.Fallback != "REJECT" || p.EffectiveFinal != "REJECT" {
		t.Fatal("choice not kept", err)
	}
	if _, err = m.RefreshConfigProfile(t.Context(), p.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = m.AddConfigProfile(t.Context(), "y", "", strings.Replace(text, u, u+"/changed", 1)+"\nFINAL,DIRECT"); !errors.As(err, &prompt) {
		t.Fatal("new URL must prompt")
	}
}

func TestSourceMigrationAndRedirect(t *testing.T) {
	url, _ := serveText(t, nodeA)
	cfg := UserConfig{SubscriptionURLs: []string{url}, AutoCheckUpdates: false}
	dir := t.TempDir()
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "user_config.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	m, _ := selectionManager(t, dir)
	if _, _, err := m.RefreshNodes(t.Context()); err != nil {
		t.Fatal(err)
	}
	cfg = m.GetConfig()
	cfg.SubscriptionURLs = []string{url + "/private-token"}
	var prompt *sourceConsent
	if err := m.SaveConfig(cfg); !errors.As(err, &prompt) || strings.Contains(err.Error(), "private-token") {
		t.Fatal("new URL should be protected")
	}
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, nodeA) }))
	defer target.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL+"/private-token", 302) }))
	defer origin.Close()
	m.httpClient = origin.Client()
	cfg.SubscriptionURLs = []string{origin.URL}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.RefreshNodes(t.Context()); !errors.As(err, &prompt) || hits.Load() != 0 || strings.Contains(err.Error(), "private-token") {
		t.Fatal("redirect followed before approval", err)
	}
	ctx := context.WithValue(t.Context(), choiceKey{}, choices{grants: prompt.IDs})
	if _, _, err := m.RefreshNodes(ctx); err != nil || hits.Load() != 1 {
		t.Fatal("approved redirect not followed", err)
	}
	if _, _, err := m.RefreshNodes(t.Context()); err != nil || hits.Load() != 2 {
		t.Fatal("approval not persisted", err)
	}
}

func TestLateRefreshCannotOverwriteEditor(t *testing.T) {
	m, _ := setupSelection(t)
	ready, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(ready)
		<-release
		fmt.Fprint(w, "[Rule]\nFINAL,PROXY")
	}))
	defer server.Close()
	ctx := AllowHTTPSource(t.Context(), server.URL)
	p := m.GetConfig().Configs[0]
	p.Source = server.URL
	if _, err := m.UpdateConfigProfile(ctx, p); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := m.RefreshConfigProfile(ctx, p.ID); done <- err }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("refresh returned before reaching server: %v", err)
	}
	p.RawCache = "[Rule]\nFINAL,REJECT"
	_, err := m.UpdateConfigProfile(ctx, p)
	close(release)
	if err != nil || <-done == nil || diskSettings(t, m).Configs[0].RawCache != p.RawCache {
		t.Fatal("stale refresh overwrote user input", err)
	}
}

func TestRulesetASNParsing(t *testing.T) {
	_, stats := ruleset.ParseRuleSet("IP-ASN,57976,no-resolve\nDOMAIN,x.test")
	if len(stats.ASNs) != 1 || stats.ASNs[0] != "57976" || stats.Skipped != 0 {
		t.Fatal(stats)
	}
}

func TestRouteChoicesOverWebAPI(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m, _ := setupSelection(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ServeOnListenerWithOptions(ctx, m, ln, ServeOptions{AuthToken: "test"}) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	post := func(path string, body any, grant, final string, status int) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, "POST", "http://"+ln.Addr().String()+"/api/"+path, strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Neeo-Token", "test")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Neeo-Allow-HTTP", grant)
		req.Header.Set("X-Neeo-Final", final)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err = json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != status {
			t.Fatalf("%s %d: %v %v", path, resp.StatusCode, err, out)
		}
		return out
	}
	url, set := serveText(t, "[Rule]\nDOMAIN,a.test,DIRECT")
	body := map[string]string{"source": url}
	prompt := post("configs/add", body, "", "", 409)
	grant := prompt["http_consent"].(map[string]any)["ids"].([]any)[0].(string)
	if post("configs/add", body, grant, "", 409)["choose_final"] != true || len(m.GetConfig().Configs) != 2 {
		t.Fatal("missing explicit choice")
	}
	result := post("configs/add", body, grant, "PROXY", 200)
	id := result["profile"].(map[string]any)["id"].(string)
	set("[Rule]\nFINAL,REJECT")
	post("configs/refresh", map[string]string{"id": id}, "", "", 200)
	cfg, _ := m.uiSnapshot()
	p := profileByID(&cfg, id)
	if p.PendingID == "" || p.Pending != nil || p.EffectiveFinal != "PROXY" {
		t.Fatal("wrong proposal")
	}
	post("configs/decision", map[string]string{"id": id, "action": "apply", "token": p.PendingID}, "", "", 200)
	cfg = diskSettings(t, m)
	if profileByID(&cfg, id).EffectiveFinal != "REJECT" {
		t.Fatal("policy not applied")
	}
	post("modules", []ModuleEntry{{Name: "override", Enabled: true, Required: true, Content: "[Rule]\nDOMAIN,private.test,REJECT"}}, "", "", 200)
	if !diskSettings(t, m).Modules[0].Required {
		t.Fatal("missing module requirement")
	}
	bad, _ := serveText(t, "<html>no database</html>")
	post("geo/refresh", map[string]string{"asn": bad}, "", "", 409)
	post("geo/refresh", map[string]string{"asn": bad}, sourceKey("", bad), "", 400)
	if diskSettings(t, m).ASNMMDBURL != "" {
		t.Fatal("accepted invalid MMDB URL")
	}
}

func TestConfigOnlyEnforcesRequiredModule(t *testing.T) {
	m, b := setupSelection(t)
	cfg := m.GetConfig()
	cfg.Modules = []ModuleEntry{{Name: "local", Enabled: true, Required: true, Content: "[Rule]\nBAD,x,PROXY"}}
	if err := m.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context()); err == nil || b.starts != 0 {
		t.Fatal("missing module accepted")
	}
	for _, mode := range []string{"direct", "proxy"} {
		if _, err := m.SetRoutingMode(t.Context(), mode); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.SetRoutingMode(t.Context(), "config"); err == nil || b.starts != 2 {
		t.Fatal("mode switch bypassed required module")
	}
}

func TestProfileCommitFailureRestoresLiveBundle(t *testing.T) {
	m, b := setupSelection(t)
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	orig := b.plan
	cfg := m.GetConfig()
	p := cfg.Configs[0]
	p.RawCache = "[Rule]\nFINAL,REJECT"
	if err := os.Mkdir(m.configFilePath()+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdateConfigProfile(t.Context(), p); err == nil {
		t.Fatal("ignored failed commit")
	}
	if b.plan != orig || cfg.Configs[0].RawCache != m.GetConfig().Configs[0].RawCache || diskSettings(t, m).Configs[0].RawCache != cfg.Configs[0].RawCache {
		t.Fatal("lost original profile")
	}
}
