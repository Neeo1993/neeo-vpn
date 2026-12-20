package antidpi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func waitTest(t *testing.T, c *Controller) Snapshot {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for c.State().Testing != "" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	d := c.Snapshot()
	if d.Testing != "" || d.Error != "" {
		t.Fatal(d.State)
	}
	return d
}

func TestManagedSelectionAndCoverage(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	cfg := Defaults()
	if !cfg.Managed || !cfg.Auto || len(cfg.Services) != 3 || cfg.Services[2].Name != "Telegram" {
		t.Fatal(cfg)
	}
	cfg.Local = true
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	if err := c.Choose(2, "youtube", "direct"); err == nil || err.Error() != "managedLock" {
		t.Fatal("choice allowed", err)
	}
	attempt := Defaults()
	attempt.Services[0].Strategy = "direct"
	if err := c.Save(2, attempt); err == nil || err.Error() != "managedLock" {
		t.Fatal("pin allowed", err)
	}
	attempt = Defaults()
	attempt.VPN["server"] = "record"
	if err := c.Save(2, attempt); err == nil || err.Error() != "managedLock" {
		t.Fatal("VPN pin allowed", err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	d := waitTest(t, c)
	if d.Done != d.Total || len(d.Results) != 6 {
		t.Fatal(d.State)
	}
	for _, s := range cfg.Services {
		for _, q := range []bool{false, true} {
			k := transportService(s, q).ID
			result := d.Results[k]
			if result.Choice != catalog(q)[4] || len(result.Scores) != len(catalog(q)) {
				t.Fatal(k, result.Choice, len(result.Scores))
			}
		}
	}
	c.Stop(false)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	second := waitTest(t, c)
	if second.Total >= d.Total || len(second.Results["youtube"].Scores) != len(Strategies()) {
		t.Fatal("lost measurements", second.State)
	}
	if second.Results["youtube"].Choice != Strategies()[4] {
		t.Fatal("lost winner")
	}
}

func TestManualTestStartAndPinRestore(t *testing.T) {
	c := newTest(t, &fakePlatform{}, t.TempDir())
	if c.StartTest("") == nil || c.State().Running {
		t.Fatal("changed VPN mode")
	}
	cfg := Defaults()
	cfg.Managed, cfg.Auto, cfg.Local = false, false, true
	cfg.Services[1].Strategy = "direct"
	cfg.Sources["a"] = "record"
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	if c.StartTest("unknown") == nil || c.State().Running {
		t.Fatal("started without a target")
	}
	if err := c.Choose(2, "youtube", Strategies()[5]); err != nil {
		t.Fatal(err)
	}
	if err := c.StartTest("youtube"); err != nil {
		t.Fatal(err)
	}
	d := waitTest(t, c)
	if !d.Running || d.Results["youtube"].Choice != Strategies()[5] || len(d.Results["youtube"].Scores) != 58 {
		t.Fatal(d.State)
	}
	c.Stop(false)
	cfg.Managed, cfg.Auto = true, true
	if err := c.Save(d.Revision, cfg); err != nil {
		t.Fatal(err)
	}
	if c.Assist(false, "a") != "auto" || c.Snapshot().Config.profiles()[1].Strategy != "" {
		t.Fatal("active pins")
	}
	cfg.Managed, cfg.Auto = false, false
	if err := c.Save(c.State().Revision, cfg); err != nil {
		t.Fatal(err)
	}
	if c.Assist(false, "a") != "record" || c.Snapshot().Config.profiles()[1].Strategy != "direct" {
		t.Fatal("pins lost")
	}
}

func TestLegacyServiceMigration(t *testing.T) {
	for _, custom := range []bool{true, false} {
		dir := t.TempDir()
		cfg := Defaults()
		cfg.Services = append(cfg.Services, Service{"github", "GitHub", custom, "", "", []Resource{{"github.com", false, true}, {"raw.githubusercontent.com", false, false}}})
		if custom {
			cfg.Services[1].QUIC = "direct"
		}
		b, err := json.Marshal(stored{cfg, map[string]map[string]Result{}})
		if err != nil {
			t.Fatal(err)
		}
		raw := strings.Replace(string(b), "\"managed\":true,", "", 1)
		if err := os.WriteFile(filepath.Join(dir, "antidpi.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		d := newTest(t, &fakePlatform{}, dir).Snapshot()
		if d.Error != "" || d.Config.Managed == custom || (len(d.Config.Services) == 4) != custom {
			t.Fatal(d.Config)
		}
	}
}

func TestPartialHostSelection(t *testing.T) {
	ok, bad := HostScore{OK: 2, Total: 2}, HostScore{Total: 2}
	scores := []Score{
		{Strategy: "old", Hosts: []HostScore{bad, ok}, MS: 5},
		{Strategy: "new", Hosts: []HostScore{ok, bad}, MS: 90},
	}
	if winner(scores, "old") != "new" {
		t.Fatal("unreachable primary retained")
	}
	scores[0].Hosts[0] = ok
	scores[0].MS = 200
	if winner(scores, "old") != "old" {
		t.Fatal("regression on a working service")
	}
	scores[1].Hosts[1] = ok
	if winner(scores, "old") != "new" {
		t.Fatal("faster complete result ignored")
	}
}

func TestVoicePreference(t *testing.T) {
	dir := t.TempDir()
	c := newTest(t, &fakePlatform{}, dir)
	cfg := c.Snapshot().Config
	if !cfg.Voice {
		t.Fatal("voice should be enabled on a fresh install")
	}
	cfg.Voice = false
	if err := c.Save(1, cfg); err != nil {
		t.Fatal(err)
	}
	c.Stop(false)
	if newTest(t, &fakePlatform{}, dir).Snapshot().Config.Voice {
		t.Fatal("explicit opt-out lost")
	}
	path := filepath.Join(dir, "antidpi.json")
	const old = `{"Config":{"auto":true},"Networks":{}}`
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	if d := newTest(t, &fakePlatform{}, dir).Snapshot(); d.Error != "" || !d.Config.Voice {
		t.Fatal("legacy config did not inherit default")
	}
}

func TestVoiceScopes(t *testing.T) {
	cfg := Defaults()
	if strings.Contains(strings.Join(voiceDisabled(cfg), " "), "--filter-l7=stun") {
		t.Fatal("unexpected voice capture")
	}
	args := arguments(cfg, nil)
	if !slices.Contains(args, "--filter-applist=tg") || !slices.Contains(args, "--filter-applist=dc") || !slices.Contains(args, "--payload=discord_ip_discovery") {
		t.Fatal("missing call setup")
	}
	for _, row := range strings.Split(strings.Join(args, " "), "--new") {
		if strings.Contains(row, "--filter-applist=webcall") && strings.Contains(row, "stun") {
			t.Fatal("unscoped browser STUN")
		}
	}
	cfg.Services[1].Enabled = false
	if a := strings.Join(arguments(cfg, nil), " "); strings.Contains(a, "ACTIVE_DISCORD") || !strings.Contains(a, "--wf-tcp-out=443,80,5222 --wf-udp-out=443 ") {
		t.Fatal("disabled Discord captured")
	}
	cfg.Services[2].Enabled = false
	if !slices.Equal(arguments(cfg, nil), voiceDisabled(cfg)) {
		t.Fatal("voice filters without services")
	}
}
func voiceDisabled(cfg Config) []string { cfg.Voice = false; return arguments(cfg, nil) }
