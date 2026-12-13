package runner

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

// Tiny synthetic MaxMind DB. A one-node IPv4 tree maps one half of the
// address space to RU. Changing only the build epoch keeps the routes equal.
func tinyCountry(epoch byte, flip bool) []byte {
	data := []byte{0, 0, 17, 0, 0, 1}
	if flip {
		data[2], data[5] = 1, 17
	}
	data = append(data, make([]byte, 16)...)
	text := func(s string) { data = append(data, 0x40+byte(len(s))); data = append(data, s...) }
	data = append(data, 0xe1)
	text("country")
	data = append(data, 0xe1)
	text("iso_code")
	text("RU")
	data = append(data, "\xab\xcd\xefMaxMind.com"...)
	data = append(data, 0xe5)
	text("node_count")
	data = append(data, 0xc1, 1)
	text("record_size")
	data = append(data, 0xa1, 24)
	text("ip_version")
	data = append(data, 0xa1, 4)
	text("database_type")
	text("GeoLite2-Country")
	text("build_epoch")
	data = append(data, 1, 2, epoch)
	return data
}

func TestGeoRefreshSharedAndRouteStable(t *testing.T) {
	m, b := setupSelection(t)
	const url = "https://geo.example.test/country"
	var requests atomic.Int32
	data := tinyCountry(1, false)
	var wait chan struct{}
	m.cache.DirectClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		if wait != nil {
			<-wait
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}
	ctx := t.Context()
	manual := routeEdit{geo: true, addresses: &geoSources{Country: url}}
	if _, err := m.changeRoutes(ctx, manual); err != nil {
		t.Fatal(err)
	}
	p := m.GetConfig().Configs[0]
	p.RawCache = "[Rule]\nGEOIP,RU,DIRECT\nFINAL,PROXY"
	if _, err := m.UpdateConfigProfile(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	before := m.GetConfig().Configs[0]
	if before.Resources["country:RU"] == "" {
		t.Fatal("missing extracted networks")
	}
	synctest.Test(t, func(t *testing.T) {
		wait = make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			if err := m.scheduledRoutes(t.Context(), routeEdit{geo: true}); err != nil {
				t.Error(err)
			}
		})
		synctest.Wait()
		for range 4 {
			wg.Go(func() {
				if _, err := m.changeRoutes(t.Context(), manual); err != nil {
					t.Error(err)
				}
			})
		}
		synctest.Wait()
		close(wait)
		wg.Wait()
		wait = nil
	})
	if requests.Load() != 2 || b.starts != 1 {
		t.Fatal("unexpected coalesced requests or starts", requests.Load(), b.starts)
	}
	data = tinyCountry(2, false)
	if _, err := m.changeRoutes(ctx, manual); err != nil {
		t.Fatal(err)
	}
	after := m.GetConfig().Configs[0]
	if before.Resources["Country.mmdb"] == after.Resources["Country.mmdb"] || after.Resources["country:RU"] != before.Resources["country:RU"] || b.starts != 1 {
		t.Fatal("metadata-only refresh cycled tunnel", b.starts)
	}
	data = tinyCountry(3, true)
	if _, err := m.changeRoutes(ctx, manual); err != nil {
		t.Fatal(err)
	}
	if b.starts != 2 || m.GetConfig().Configs[0].Resources["country:RU"] == before.Resources["country:RU"] {
		t.Fatal("new networks not applied")
	}
	t.Logf("overlapping refreshes=5 downloads=1 unchanged restarts=0 changed restarts=%d", b.starts-1)
}

func TestGeoReuseAcrossProfiles(t *testing.T) {
	m, _ := setupSelection(t)
	cfg := m.GetConfig()
	cfg.CountryMMDBURL = "https://example.test/geo"
	build, err := m.beginBuild(&cfg, accessFor(t.Context(), cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer build.close()
	store := func(name string, body string) string {
		path := build.dir + "/" + name
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		ref, err := m.retain(path)
		if err != nil {
			t.Fatal(err)
		}
		return ref
	}
	// This placeholder cannot be parsed. Reusing the verified list is the only success path.
	db := store("Country.mmdb", "test placeholder")
	list := store("ru.json", `{"version":3,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}`)
	_, name, key := databaseInfo(cfg, false)
	cfg.Databases = map[string]string{key: db}
	cfg.Configs[0].NetworkFormat = networkFormat
	cfg.Configs[0].Resources = map[string]string{name: db, "country:RU": list}
	test := func() error {
		p := ConfigProfile{Resources: map[string]string{}}
		_, err := build.networks(&p, ConfigProfile{}, false, []string{"RU"})
		return err
	}
	if err := test(); err != nil {
		t.Fatal(err)
	}
	cfg.Configs[0].NetworkFormat++
	if test() == nil {
		t.Fatal("borrowed stale format")
	}
	cfg.Configs[0].NetworkFormat = networkFormat
	if err := os.WriteFile(m.stored(list), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if test() == nil {
		t.Fatal("borrowed corrupt list")
	}
}

func TestCommentOnlyEditPreservesTunnel(t *testing.T) {
	m, b := setupSelection(t)
	if _, err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	p := m.GetConfig().Configs[0]
	p.RawCache = "# test\n" + p.RawCache
	if _, err := m.UpdateConfigProfile(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if b.starts != 1 || m.GetConfig().Configs[0].RawCache != p.RawCache {
		t.Fatal("comment caused a restart or was not saved")
	}
	p = m.GetConfig().Configs[0]
	p.RawCache = "[Rule]\nDOMAIN,example.org,DIRECT\nFINAL,PROXY"
	if _, err := m.UpdateConfigProfile(t.Context(), p); err != nil || b.starts != 2 {
		t.Fatal("new policy did not restart", err)
	}
}
