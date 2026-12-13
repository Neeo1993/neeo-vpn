package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/neeo-vpn/neeo-vpn/core/pkg/compiler"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/confparser"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/engine"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/runner"
	"github.com/neeo-vpn/neeo-vpn/core/pkg/subparser"
)

func main() {
	// Modes
	serviceMode := flag.Bool("service", false, "Run as privileged Windows Service (Named Pipe IPC)")
	desktopMode := flag.Bool("desktop", false, "Open native desktop application window (default when run with no flags)")
	startMinimized := flag.Bool("minimized", false, "Start desktop app minimized in the system tray")
	runMode := flag.Bool("run", false, "Connect VPN tunnel in headless CLI mode (requires Administrator on Windows)")
	uiMode := flag.Bool("ui", false, "Serve local Web UI in browser instead of native desktop window")
	uiAddr := flag.String("ui-addr", "127.0.0.1:19870", "Listen address for --ui mode")
	openBrowser := flag.Bool("open-browser", true, "Open default browser automatically in --ui mode")
	listNodes := flag.Bool("list-nodes", false, "Fetch --sub URL and print available server nodes")
	validateConf := flag.String("validate-conf", "", "Dry-run: parse and compile a local .conf file and print JSON")

	// User-supplied sources (intentionally empty by default — no hardcoded URLs)
	subURL := flag.String("sub", "", "Subscription URL (Base64 URI list)")
	subFile := flag.String("sub-file", "", "Read subscription URL from file or '-' for stdin (avoids shell history)")
	nodeURI := flag.String("node-uri", "", "Single proxy node URI (vless://, hysteria2://, naive+https://, naive+quic://, ...)")
	nodeURIFile := flag.String("node-uri-file", "", "Read single proxy node URI from file or '-' for stdin (avoids shell history)")
	showSecrets := flag.Bool("show-secrets", false, "Do not redact credentials in --validate-conf output")
	nodeName := flag.String("node", "", "Server name (or substring) to select from subscription")
	confSource := flag.String("conf", "", "Shadowrocket/Surge .conf URL or local file path")
	modulePath := flag.String("module", "", "Optional Additional Module (.sgmodule/.conf) path or URL (higher priority than --conf)")
	mmdbURL := flag.String("mmdb", "", "Optional GeoLite2 Country.mmdb URL for GEOIP rules")
	refreshHours := flag.Int("refresh-hours", 0, "Periodic refresh interval in hours for .conf / RULE-SET (0 = disabled)")
	dataDir := flag.String("data-dir", "", "Directory for user_config.json and RULE-SET/MMDB cache (default: ./data next to exe)")
	var allowedSources []string
	flag.Func("allow-http-source", "Approve one exact HTTP source URL (repeat for multiple sources)", func(s string) error {
		allowedSources = append(allowedSources, s)
		return nil
	})
	flag.Parse()

	if *subFile != "" {
		val, err := readSecretArg(*subFile)
		if err != nil {
			log.Fatalf("read --sub-file: %v", err)
		}
		*subURL = val
	}
	if *nodeURIFile != "" {
		val, err := readSecretArg(*nodeURIFile)
		if err != nil {
			log.Fatalf("read --node-uri-file: %v", err)
		}
		*nodeURI = val
	}

	if *validateConf != "" {
		if err := runDryCompile(*validateConf, *modulePath, *nodeURI, *showSecrets); err != nil {
			log.Fatalf("dry-run compile failed: %v", err)
		}
		return
	}

	resolvedDataDir := *dataDir
	if resolvedDataDir == "" {
		exe, err := os.Executable()
		if err == nil {
			resolvedDataDir = filepath.Join(filepath.Dir(exe), "data")
		} else {
			resolvedDataDir = "./data"
		}
	}

	// 1. Windows Service mode (auto-detected via SCM or explicit --service flag)
	if *serviceMode || runner.IsRunningAsWindowsService() {
		if err := runner.RunWindowsService(resolvedDataDir); err != nil {
			log.Fatalf("service failed: %v", err)
		}
		return
	}

	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()
	for _, raw := range allowedSources {
		ctx = runner.AllowHTTPSource(ctx, raw)
	}

	// 2. Desktop UI mode: connect to running NeeoVPNService (unprivileged, zero UAC!) if available,
	// otherwise fall back to standalone in-process Manager (portable mode).
	if *desktopMode || (!*runMode && !*uiMode && !*listNodes && *subURL == "" && *nodeURI == "") {
		if runner.WaitForServicePipe(2500 * time.Millisecond) {
			if err := runner.LaunchDesktopWindow(ctx, nil, *startMinimized); err != nil {
				log.Fatalf("desktop client failed: %v", err)
			}
			return
		}
		mgr, err := runner.NewManager(resolvedDataDir, nil)
		if err != nil {
			log.Fatalf("init runner: %v", err)
		}
		defer mgr.Close()
		if err := runner.LaunchDesktopWindow(ctx, mgr, *startMinimized); err != nil {
			log.Fatalf("desktop app failed: %v", err)
		}
		return
	}

	mgr, err := runner.NewManager(resolvedDataDir, nil)
	if err != nil {
		log.Fatalf("init runner: %v", err)
	}
	defer mgr.Close()

	if *listNodes {
		cfg := mgr.GetConfig()
		if strings.TrimSpace(*subURL) != "" {
			cfg.SubscriptionURLs = []string{strings.TrimSpace(*subURL)}
		}
		if strings.TrimSpace(*nodeURI) != "" {
			cfg.ManualNodeURIs = []string{strings.TrimSpace(*nodeURI)}
		}
		if err := mgr.SaveConfigContext(ctx, cfg); err != nil {
			log.Fatalf("save config: %v", err)
		}
		nodes, warnings, err := mgr.RefreshNodes(ctx)
		if err != nil {
			log.Fatalf("fetch nodes failed: %v (warnings: %v)", err, warnings)
		}
		for i, n := range nodes {
			engineTag := "sing-box"
			if n.RequiresXray {
				engineTag = "xray-bridge"
			}
			fmt.Printf("%d. %-24s  %-10s  %-8s  %s:%d  [%s]\n",
				i+1, n.Name, n.Protocol, n.Transport.Type, n.Server, n.Port, engineTag)
		}
		return
	}

	if *uiMode {
		log.Printf("[neeo] starting browser UI mode (dataDir=%s)", resolvedDataDir)
		if err := runner.ServeWebUI(ctx, mgr, *uiAddr, *openBrowser); err != nil {
			log.Fatalf("web ui failed: %v", err)
		}
		_, _ = mgr.Stop()
		return
	}

	if *runMode {
		cfg := mgr.GetConfig()
		if strings.TrimSpace(*confSource) != "" {
			if prof, _, err := mgr.AddConfigProfile(ctx, "", strings.TrimSpace(*confSource), ""); err == nil {
				cfg = mgr.GetConfig()
				cfg.ActiveConfigID = prof.ID
				cfg.RoutingMode = string(compiler.RoutingModeConfig)
			} else {
				log.Fatalf("load config: %v", err)
			}
		}
		if strings.TrimSpace(*subURL) != "" {
			cfg.SubscriptionURLs = []string{strings.TrimSpace(*subURL)}
		}
		if raw := strings.TrimSpace(*nodeURI); raw != "" {
			cfg.ManualNodeURIs = []string{raw}
			if strings.TrimSpace(*nodeName) == "" {
				// An explicit URI is a selection, including after a prior deletion.
				node, err := subparser.ParseNodeURI(raw)
				if err != nil {
					log.Fatal("invalid --node-uri")
				}
				cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID = node.ID, node.Name, ""
			}
		}
		if name := strings.TrimSpace(*nodeName); name != "" {
			cfg.ActiveNodeID, cfg.ActiveNodeName, cfg.ActiveNodeSourceID = "", name, ""
		}
		if strings.TrimSpace(*mmdbURL) != "" {
			cfg.CountryMMDBURL = strings.TrimSpace(*mmdbURL)
		}
		if *refreshHours > 0 {
			cfg.ConfRefreshHours = *refreshHours
		}
		if strings.TrimSpace(*modulePath) != "" {
			cfg.Modules = []runner.ModuleEntry{
				{
					ID:       "cli-module",
					Name:     filepath.Base(*modulePath),
					Source:   strings.TrimSpace(*modulePath),
					Enabled:  true,
					Priority: 1,
				},
			}
		}
		if err := mgr.SaveConfigContext(ctx, cfg); err != nil {
			log.Fatalf("save config: %v", err)
		}

		st, err := mgr.Start(ctx)
		if err != nil {
			log.Fatalf("start VPN failed: %v", err)
		}
		log.Printf("[neeo] VPN active: node=%q conf=%q xray_bridge=%v (press Ctrl+C to disconnect)",
			st.ActiveNodeName, st.ActiveConfName, st.XrayBridgeActive)

		<-ctx.Done()
		log.Println("[neeo] shutting down tunnel...")
		_, _ = mgr.Stop()
		return
	}
}

func readSecretArg(path string) (string, error) {
	if path == "-" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func runDryCompile(confPath, modPath, uri string, showSecrets bool) error {
	rawConf, err := os.ReadFile(confPath)
	if err != nil {
		return fmt.Errorf("read conf: %w", err)
	}
	base, err := confparser.Parse(string(rawConf), "base")
	if err != nil {
		return fmt.Errorf("parse conf: %w", err)
	}

	var modules []*confparser.Module
	if modPath != "" {
		rawMod, err := os.ReadFile(modPath)
		if err != nil {
			return fmt.Errorf("read module: %w", err)
		}
		modCfg, err := confparser.Parse(string(rawMod), "module:cli")
		if err != nil {
			return fmt.Errorf("parse module: %w", err)
		}
		name := modCfg.Name
		if name == "" {
			name = modPath
		}
		modules = append(modules, &confparser.Module{
			ID:       "cli-mod",
			Name:     name,
			Enabled:  true,
			Priority: 1,
			Config:   modCfg,
		})
	}

	merged := confparser.Merge(base, modules)
	if uri == "" {
		uri = "naive+https://user:pass@example.com:443#DryRun"
	}
	node, err := subparser.ParseNodeURI(uri)
	if err != nil {
		return fmt.Errorf("parse node URI: %w", err)
	}

	plan, err := compiler.Compile(compiler.CompileInput{
		ActiveNode:   node,
		Merged:       merged,
		ClashAPIAddr: "127.0.0.1:9090",
	})
	if err != nil {
		return err
	}

	out, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	text := string(out)
	if !showSecrets {
		text = engine.RedactSecrets(text)
	}
	fmt.Println(text)
	return nil
}
