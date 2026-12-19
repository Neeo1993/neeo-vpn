//go:build with_core_runtime

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	sjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	xrayproxyman "github.com/xtls/xray-core/app/proxyman"
	xraylog "github.com/xtls/xray-core/common/log"
	xraycserial "github.com/xtls/xray-core/common/serial"
	xraycore "github.com/xtls/xray-core/core"
	xrayserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	xrayinternet "github.com/xtls/xray-core/transport/internet"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

type xrayLogAdapter struct {
	bus *LogBus
}

func (x *xrayLogAdapter) Handle(msg xraylog.Message) {
	if x.bus == nil || msg == nil {
		return
	}
	lvl := "INFO"
	if gm, ok := msg.(*xraylog.GeneralMessage); ok {
		switch gm.Severity {
		case xraylog.Severity_Error:
			lvl = "ERROR"
		case xraylog.Severity_Warning:
			lvl = "WARN"
		case xraylog.Severity_Debug:
			lvl = "DEBUG"
		}
	}
	x.bus.Ingest(lvl, "xray", msg.String())
}

type logBusPlatformWriter struct {
	bus *LogBus
}

func (w *logBusPlatformWriter) WriteMessage(level sblog.Level, message string) {
	if w.bus == nil || level > sblog.LevelInfo {
		return
	}
	lvl := "INFO"
	switch level {
	case sblog.LevelError, sblog.LevelFatal, sblog.LevelPanic:
		lvl = "ERROR"
	case sblog.LevelWarn:
		lvl = "WARN"
	}
	w.bus.Ingest(lvl, "sing-box", message)
}

type coreRuntimeBackend struct {
	mu              sync.Mutex
	logBus          *LogBus
	sbCancel        context.CancelFunc
	sbBox           *box.Box
	traffic         *trafficcontrol.Manager
	xrayInst        *xraycore.Instance
	platformIface   adapter.PlatformInterface
	socketProtector func(fd int) error
	xrayCtrlOnce    sync.Once
}

// NewDefaultBackend returns the production in-process sing-box + xray-core backend.
func NewDefaultBackend() RuntimeBackend {
	return &coreRuntimeBackend{}
}

// SetPlatformInterface attaches an OS-specific sing-box adapter.PlatformInterface (used on Android VpnService).
func (b *coreRuntimeBackend) SetPlatformInterface(p any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if pi, ok := p.(adapter.PlatformInterface); ok {
		b.platformIface = pi
	} else {
		b.platformIface = nil
	}
}

// SetSocketProtector registers a socket fd protector (e.g. Android VpnService.protect) for in-process Xray-core.
func (b *coreRuntimeBackend) SetSocketProtector(fn func(fd int) error) {
	b.mu.Lock()
	b.socketProtector = fn
	b.mu.Unlock()
	if fn != nil {
		b.xrayCtrlOnce.Do(func() {
			_ = xrayinternet.RegisterDialerController(func(network, address string, c syscall.RawConn) error {
				b.mu.Lock()
				protect := b.socketProtector
				b.mu.Unlock()
				if protect == nil {
					return nil
				}
				var pErr error
				if err := c.Control(func(fd uintptr) {
					pErr = protect(int(fd))
				}); err != nil {
					return err
				}
				return pErr
			})
		})
	}
}

func (b *coreRuntimeBackend) SetLogBus(bus *LogBus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.logBus = bus
}

func (b *coreRuntimeBackend) StartXray(ctx context.Context, xrayConfigJSON []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.xrayInst != nil {
		_ = b.xrayInst.Close()
		b.xrayInst = nil
	}

	cfg, err := loadXrayConfig(xrayConfigJSON)
	if err != nil {
		return fmt.Errorf("xray load json config: %w", err)
	}
	inst, err := xraycore.New(cfg)
	if err != nil {
		return fmt.Errorf("xray create instance: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return fmt.Errorf("xray start: %w", err)
	}
	if b.logBus != nil {
		xraylog.RegisterHandler(&xrayLogAdapter{bus: b.logBus})
	}
	b.xrayInst = inst
	return nil
}

func (b *coreRuntimeBackend) StopXray() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.xrayInst == nil {
		return nil
	}
	err := b.xrayInst.Close()
	b.xrayInst = nil
	return err
}

// loadXrayConfig parses the JSON Xray config into protobuf and applies allowInsecure
// directly on the protobuf tls.Config when explicitly requested by the user or URI.
// This preserves opt-in allowInsecure compatibility with Xray-core v26+, whose JSON
// loader rejects allowInsecure after 2026-06-01 even though tls.Config.AllowInsecure
// remains supported at runtime.
func loadXrayConfig(xrayConfigJSON []byte) (*xraycore.Config, error) {
	insecureTags := map[string]bool{}
	rawToLoad := xrayConfigJSON

	var doc map[string]any
	if err := json.Unmarshal(xrayConfigJSON, &doc); err == nil {
		modified := false
		if outs, ok := doc["outbounds"].([]any); ok {
			for _, item := range outs {
				out, ok := item.(map[string]any)
				if !ok {
					continue
				}
				ss, ok := out["streamSettings"].(map[string]any)
				if !ok {
					continue
				}
				ts, ok := ss["tlsSettings"].(map[string]any)
				if !ok {
					continue
				}
				if allow, ok := ts["allowInsecure"].(bool); ok && allow {
					tag, _ := out["tag"].(string)
					insecureTags[tag] = true
					ts["allowInsecure"] = false
					modified = true
				}
			}
		}
		if modified {
			if b, err := json.Marshal(doc); err == nil {
				rawToLoad = b
			}
		}
	}

	cfg, err := xrayserial.LoadJSONConfig(bytes.NewReader(rawToLoad))
	if err != nil {
		return nil, err
	}

	if len(insecureTags) > 0 {
		for _, out := range cfg.Outbound {
			if out == nil || !insecureTags[out.Tag] || out.SenderSettings == nil {
				continue
			}
			rawSender, err := out.SenderSettings.GetInstance()
			if err != nil {
				continue
			}
			senderCfg, ok := rawSender.(*xrayproxyman.SenderConfig)
			if !ok || senderCfg.StreamSettings == nil {
				continue
			}
			updated := false
			for i, sec := range senderCfg.StreamSettings.SecuritySettings {
				if sec == nil {
					continue
				}
				rawSec, err := sec.GetInstance()
				if err != nil {
					continue
				}
				if tlsCfg, ok := rawSec.(*xraytls.Config); ok {
					tlsCfg.AllowInsecure = true
					senderCfg.StreamSettings.SecuritySettings[i] = xraycserial.ToTypedMessage(tlsCfg)
					updated = true
				}
			}
			if updated {
				out.SenderSettings = xraycserial.ToTypedMessage(senderCfg)
			}
		}
	}

	return cfg, nil
}

// ValidateOptions decodes the plan with the same registries as the live
// backend, without opening a tunnel, sockets or the live cache database.
func ValidateOptions(config map[string]any) error {
	data, err := json.Marshal(config)
	if err != nil {
		return err
	}
	_, err = sjson.UnmarshalExtendedContext[option.Options](include.Context(context.Background()), data)
	if err != nil {
		return fmt.Errorf("проверка конфигурации sing-box: %w", err)
	}
	return nil
}

func (b *coreRuntimeBackend) StartSingBox(ctx context.Context, singBoxConfigJSON []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.sbBox != nil {
		_ = b.sbBox.Close()
		b.sbBox = nil
		b.traffic = nil
	}
	if b.sbCancel != nil {
		b.sbCancel()
		b.sbCancel = nil
	}

	runCtx, cancel := context.WithCancel(include.Context(ctx))
	installAssist(runCtx)
	if err := installLocal(runCtx); err != nil {
		cancel()
		return err
	}
	if b.platformIface != nil {
		// On Android, sing-box calls FindConnectionOwner on every flow when platformInterface is set.
		// Only enable expensive JNI/Binder UID->package lookups when rules actually match package_name.
		type connOwnerToggle interface{ SetEnableConnectionOwner(bool) }
		if toggle, ok := b.platformIface.(connOwnerToggle); ok {
			toggle.SetEnableConnectionOwner(bytes.Contains(singBoxConfigJSON, []byte(`"package_name"`)))
		}
		runCtx = service.ContextWith[adapter.PlatformInterface](runCtx, b.platformIface)
	}
	options, err := sjson.UnmarshalExtendedContext[option.Options](runCtx, singBoxConfigJSON)
	if err != nil {
		cancel()
		return fmt.Errorf("sing-box parse options: %w", err)
	}

	var pw sblog.PlatformWriter
	if b.logBus != nil {
		pw = &logBusPlatformWriter{bus: b.logBus}
	}

	instance, err := box.New(box.Options{
		Context:           runCtx,
		Options:           options,
		PlatformLogWriter: pw,
	})
	if err != nil {
		cancel()
		return fmt.Errorf("sing-box new: %w", err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		return fmt.Errorf("sing-box start: %w", err)
	}

	b.sbCancel = cancel
	b.sbBox = instance
	b.traffic = service.PtrFromContext[trafficcontrol.Manager](runCtx)
	return nil
}

func (b *coreRuntimeBackend) StopSingBox() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	var err error
	if b.sbBox != nil {
		err = b.sbBox.Close()
		b.sbBox = nil
		b.traffic = nil
	}
	if b.sbCancel != nil {
		b.sbCancel()
		b.sbCancel = nil
	}
	return err
}

// Use the same counters and DNS exclusion as Clash /connections, without
// serializing connection metadata for the overview every 1.2 seconds.
func (b *coreRuntimeBackend) Traffic() (up, down int64, count int) {
	b.mu.Lock()
	tm := b.traffic
	b.mu.Unlock()
	if tm == nil {
		return
	}
	up, down = tm.Total()
	for _, c := range tm.Connections() {
		if c.OutboundType != C.TypeDNS {
			count++
		}
	}
	return
}

func (b *coreRuntimeBackend) DialProxy(ctx context.Context, network, addr string) (net.Conn, error) {
	b.mu.Lock()
	sb := b.sbBox
	b.mu.Unlock()
	if sb == nil {
		return nil, errors.New("vpn tunnel is not running")
	}
	out, ok := sb.Outbound().Outbound("proxy")
	if !ok {
		return nil, errors.New("proxy outbound not available")
	}
	return out.DialContext(ctx, network, M.ParseSocksaddr(addr))
}

// sing-box already handles interface resets and Windows power transitions.
// Use its physical interface monitor rather than opening a second monitor.
func (b *coreRuntimeBackend) WatchNetwork(changed chan<- struct{}) (func() bool, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sbBox == nil {
		return nil, nil
	}
	monitor := b.sbBox.Network().InterfaceMonitor()
	if monitor == nil {
		return nil, nil
	}
	token := monitor.RegisterCallback(func(_ *control.Interface, _ int) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	return func() bool { return monitor.DefaultInterface() != nil }, func() { monitor.UnregisterCallback(token) }
}
