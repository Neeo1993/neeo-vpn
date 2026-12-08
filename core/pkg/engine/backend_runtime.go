//go:build with_core_runtime

package engine

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"syscall"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	xraylog "github.com/xtls/xray-core/common/log"
	xraycore "github.com/xtls/xray-core/core"
	xrayserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	xrayinternet "github.com/xtls/xray-core/transport/internet"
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
	if w.bus == nil {
		return
	}
	lvl := "INFO"
	switch level {
	case sblog.LevelError, sblog.LevelFatal, sblog.LevelPanic:
		lvl = "ERROR"
	case sblog.LevelWarn:
		lvl = "WARN"
	case sblog.LevelDebug, sblog.LevelTrace:
		lvl = "DEBUG"
	}
	w.bus.Ingest(lvl, "sing-box", message)
}

type coreRuntimeBackend struct {
	mu              sync.Mutex
	logBus          *LogBus
	sbCancel        context.CancelFunc
	sbBox           *box.Box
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

	cfg, err := xrayserial.LoadJSONConfig(bytes.NewReader(xrayConfigJSON))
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

func (b *coreRuntimeBackend) StartSingBox(ctx context.Context, singBoxConfigJSON []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.sbBox != nil {
		_ = b.sbBox.Close()
		b.sbBox = nil
	}
	if b.sbCancel != nil {
		b.sbCancel()
		b.sbCancel = nil
	}

	runCtx, cancel := context.WithCancel(include.Context(ctx))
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
	return nil
}

func (b *coreRuntimeBackend) StopSingBox() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	var err error
	if b.sbBox != nil {
		err = b.sbBox.Close()
		b.sbBox = nil
	}
	if b.sbCancel != nil {
		b.sbCancel()
		b.sbCancel = nil
	}
	return err
}
