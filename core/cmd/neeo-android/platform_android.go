//go:build android

package main

/*
#include <stdlib.h>
#include "jni_bridge.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	CBox "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"golang.org/x/sys/unix"
)

type androidTunSpec struct {
	SystemDNS       bool     `json:"system_dns,omitempty"`
	MTU             uint32   `json:"mtu"`
	Addresses       []string `json:"addresses"`
	DNSServers      []string `json:"dns_servers"`
	RouteRanges     []string `json:"route_ranges"`
	IncludePackages []string `json:"include_packages,omitempty"`
	ExcludePackages []string `json:"exclude_packages,omitempty"`
	AutoRoute       bool     `json:"auto_route"`
}

type androidNetIfJSON struct {
	Index      int      `json:"index"`
	MTU        int      `json:"mtu"`
	Name       string   `json:"name"`
	Addresses  []string `json:"addresses"`
	Flags      uint32   `json:"flags"`
	Type       int      `json:"type"`
	DNSServers []string `json:"dns_servers"`
	Gateways   []string `json:"gateways"`
	Metered    bool     `json:"metered"`
}

type androidConnOwnerJSON struct {
	UserID       int32    `json:"user_id"`
	UserName     string   `json:"user_name"`
	PackageNames []string `json:"package_names"`
}

var _ adapter.PlatformInterface = (*androidPlatform)(nil)

type androidPlatform struct {
	networkManager adapter.NetworkManager

	mu                          sync.Mutex
	myTunName                   string
	myTunAddress                []netip.Addr
	defaultInterface            *control.Interface
	defaultInterfaceInitialized bool
	isExpensive                 bool
	isConstrained               bool
	monitor                     *androidInterfaceMonitor
	enableConnOwner             atomic.Bool
}

func (p *androidPlatform) SetEnableConnectionOwner(enabled bool) {
	p.enableConnOwner.Store(enabled)
}

func newAndroidPlatform() *androidPlatform {
	return &androidPlatform{}
}

func (p *androidPlatform) Initialize(networkManager adapter.NetworkManager) error {
	p.mu.Lock()
	p.networkManager = networkManager
	p.mu.Unlock()
	return nil
}

func (p *androidPlatform) UsePlatformAutoDetectInterfaceControl() bool {
	return true
}

func (p *androidPlatform) AutoDetectInterfaceControl(fd int) error {
	if C.android_protect_fd(C.int(fd)) == 0 {
		return fmt.Errorf("android VpnService.protect(fd=%d) failed", fd)
	}
	return nil
}

func (p *androidPlatform) UsePlatformInterface() bool {
	return true
}

func (p *androidPlatform) OpenInterface(options *tun.Options, platformOptions option.TunPlatformOptions) (tun.Tun, error) {
	routeRanges, err := options.BuildAutoRouteRanges(true)
	if err != nil {
		return nil, fmt.Errorf("build auto route ranges: %w", err)
	}

	spec := androidTunSpec{
		SystemDNS:       options.DNSMode == tun.DNSModeDisabled,
		MTU:             options.MTU,
		AutoRoute:       options.AutoRoute,
		IncludePackages: options.IncludePackage,
		ExcludePackages: options.ExcludePackage,
	}
	for _, pfx := range options.Inet4Address {
		spec.Addresses = append(spec.Addresses, pfx.String())
	}
	for _, pfx := range options.Inet6Address {
		spec.Addresses = append(spec.Addresses, pfx.String())
	}
	if dnsAddrs, dErr := options.DNSServerAddress(); dErr == nil && !spec.SystemDNS {
		for _, a := range dnsAddrs {
			spec.DNSServers = append(spec.DNSServers, a.String())
		}
	}
	for _, r := range routeRanges {
		spec.RouteRanges = append(spec.RouteRanges, r.String())
	}

	rawJSON, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	cJSON := C.CString(string(rawJSON))
	defer C.free(unsafe.Pointer(cJSON))

	tunFd := int(C.android_open_tun(cJSON))
	if tunFd < 0 {
		return nil, errors.New("не удалось открыть Android VPN TUN (проверьте разрешение VPN)")
	}

	tunName, err := queryAndroidTunName(tunFd)
	if err != nil {
		tunName = "tun0"
	}
	if options.InterfaceMonitor != nil {
		options.InterfaceMonitor.RegisterMyInterface(tunName)
	}

	// NeeoVpnService.openTun transfers ownership of a detached dup FD to Go.
	options.Name = tunName
	options.FileDescriptor = tunFd

	var myAddrs []netip.Addr
	for _, pfx := range options.Inet4Address {
		myAddrs = append(myAddrs, pfx.Addr())
	}
	for _, pfx := range options.Inet6Address {
		myAddrs = append(myAddrs, pfx.Addr())
	}
	p.mu.Lock()
	p.myTunName = tunName
	p.myTunAddress = myAddrs
	p.mu.Unlock()

	t, err := tun.New(*options)
	if err != nil {
		_ = syscall.Close(tunFd)
		return nil, err
	}
	return t, nil
}

func queryAndroidTunName(fd int) (string, error) {
	var ifr [unix.IFNAMSIZ + 64]byte
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.TUNGETIFF),
		uintptr(unsafe.Pointer(&ifr[0])),
	)
	if errno != 0 {
		return "", errno
	}
	return unix.ByteSliceToString(ifr[:]), nil
}

func (p *androidPlatform) ProcessPlatformOptions(options option.TunPlatformOptions) error {
	return nil
}

func (p *androidPlatform) UsePlatformDefaultInterfaceMonitor() bool {
	return true
}

func (p *androidPlatform) CreateDefaultInterfaceMonitor(l logger.Logger) tun.DefaultInterfaceMonitor {
	m := &androidInterfaceMonitor{
		platform: p,
		logger:   l,
	}
	p.mu.Lock()
	p.monitor = m
	p.defaultInterface = nil
	p.defaultInterfaceInitialized = false
	p.mu.Unlock()
	return m
}

func (p *androidPlatform) UpdateDefaultInterface(ifName string, ifIndex int, isExpensive, isConstrained bool) {
	p.mu.Lock()
	m := p.monitor
	if m != nil {
		m.revision++
		go m.update(m.revision, ifName, ifIndex, isExpensive, isConstrained)
	}
	p.mu.Unlock()
}

func (p *androidPlatform) UsePlatformNetworkInterfaces() bool {
	return true
}

func (p *androidPlatform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	cRes := C.android_get_interfaces_json()
	if cRes == nil {
		return nil, nil
	}
	raw := C.GoString(cRes)
	C.free(unsafe.Pointer(cRes))
	if raw == "" {
		return nil, nil
	}

	var parsed []androidNetIfJSON
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, err
	}

	p.mu.Lock()
	myTun := p.myTunName
	defIf := p.defaultInterface
	isExp := p.isExpensive
	isConst := p.isConstrained
	p.mu.Unlock()

	out := make([]adapter.NetworkInterface, 0, len(parsed))
	seen := map[string]bool{}
	for _, item := range parsed {
		if item.Name == "" || seen[item.Name] {
			continue
		}
		seen[item.Name] = true

		var addrs []netip.Prefix
		for _, a := range item.Addresses {
			if pfx, err := netip.ParsePrefix(a); err == nil {
				addrs = append(addrs, pfx)
			}
		}
		var gws []netip.Addr
		for _, g := range item.Gateways {
			if addr, err := netip.ParseAddr(g); err == nil {
				gws = append(gws, addr.Unmap().WithZone(""))
			}
		}

		isDef := item.Name != myTun && defIf != nil && item.Index == defIf.Index
		out = append(out, adapter.NetworkInterface{
			Interface: control.Interface{
				Index:     item.Index,
				MTU:       item.MTU,
				Name:      item.Name,
				Addresses: addrs,
				Flags:     unixFlagsToNetFlags(item.Flags),
			},
			Type:        CBox.InterfaceType(item.Type),
			DNSServers:  item.DNSServers,
			Gateways:    gws,
			Expensive:   item.Metered || (isDef && isExp),
			Constrained: isDef && isConst,
		})
	}
	return out, nil
}

func unixFlagsToNetFlags(raw uint32) net.Flags {
	var f net.Flags
	if raw&unix.IFF_UP != 0 {
		f |= net.FlagUp
	}
	if raw&unix.IFF_BROADCAST != 0 {
		f |= net.FlagBroadcast
	}
	if raw&unix.IFF_LOOPBACK != 0 {
		f |= net.FlagLoopback
	}
	if raw&unix.IFF_POINTOPOINT != 0 {
		f |= net.FlagPointToPoint
	}
	if raw&unix.IFF_MULTICAST != 0 {
		f |= net.FlagMulticast
	}
	if raw&unix.IFF_RUNNING != 0 {
		f |= net.FlagRunning
	}
	return f
}

func (p *androidPlatform) UnderNetworkExtension() bool              { return false }
func (p *androidPlatform) NetworkExtensionIncludeAllNetworks() bool { return false }
func (p *androidPlatform) ClearDNSCache()                           {}
func (p *androidPlatform) RequestPermissionForWIFIState() error     { return nil }
func (p *androidPlatform) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	return adapter.WIFIState{}
}
func (p *androidPlatform) UsePlatformWIFIMonitor() bool { return false }

func (p *androidPlatform) UsePlatformConnectionOwnerFinder() bool { return true }

func (p *androidPlatform) FindConnectionOwner(req *adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	if req == nil {
		return nil, E.New("nil request")
	}
	// When no package_name rules are present in the compiled config (per-app split tunneling is
	// enforced at the VpnService kernel layer), skip JNI/Binder IPC entirely and return an empty
	// owner so sing-box caches metadata.ProcessInfo with zero logs and zero latency overhead.
	if !p.enableConnOwner.Load() {
		return &adapter.ConnectionOwner{UserId: -1}, nil
	}
	return p.lookupOwner(req)
}

// Scoped to voice setup or unclassified public TCP on Telegram transport
// ports in the local Android plan. Global process lookup stays disabled.
func (p *androidPlatform) VoiceOwner(req *adapter.FindConnectionOwnerRequest) string {
	if req == nil || (req.IpProtocol != 17 && req.IpProtocol != 6) {
		return ""
	}
	owner, err := p.lookupOwner(req)
	if err != nil || owner.UserId < 0 || len(owner.AndroidPackageNames) != 1 {
		return ""
	}
	return owner.AndroidPackageNames[0]
}

func (p *androidPlatform) lookupOwner(req *adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	cSrc := C.CString(req.SourceAddress)
	cDst := C.CString(req.DestinationAddress)
	defer C.free(unsafe.Pointer(cSrc))
	defer C.free(unsafe.Pointer(cDst))

	cRes := C.android_find_connection_owner(
		C.int(req.IpProtocol),
		cSrc,
		C.int(req.SourcePort),
		cDst,
		C.int(req.DestinationPort),
	)
	if cRes == nil {
		return nil, E.New("owner not found")
	}
	raw := C.GoString(cRes)
	C.free(unsafe.Pointer(cRes))
	if raw == "" {
		return nil, E.New("owner not found")
	}
	var parsed androidConnOwnerJSON
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil, err
	}
	return &adapter.ConnectionOwner{
		UserId:              parsed.UserID,
		UserName:            parsed.UserName,
		AndroidPackageNames: parsed.PackageNames,
	}, nil
}

func (p *androidPlatform) UsePlatformNotification() bool                             { return false }
func (p *androidPlatform) SendNotification(notification *adapter.Notification) error { return nil }
func (p *androidPlatform) CancelNotification(identifier string, typeID int32) error  { return nil }

func (p *androidPlatform) MyInterfaceAddress() []netip.Addr {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := make([]netip.Addr, len(p.myTunAddress))
	copy(cp, p.myTunAddress)
	return cp
}

func (p *androidPlatform) UsePlatformNeighborResolver() bool { return false }
func (p *androidPlatform) StartNeighborMonitor(listener adapter.NeighborUpdateListener) error {
	return nil
}
func (p *androidPlatform) CloseNeighborMonitor(listener adapter.NeighborUpdateListener) error {
	return nil
}
func (p *androidPlatform) UsePlatformShell() bool    { return false }
func (p *androidPlatform) CheckPlatformShell() error { return E.New("unsupported") }
func (p *androidPlatform) OpenShellSession(user *adapter.PlatformUser, command string, env []string, term string, rows int32, cols int32) (adapter.ShellSession, error) {
	return nil, E.New("unsupported")
}
func (p *androidPlatform) LookupUser(username string) (*adapter.PlatformUser, error) {
	return nil, E.New("unsupported")
}
func (p *androidPlatform) LookupSFTPServer() (string, error)     { return "", E.New("unsupported") }
func (p *androidPlatform) ReadSystemSSHHostKey() ([]byte, error) { return nil, E.New("unsupported") }
func (p *androidPlatform) TailscaleHostname() string             { return "" }
func (p *androidPlatform) UsePlatformBridge() bool               { return false }
func (p *androidPlatform) CreateBridge(options adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, E.New("unsupported")
}

/* ---------- DefaultInterfaceMonitor ---------- */

type androidInterfaceMonitor struct {
	updateMu     sync.Mutex
	revision     uint64
	dns          []string
	platform     *androidPlatform
	logger       logger.Logger
	callbacks    list.List[tun.DefaultInterfaceUpdateCallback]
	myInterfaces []string
}

func (m *androidInterfaceMonitor) Start() error {
	C.android_start_default_interface_monitor()
	return nil
}

func (m *androidInterfaceMonitor) Close() error {
	m.platform.mu.Lock()
	stopNative := false
	if m.platform.monitor == m {
		m.platform.monitor = nil
		stopNative = true
	}
	m.platform.mu.Unlock()
	if stopNative {
		C.android_stop_default_interface_monitor()
	}
	return nil
}

func (m *androidInterfaceMonitor) DefaultInterface() *control.Interface {
	m.platform.mu.Lock()
	defer m.platform.mu.Unlock()
	return m.platform.defaultInterface
}

func (m *androidInterfaceMonitor) OverrideAndroidVPN() bool { return false }
func (m *androidInterfaceMonitor) AndroidVPNEnabled() bool  { return false }

func (m *androidInterfaceMonitor) RegisterCallback(cb tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.platform.mu.Lock()
	defer m.platform.mu.Unlock()
	return m.callbacks.PushBack(cb)
}

func (m *androidInterfaceMonitor) UnregisterCallback(el *list.Element[tun.DefaultInterfaceUpdateCallback]) {
	m.platform.mu.Lock()
	defer m.platform.mu.Unlock()
	m.callbacks.Remove(el)
}

func (m *androidInterfaceMonitor) RegisterMyInterface(name string) {
	m.platform.mu.Lock()
	defer m.platform.mu.Unlock()
	m.myInterfaces = append(m.myInterfaces, name)
}

func (m *androidInterfaceMonitor) MyInterfaces() []string {
	m.platform.mu.Lock()
	defer m.platform.mu.Unlock()
	return m.myInterfaces
}

func (m *androidInterfaceMonitor) update(revision uint64, ifName string, ifIndex int, isExpensive, isConstrained bool) {
	m.updateMu.Lock()
	defer m.updateMu.Unlock()
	p := m.platform
	p.mu.Lock()
	if p.monitor != m || revision != m.revision {
		p.mu.Unlock()
		return
	}
	nm := p.networkManager
	p.isExpensive = isExpensive
	p.isConstrained = isConstrained
	p.mu.Unlock()

	if nm != nil {
		if err := nm.UpdateInterfaces(); err != nil && m.logger != nil {
			m.logger.Error(E.Cause(err, "update interfaces"))
		}
	}

	var dns []string
	if nm != nil && ifIndex >= 0 {
		for _, iface := range nm.NetworkInterfaces() {
			if iface.Index == ifIndex {
				dns = iface.DNSServers
				break
			}
		}
	}
	p.mu.Lock()
	if p.monitor != m || revision != m.revision {
		p.mu.Unlock()
		return
	}
	if ifIndex == -1 {
		m.dns = nil
		p.defaultInterface = nil
		p.defaultInterfaceInitialized = true
		cbs := m.callbacks.Array()
		p.mu.Unlock()
		for _, cb := range cbs {
			cb(nil, 0)
		}
		return
	}
	oldIf := p.defaultInterface
	var newIf *control.Interface
	if nm != nil {
		if found, err := nm.InterfaceFinder().ByIndex(ifIndex); err == nil {
			newIf = found
		} else if foundByName, err2 := nm.InterfaceFinder().ByName(ifName); err2 == nil {
			newIf = foundByName
		}
	}
	if newIf == nil {
		p.mu.Unlock()
		return
	}
	p.defaultInterface = newIf
	sameDNS := slices.Equal(m.dns, dns)
	m.dns = slices.Clone(dns)
	if p.defaultInterfaceInitialized && oldIf != nil && oldIf.Name == newIf.Name && oldIf.Index == newIf.Index && slices.Equal(oldIf.Addresses, newIf.Addresses) && sameDNS {
		p.mu.Unlock()
		return
	}
	p.defaultInterfaceInitialized = true
	cbs := m.callbacks.Array()
	p.mu.Unlock()
	for _, cb := range cbs {
		cb(newIf, 0)
	}
}
