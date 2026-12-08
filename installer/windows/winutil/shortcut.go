//go:build windows

package winutil

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var (
	ole32DLL                 = syscall.NewLazyDLL("ole32.dll")
	shell32DLL               = syscall.NewLazyDLL("shell32.dll")
	procCoCreateInstance     = ole32DLL.NewProc("CoCreateInstance")
	procCoTaskMemFree        = ole32DLL.NewProc("CoTaskMemFree")
	procSHGetKnownFolderPath = shell32DLL.NewProc("SHGetKnownFolderPath")
)

type guid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

var (
	// CLSID_ShellLink {00021401-0000-0000-C000-000000000046}
	clsidShellLink = guid{0x00021401, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// IID_IShellLinkW {000214F9-0000-0000-C000-000000000046}
	iidIShellLinkW = guid{0x000214F9, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// IID_IPersistFile {0000010B-0000-0000-C000-000000000046}
	iidIPersistFile = guid{0x0000010B, 0x0000, 0x0000, [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	// FOLDERID_Desktop {B4BFCC3A-DB2C-424C-B029-7FE99A87C641}
	folderIDDesktop = guid{0xB4BFCC3A, 0xDB2C, 0x424C, [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41}}
	// FOLDERID_Programs {A77F5D77-2E2B-44C3-A6A2-ABA601054A51}
	folderIDPrograms = guid{0xA77F5D77, 0x2E2B, 0x44C3, [8]byte{0xA6, 0xA2, 0xAB, 0xA6, 0x01, 0x05, 0x4A, 0x51}}
	// FOLDERID_CommonPrograms {0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}
	folderIDCommonPrograms = guid{0x0139D44E, 0x6AFE, 0x49F2, [8]byte{0x86, 0x90, 0x3D, 0xAF, 0xCA, 0xE6, 0xFF, 0xB8}}
)

const clsctxInprocServer = 0x1

type comObject struct {
	vtbl *[24]uintptr
}

// DesktopDir returns the current user's Desktop folder path (including OneDrive-redirected Desktop).
func DesktopDir() string {
	if p := knownFolderPath(&folderIDDesktop); p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, "Desktop")
	}
	return ""
}

// StartMenuProgramsDir returns the Start Menu Programs folder path.
func StartMenuProgramsDir() string {
	if p := knownFolderPath(&folderIDCommonPrograms); p != "" {
		return p
	}
	if p := knownFolderPath(&folderIDPrograms); p != "" {
		return p
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		return filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs")
	}
	return ""
}

// UserStartMenuProgramsDir returns the per-user Start Menu Programs folder (for legacy cleanup).
func UserStartMenuProgramsDir() string {
	return knownFolderPath(&folderIDPrograms)
}

func knownFolderPath(id *guid) string {
	var ptr *uint16
	hr, _, _ := procSHGetKnownFolderPath.Call(
		uintptr(unsafe.Pointer(id)),
		0,
		0,
		uintptr(unsafe.Pointer(&ptr)),
	)
	if int32(hr) < 0 || ptr == nil {
		return ""
	}
	defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(ptr)))
	return utf16PtrToString(ptr)
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	var buf []uint16
	for i := uintptr(0); i < 32768; i++ {
		c := *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + i*2))
		if c == 0 {
			break
		}
		buf = append(buf, c)
	}
	return syscall.UTF16ToString(buf)
}

// CreateShortcut creates a Windows .lnk shortcut using native COM IShellLinkW + IPersistFile
// (zero powershell.exe / wscript.exe calls).
func CreateShortcut(lnkPath, targetPath, args, workDir, iconPath, desc string) error {
	if err := os.MkdirAll(filepath.Dir(lnkPath), 0o755); err != nil {
		return err
	}

	var sl *comObject
	hr, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidShellLink)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIShellLinkW)),
		uintptr(unsafe.Pointer(&sl)),
	)
	if int32(hr) < 0 || sl == nil {
		return fmt.Errorf("CoCreateInstance IShellLinkW failed: 0x%x", uint32(hr))
	}
	defer syscall.SyscallN(sl.vtbl[2], uintptr(unsafe.Pointer(sl))) // Release

	// IShellLinkW::SetPath [20]
	if targetPath != "" {
		p, _ := syscall.UTF16PtrFromString(targetPath)
		syscall.SyscallN(sl.vtbl[20], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(p)))
	}
	// IShellLinkW::SetArguments [11]
	if args != "" {
		p, _ := syscall.UTF16PtrFromString(args)
		syscall.SyscallN(sl.vtbl[11], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(p)))
	}
	// IShellLinkW::SetWorkingDirectory [9]
	if workDir != "" {
		p, _ := syscall.UTF16PtrFromString(workDir)
		syscall.SyscallN(sl.vtbl[9], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(p)))
	}
	// IShellLinkW::SetIconLocation [17]
	if iconPath != "" {
		p, _ := syscall.UTF16PtrFromString(iconPath)
		syscall.SyscallN(sl.vtbl[17], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(p)), 0)
	}
	// IShellLinkW::SetDescription [7]
	if desc != "" {
		p, _ := syscall.UTF16PtrFromString(desc)
		syscall.SyscallN(sl.vtbl[7], uintptr(unsafe.Pointer(sl)), uintptr(unsafe.Pointer(p)))
	}

	// QueryInterface(IID_IPersistFile) [0]
	var pf *comObject
	hr, _, _ = syscall.SyscallN(
		sl.vtbl[0],
		uintptr(unsafe.Pointer(sl)),
		uintptr(unsafe.Pointer(&iidIPersistFile)),
		uintptr(unsafe.Pointer(&pf)),
	)
	if int32(hr) < 0 || pf == nil {
		return fmt.Errorf("QueryInterface IPersistFile failed: 0x%x", uint32(hr))
	}
	defer syscall.SyscallN(pf.vtbl[2], uintptr(unsafe.Pointer(pf))) // Release

	// IPersistFile::Save [6]
	lnkUTF16, _ := syscall.UTF16PtrFromString(lnkPath)
	hr, _, _ = syscall.SyscallN(
		pf.vtbl[6],
		uintptr(unsafe.Pointer(pf)),
		uintptr(unsafe.Pointer(lnkUTF16)),
		1, // fRemember = TRUE
	)
	if int32(hr) < 0 {
		return fmt.Errorf("IPersistFile::Save failed: 0x%x", uint32(hr))
	}
	return nil
}
