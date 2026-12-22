.PHONY: test-core proto build-app-windows build-uninstaller-windows build-service-local build-installer-windows build-android-core build-android-apk

GO ?= go
PROTOC ?= protoc

# Теги сборки боевого ядра: sing-box + cronet-go NaiveProxy (purego) + TUN/gVisor + QUIC + uTLS + Clash API + in-process Xray-core
CORE_BUILD_TAGS ?= with_core_runtime,with_gvisor,with_quic,with_utls,with_clash_api,with_naive_outbound,with_purego

test-core:
	cd core && $(GO) test -v -tags "$(CORE_BUILD_TAGS)" ./...

proto:
	$(PROTOC) -I proto \
		--go_out=core/pkg/ipc/pb --go_opt=paths=source_relative \
		--go-grpc_out=core/pkg/ipc/pb --go-grpc_opt=paths=source_relative \
		proto/neeo/v1/vpn_service.proto

build-service-local:
	cd core && $(GO) build -tags "$(CORE_BUILD_TAGS)" -o ../bin/neeo-vpn ./cmd/neeo-service

PYTHON ?= python3
DIST_DIR ?= $(CURDIR)/dist
.PHONY: build-test build-release verify-release verify-dlls verify-gradle
.PHONY: build-test-windows
build-test-windows:
	$(PYTHON) tools/release.py test-windows

build-test:
	$(PYTHON) tools/release.py test

build-release:
	$(PYTHON) tools/release.py build

verify-release:
	$(PYTHON) tools/release.py verify

verify-dlls:
	$(PYTHON) tools/release.py dlls

verify-gradle:
	$(PYTHON) tools/release.py gradle

build-app-windows:
	mkdir -p "$(DIST_DIR)" installer/windows/assets
	cd core && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w" -o "$(DIST_DIR)/neeo-probe.exe" ./cmd/neeo-probe
	probe_hash=$$($(PYTHON) -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$(DIST_DIR)/neeo-probe.exe") && \
	cd core && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -H=windowsgui -X github.com/neeo-vpn/neeo-vpn/core/pkg/antidpi.probeHash=$$probe_hash" -tags "$(CORE_BUILD_TAGS)" -o "$(DIST_DIR)/neeo-vpn.exe" ./cmd/neeo-service

build-uninstaller-windows:
	mkdir -p "$(DIST_DIR)" installer/windows/assets
	cd installer/windows && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -H=windowsgui" -o "$(DIST_DIR)/uninstall.exe" ./uninstaller

build-installer-windows: verify-dlls build-app-windows build-uninstaller-windows
	$(PYTHON) tools/antidpi.py "$(DIST_DIR)/neeo-probe.exe"
	gzip -9 -c "$(DIST_DIR)/neeo-vpn.exe" > installer/windows/assets/neeo-vpn.exe.gz
	gzip -9 -c "$(DIST_DIR)/uninstall.exe" > installer/windows/assets/uninstall.exe.gz
	gzip -9 -c installer/windows/assets/wintun.dll > installer/windows/assets/wintun.dll.gz
	gzip -9 -c installer/windows/assets/libcronet.dll > installer/windows/assets/libcronet.dll.gz
	cd installer/windows && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -H=windowsgui" -o "$(DIST_DIR)/neeo-vpn-setup.exe" .

# Android build (requires Android SDK + NDK r29+ with LLVM 21 for static cronet-go linking)
ANDROID_NDK_HOME ?= $(HOME)/Library/Android/sdk/ndk/29.0.14206865
ANDROID_HOST_TAG ?= darwin-x86_64
ANDROID_CC_ARM ?= $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$(ANDROID_HOST_TAG)/bin/armv7a-linux-androideabi24-clang
ANDROID_CC_ARM64 ?= $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$(ANDROID_HOST_TAG)/bin/aarch64-linux-android24-clang
ANDROID_BUILD_TAGS ?= with_core_runtime,with_gvisor,with_quic,with_utls,with_clash_api,with_naive_outbound

ANDROID_VERSION_FLAG = $(if $(ANDROID_APP_VERSION),-X github.com/neeo-vpn/neeo-vpn/core/pkg/runner.AppVersion=$(ANDROID_APP_VERSION))

build-android-core:
	mkdir -p android/app/src/main/jniLibs/arm64-v8a
	cd core && CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC="$(ANDROID_CC_ARM64)" CGO_LDFLAGS="-Wl,-z,max-page-size=16384" $(GO) build -trimpath -buildmode=c-shared -ldflags "-s -w $(ANDROID_VERSION_FLAG)" -tags "$(ANDROID_BUILD_TAGS)" -o ../android/app/src/main/jniLibs/arm64-v8a/libneeocore.so ./cmd/neeo-android
	rm -f android/app/src/main/jniLibs/arm64-v8a/libneeocore.h
	mkdir -p android/app/src/main/jniLibs/armeabi-v7a
	cd core && CGO_ENABLED=1 GOOS=android GOARCH=arm GOARM=7 CC="$(ANDROID_CC_ARM)" CGO_LDFLAGS="-Wl,-z,max-page-size=16384" $(GO) build -trimpath -buildmode=c-shared -ldflags "-s -w $(ANDROID_VERSION_FLAG)" -tags "$(ANDROID_BUILD_TAGS)" -o ../android/app/src/main/jniLibs/armeabi-v7a/libneeocore.so ./cmd/neeo-android
	rm -f android/app/src/main/jniLibs/armeabi-v7a/libneeocore.h

build-android-apk: verify-gradle build-android-core
	mkdir -p "$(DIST_DIR)"
	cd android && ./gradlew assemblePhoneRelease assembleTvRelease
	cp android/app/build/outputs/apk/phone/release/app-phone-release.apk "$(DIST_DIR)/neeo-vpn-android-arm64.apk"
	cp android/app/build/outputs/apk/tv/release/app-tv-release.apk "$(DIST_DIR)/neeo-vpn-android-tv.apk"

# Checks usable on a clean checkout without the private signing keys or Windows DLLs.
.PHONY: check-core check-windows check-android
check-core:
	node --version
	$(GO) -C core mod verify
	$(GO) -C core vet -mod=readonly -tags "$(CORE_BUILD_TAGS)" ./...
	NEEO_STRESS=1 GOFLAGS="-mod=readonly -race -count=1 -timeout=5m" $(MAKE) test-core

check-windows:
	node installer/windows/testdata/web_contract.cjs
	$(GO) -C installer/windows mod verify
	$(GO) -C installer/windows test -mod=readonly -count=1 .
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
		cp -R installer/windows/. "$$tmp/"; \
		mkdir -p "$$tmp/assets"; \
		touch "$$tmp/assets/antidpi.gz" "$$tmp/assets/neeo-vpn.exe.gz" "$$tmp/assets/wintun.dll.gz" "$$tmp/assets/libcronet.dll.gz" "$$tmp/assets/uninstall.exe.gz"; \
		CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) -C "$$tmp" vet -mod=readonly ./... && \
		CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) -C "$$tmp" build -mod=readonly -o /dev/null . ./uninstaller
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) -C core vet -mod=readonly -tags "$(CORE_BUILD_TAGS)" ./...
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) -C core build -mod=readonly -tags "$(CORE_BUILD_TAGS)" -o /dev/null ./cmd/neeo-service
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) -C core build -mod=readonly -o /dev/null ./cmd/neeo-probe

check-android: verify-gradle
	cd android && ./gradlew --no-watch-fs testPhoneDebugUnitTest testTvDebugUnitTest
