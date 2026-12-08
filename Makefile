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

build-app-windows:
	mkdir -p dist installer/windows/assets
	cd core && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -H=windowsgui" -tags "$(CORE_BUILD_TAGS)" -o ../dist/neeo-vpn.exe ./cmd/neeo-service

build-uninstaller-windows:
	mkdir -p dist installer/windows/assets
	cd installer/windows && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -H=windowsgui" -o ../../dist/uninstall.exe ./uninstaller

build-installer-windows: build-app-windows build-uninstaller-windows
	gzip -9 -c dist/neeo-vpn.exe > installer/windows/assets/neeo-vpn.exe.gz
	gzip -9 -c dist/uninstall.exe > installer/windows/assets/uninstall.exe.gz
	gzip -9 -c installer/windows/assets/wintun.dll > installer/windows/assets/wintun.dll.gz
	gzip -9 -c installer/windows/assets/libcronet.dll > installer/windows/assets/libcronet.dll.gz
	cd installer/windows && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags "-s -w -H=windowsgui" -o ../../dist/neeo-vpn-setup.exe .

# Android build (requires Android SDK + NDK r29+ with LLVM 21 for static cronet-go linking)
ANDROID_NDK_HOME ?= $(HOME)/Library/Android/sdk/ndk/29.0.14206865
ANDROID_HOST_TAG ?= darwin-x86_64
ANDROID_CC_ARM64 ?= $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$(ANDROID_HOST_TAG)/bin/aarch64-linux-android24-clang
ANDROID_BUILD_TAGS ?= with_core_runtime,with_gvisor,with_quic,with_utls,with_clash_api,with_naive_outbound

build-android-core:
	mkdir -p android/app/src/main/jniLibs/arm64-v8a
	cd core && CGO_ENABLED=1 GOOS=android GOARCH=arm64 CC="$(ANDROID_CC_ARM64)" CGO_LDFLAGS="-Wl,-z,max-page-size=16384" $(GO) build -trimpath -buildmode=c-shared -ldflags "-s -w" -tags "$(ANDROID_BUILD_TAGS)" -o ../android/app/src/main/jniLibs/arm64-v8a/libneeocore.so ./cmd/neeo-android
	rm -f android/app/src/main/jniLibs/arm64-v8a/libneeocore.h

build-android-apk: build-android-core
	mkdir -p dist
	cd android && ./gradlew assembleRelease
	cp android/app/build/outputs/apk/release/app-release.apk dist/neeo-vpn-android-arm64.apk
