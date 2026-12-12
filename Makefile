SWIFT_FLAGS = -O -parse-as-library
HEVC_FRAMEWORKS = -framework ApplicationServices -framework AppKit -framework AVFoundation -framework CoreGraphics -framework CoreMedia -framework CoreVideo -framework ImageIO -framework Network -framework ScreenCaptureKit -framework Security -framework UniformTypeIdentifiers -framework VideoToolbox
KITTY_FRAMEWORKS = -framework ApplicationServices -framework AppKit -framework CoreGraphics -framework CoreMedia -framework CoreVideo -framework ImageIO -framework ScreenCaptureKit -framework UniformTypeIdentifiers

.PHONY: all universal hevc kitty clean

all: universal

universal: bin/rex-screen-hevc bin/rex-screen-kitty

bin/rex-screen-hevc: plugins/screen/rex_screen_hevc.swift
	@mkdir -p bin
	swiftc $(SWIFT_FLAGS) -target arm64-apple-macosx14.0 $(HEVC_FRAMEWORKS) $< -o bin/rex-screen-hevc.arm64
	swiftc $(SWIFT_FLAGS) -target x86_64-apple-macosx14.0 $(HEVC_FRAMEWORKS) $< -o bin/rex-screen-hevc.x86_64
	lipo -create bin/rex-screen-hevc.arm64 bin/rex-screen-hevc.x86_64 -output $@
	rm -f bin/rex-screen-hevc.arm64 bin/rex-screen-hevc.x86_64
	@echo "Built universal $@"

bin/rex-screen-kitty: plugins/screen/rex_screen_kitty.swift
	@mkdir -p bin
	swiftc $(SWIFT_FLAGS) -target arm64-apple-macosx14.0 $(KITTY_FRAMEWORKS) $< -o bin/rex-screen-kitty.arm64
	swiftc $(SWIFT_FLAGS) -target x86_64-apple-macosx14.0 $(KITTY_FRAMEWORKS) $< -o bin/rex-screen-kitty.x86_64
	lipo -create bin/rex-screen-kitty.arm64 bin/rex-screen-kitty.x86_64 -output $@
	rm -f bin/rex-screen-kitty.arm64 bin/rex-screen-kitty.x86_64
	@echo "Built universal $@"

clean:
	rm -rf bin
