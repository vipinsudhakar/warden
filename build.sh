#!/bin/zsh
# Builds Warden.app. Pass --install to put it in ~/Applications and start it.
set -e
cd "${0:A:h}"
swift build -c release
app=build/Warden.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp .build/release/Warden "$app/Contents/MacOS/Warden"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.warden</string>
<key>CFBundleName</key><string>Warden</string>
<key>CFBundleExecutable</key><string>Warden</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
codesign --force --sign - "$app"
echo "Built $app"
if [[ "$1" == "--install" ]]; then
    dest="$HOME/Applications/Warden.app"
    pkill -f "^$dest/Contents/MacOS/Warden" || true
    rm -rf "$dest"
    cp -R "$app" "$dest"
    open "$dest"
    echo "Installed and started $dest"
fi
