#!/bin/zsh
# Runs the probe in caykd's own layout: AttestProbe.app nested in the Contents/Library/LoginItems
# of an unsandboxed host app, started by launchd from a property list in the host's
# Contents/Library/LaunchAgents that names it with BundleProgram, registered through SMAppService.
#
#   ./smappservice.sh [--attest] [--environment development|production] [profile path]
#
# --environment and the profile go to build.sh, which explains them.
#
# Registering adds a background item for "ProbeHost" to Login Items; the script unregisters it
# again before it ends.
set -uo pipefail

here=${0:A:h}
out=$here/build
label=org.theta44.cayk.attestprobe.smagent
identity=${IDENTITY:-Mac Developer}
host=$out/ProbeHost.app
log=$out/smappservice.log

attest=
build_arguments=()
for argument in "$@"; do
    case $argument in
        --attest) attest=1 ;;
        *) build_arguments+=($argument) ;;
    esac
done

$here/build.sh $build_arguments || exit 1

rm -rf $host $log
mkdir -p $host/Contents/MacOS $host/Contents/Library/LoginItems $host/Contents/Library/LaunchAgents
cp -R $out/AttestProbe.app $host/Contents/Library/LoginItems/

DEVELOPER_DIR=${DEVELOPER_DIR:-/Applications/Xcode-beta.app/Contents/Developer} \
    xcrun swiftc -O -swift-version 5 -target arm64-apple-macos27.0 \
    $here/host.swift -o $host/Contents/MacOS/ProbeHost || exit 1

cat > $host/Contents/Info.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>org.theta44.cayk.attestprobehost</string>
	<key>CFBundleExecutable</key>
	<string>ProbeHost</string>
	<key>CFBundleName</key>
	<string>ProbeHost</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>0.1</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSBackgroundOnly</key>
	<true/>
</dict>
</plist>
EOF

{
    print '<?xml version="1.0" encoding="UTF-8"?>'
    print '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
    print '<plist version="1.0"><dict>'
    print "<key>Label</key><string>$label</string>"
    print '<key>BundleProgram</key>'
    print '<string>Contents/Library/LoginItems/AttestProbe.app/Contents/MacOS/AttestProbe</string>'
    print '<key>AssociatedBundleIdentifiers</key><array><string>org.theta44.cayk.attestprobehost</string></array>'
    print '<key>EnvironmentVariables</key><dict>'
    print '<key>PROBE_CONTEXT</key><string>smappservice</string>'
    print '<key>PROBE_RETRY</key><string>1</string>'
    [[ -n $attest ]] && print '<key>PROBE_ATTEST</key><string>1</string>'
    print '</dict>'
    print '<key>RunAtLoad</key><true/>'
    print '<key>ProcessType</key><string>Interactive</string>'
    print "<key>StandardOutPath</key><string>$log</string>"
    print "<key>StandardErrorPath</key><string>$log</string>"
    print '</dict></plist>'
} > $host/Contents/Library/LaunchAgents/$label.plist

# The nested app keeps the signature build.sh gave it; the host is signed around it.
codesign --force --options runtime --timestamp=none --sign $identity $host || exit 1
codesign --verify --strict --deep $host || exit 1

echo "== register"
$host/Contents/MacOS/ProbeHost register

echo "== probe"
tries=0
until grep -q '^done:' $log 2>/dev/null; do
    (( tries++ >= 180 )) && { echo "no result after 90 seconds"; break; }
    sleep 0.5
done
cat $log 2>/dev/null

echo "== launchd's view"
launchctl print gui/$(id -u)/$label 2>/dev/null |
    grep -E '^\s*(program|path|state|last exit code|managed_by|parent bundle identifier|program identifier) ='

echo "== unregister"
$host/Contents/MacOS/ProbeHost unregister
