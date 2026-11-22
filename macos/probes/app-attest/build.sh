#!/bin/zsh
# Builds and signs AttestProbe.app, a sandboxed background-only app like caykd.
#
#   ./build.sh [--environment development|production] [path to a provisioning profile]
#
# Without a profile it uses Cayk's wildcard development profile, which has no App Attest
# capability.
#
# By default the signature carries no com.apple.developer.devicecheck.appattest-environment
# entitlement, and such a build has attested in production. --environment adds the entitlement
# with that value, which needs a profile that allows it.
#
# BUNDLE_ID overrides the bundle identifier, which must match the profile's App ID.
set -euo pipefail

here=${0:A:h}
profile="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles/5e7d8f75-5498-452a-af2d-2ed213995800.provisionprofile"
environment=
while (( $# )); do
    case $1 in
        --environment)
            environment=${2-}
            if [[ $environment != development && $environment != production ]]; then
                echo "--environment takes development or production" >&2
                exit 2
            fi
            shift 2
            ;;
        --environment=*) set -- --environment ${1#*=} ${@:2} ;;
        -*) echo "unknown option $1" >&2; exit 2 ;;
        *) profile=$1; shift ;;
    esac
done
bundle_id=${BUNDLE_ID:-org.theta44.cayk.attestprobe}
identity=${IDENTITY:-Mac Developer}

out=$here/build
app=$out/AttestProbe.app
rm -rf $app
mkdir -p $app/Contents/MacOS

DEVELOPER_DIR=${DEVELOPER_DIR:-/Applications/Xcode-beta.app/Contents/Developer} \
    xcrun swiftc -O -swift-version 5 -target arm64-apple-macos27.0 \
    $here/main.swift -o $app/Contents/MacOS/AttestProbe

cat > $app/Contents/Info.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>$bundle_id</string>
	<key>CFBundleExecutable</key>
	<string>AttestProbe</string>
	<key>CFBundleName</key>
	<string>AttestProbe</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>0.1</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>27.0</string>
	<key>LSBackgroundOnly</key>
	<true/>
</dict>
</plist>
EOF

cp $profile $app/Contents/embedded.provisionprofile
security cms -D -i $profile > $out/profile.plist 2>/dev/null

/usr/bin/python3 - $out/profile.plist $out/entitlements.plist $bundle_id "$environment" <<'EOF' || { rm -rf $app; exit 1; }
import plistlib, sys

profile_path, entitlements_path, bundle_id, environment = sys.argv[1:]
with open(profile_path, "rb") as f:
    profile = plistlib.load(f)
granted = profile["Entitlements"]
team = profile["TeamIdentifier"][0]

entitlements = {
    "com.apple.application-identifier": f"{team}.{bundle_id}",
    "com.apple.developer.team-identifier": team,
    "com.apple.security.app-sandbox": True,
}
environment_key = "com.apple.developer.devicecheck.appattest-environment"
# Other App Attest entitlements the profile grants are copied with the profile's own value. The
# environment is not: a profile lists the values it allows, and the signature names one or none.
copied = {
    k: v
    for k, v in granted.items()
    if k.startswith("com.apple.developer.devicecheck") and k != environment_key
}
entitlements.update(copied)
# A value the profile does not allow gets the process killed at launch.
if not environment:
    print(f"{environment_key}: not set")
else:
    entitlements[environment_key] = environment
    allowed = granted.get(environment_key, [])
    allowed = [allowed] if isinstance(allowed, str) else allowed
    if environment not in allowed:
        sys.exit(
            f"The profile \"{profile['Name']}\" does not allow {environment_key} = {environment} "
            f"(it allows: {', '.join(allowed) if allowed else 'no value'}).\n"
            "macOS kills a process signed with an entitlement its profile does not allow, so "
            "nothing was built.\nPass a profile for an App ID with the App Attest capability, or "
            "leave out --environment to build without the entitlement."
        )
    print(f"{environment_key}: {environment}")
with open(entitlements_path, "wb") as f:
    plistlib.dump(entitlements, f)

print(f"profile: {profile['Name']} for {granted.get('com.apple.application-identifier')}")
print(f"other App Attest entitlements from the profile: {copied if copied else 'none'}")
EOF

codesign --force --options runtime --timestamp=none \
    --entitlements $out/entitlements.plist --sign $identity $app
codesign --verify --strict $app
echo "built $app"
