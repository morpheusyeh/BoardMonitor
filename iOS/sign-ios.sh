#!/usr/bin/env bash
# 学校签名使用与描述文件匹配的证书和标识。个人侧载构建由独立流程生成。
set -euo pipefail
: "${P12:?Missing IOS_P12_BASE64}" "${PROFILE:?Missing IOS_PROFILE_BASE64}" "${P12_PASSWORD:?Missing IOS_P12_PASSWORD}"
umask 077
tmp=$(mktemp -d)
keychain="$tmp/build.keychain-db"
password=$(openssl rand -hex 24)
trap 'security delete-keychain "$keychain" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
printf %s "$P12" | base64 -D > "$tmp/dist.p12"
printf %s "$PROFILE" | base64 -D > "$tmp/profile.mobileprovision"
security cms -D -i "$tmp/profile.mobileprovision" > "$tmp/profile.plist"
python3 - "$tmp" <<'PY'
import pathlib, plistlib, sys, datetime
root = pathlib.Path(sys.argv[1])
p = plistlib.loads((root/'profile.plist').read_bytes())
ent = p['Entitlements']
team = p['TeamIdentifier'][0]
bundle = ent['application-identifier'].split('.', 1)[1]
if '*' in bundle or not p.get('ProvisionedDevices') or ent.get('get-task-allow') or p['ExpirationDate'] <= datetime.datetime.utcnow():
    sys.exit('Use a valid Ad Hoc profile with an explicit App ID and registered iPhones.')
for key, value in [('team',team),('bundle',bundle),('uuid',p['UUID'])]:
    (root/key).write_text(value)
opts = dict(method='release-testing', signingStyle='manual',teamID=team,
            signingCertificate='Apple Distribution',provisioningProfiles={bundle:p['UUID']})
(root/'Export.plist').write_bytes(plistlib.dumps(opts))
PY
team=$(cat "$tmp/team")
bundle=$(cat "$tmp/bundle")
uuid=$(cat "$tmp/uuid")
security create-keychain -p "$password" "$keychain"
security unlock-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security import "$tmp/dist.p12" -k "$keychain" -P "$P12_PASSWORD" -T /usr/bin/codesign -T /usr/bin/security
security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$keychain" >/dev/null
security list-keychains -d user -s "$keychain" "$HOME/Library/Keychains/login.keychain-db"
for dir in "$HOME/Library/MobileDevice/Provisioning Profiles" "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"; do
  mkdir -p "$dir"
  cp "$tmp/profile.mobileprovision" "$dir/$uuid.mobileprovision"
done
xcodebuild -project ClassBoard/ClassBoard.xcodeproj -scheme ClassBoard -configuration Release \
  -destination 'generic/platform=iOS' -archivePath "$tmp/Board.xcarchive" \
  DEVELOPMENT_TEAM="$team" PRODUCT_BUNDLE_IDENTIFIER="$bundle" CODE_SIGN_STYLE=Manual \
  CODE_SIGN_IDENTITY='Apple Distribution' PROVISIONING_PROFILE_SPECIFIER="$uuid" archive
xcodebuild -exportArchive -archivePath "$tmp/Board.xcarchive" -exportOptionsPlist "$tmp/Export.plist" -exportPath export
