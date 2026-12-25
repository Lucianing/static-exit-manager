#!/bin/sh
# 由应用退出前以普通用户身份调用：update.sh <应用进程 PID> <已校验的 dmg> <当前应用路径>。
# 等应用退出后挂载 dmg、按 Bundle ID 定位并校验签名后替换应用，再重新打开；任何一步失败都保留并重新打开原应用。
set -eu
PID=$1
DMG=$2
TARGET=$3
BUNDLE_ID='local.staticexit.standalone'
MOUNT=$(/usr/bin/mktemp -d /tmp/static-exit-update.XXXXXX)
finish() {
  status=$?
  # 清理阶段关闭 -e，防止单步清理受阻时跳过回滚恢复或重新打开应用。
  set +e
  /usr/bin/hdiutil detach "$MOUNT" -quiet 2>/dev/null || true
  /bin/rmdir "$MOUNT" 2>/dev/null || true
  /bin/rm -rf "$TARGET.updating" 2>/dev/null || true
  if [ ! -d "$TARGET" ] && [ -d "$TARGET.old" ]; then /bin/mv "$TARGET.old" "$TARGET"; fi
  [ "$status" -eq 0 ] && /bin/rm -rf "$TARGET.old" "$DMG" 2>/dev/null || true
  /usr/bin/open "$TARGET"
}
trap finish EXIT

while /bin/kill -0 "$PID" 2>/dev/null; do /bin/sleep 0.3; done
/usr/bin/hdiutil attach "$DMG" -nobrowse -readonly -noautoopen -mountpoint "$MOUNT" -quiet

# 按 Bundle ID 匹配 dmg 内唯一应用包，避免应用改名后更新脚本找不到新包。
APP_SRC=''
for candidate in "$MOUNT"/*.app; do
  [ -d "$candidate" ] && [ ! -L "$candidate" ] || continue
  id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$candidate/Contents/Info.plist" 2>/dev/null || true)
  if [ "$id" = "$BUNDLE_ID" ]; then
    [ -z "$APP_SRC" ] || exit 66
    APP_SRC=$candidate
  fi
done
[ -n "$APP_SRC" ] || exit 65

/usr/bin/codesign --verify --deep --strict "$APP_SRC"
# 清理上次异常中断遗留的暂存目录，防止 ditto 合并旧文件破坏新包签名。
/bin/rm -rf "$TARGET.updating"
/usr/bin/ditto "$APP_SRC" "$TARGET.updating"
/bin/rm -rf "$TARGET.old"
/bin/mv "$TARGET" "$TARGET.old"
/bin/mv "$TARGET.updating" "$TARGET"
