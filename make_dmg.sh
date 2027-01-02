#!/bin/zsh
# 生成发给朋友的 dmg：应用、「应用程序」快捷方式和安装说明，输出到 dist/。
# 用法：[ARCH=arm64|x86_64] ./make_dmg.sh，默认按当前机器架构打包。
set -eu
cd "$(dirname "$0")"
ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
  arm64|x86_64) ;;
  *) print -u2 "不支持的架构：$ARCH（仅支持 arm64 或 x86_64）"; exit 1 ;;
esac
VERSION=$(sed -n 's/^VERSION=//p' build.sh)
STAGE=$(mktemp -d /tmp/static-exit-dmg.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT
ARCH="$ARCH" ./build.sh "$STAGE/root" >/dev/null
ln -s /Applications "$STAGE/root/Applications"
cp 安装说明.txt "$STAGE/root/安装说明.txt"
mkdir -p dist
OUT="dist/StaticExitManager-$VERSION-$ARCH.dmg"
hdiutil create -volname "静态出口管理器 $VERSION" -srcfolder "$STAGE/root" -format UDZO -fs HFS+ -ov "$OUT" >/dev/null
shasum -a 256 "$OUT"
