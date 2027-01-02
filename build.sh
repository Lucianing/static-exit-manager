#!/bin/zsh
# 构建自包含应用：内置独立 Python、PyYAML、Mihomo 内核和网络服务安装文件，目标电脑无需 Python/Ruby。
# 用法：[ARCH=arm64|x86_64] ./build.sh [目标目录]，默认按当前机器架构构建并安装到 /Applications。
set -eu
cd "$(dirname "$0")"
VERSION=0.3.27
BUILD=32
HOST_ARCH="$(uname -m)"
ARCH="${ARCH:-$HOST_ARCH}"
case "$ARCH" in
  arm64) UV_ARCH=aarch64 ;;
  x86_64) UV_ARCH=x86_64 ;;
  *) print -u2 "不支持的架构：$ARCH（仅支持 arm64 或 x86_64）"; exit 1 ;;
esac
# 显式指定应用和配套服务的最低系统版本，避免 swiftc 按构建机版本抬高运行要求。
SWIFT_TARGET="${ARCH}-apple-macosx14.0"
DEST="${1:-/Applications}"
POLICY="/Library/Application Support/StaticExitManagerService/policy.json"

# 检查参数指定的应用目录是否仍在使用。返回非零时保留原包和运行中的进程。
require_idle_install_target() {
  setopt localoptions pipefail
  local target="$1" usage
  [[ -e "$target" ]] || return 0

  # 同时检查界面、包内后台进程和独立服务的专属内核。仅读取进程路径，不唤醒服务。
  if ! usage=$(LC_ALL=en_US.UTF-8 /bin/ps -axww -o comm= |
    TARGET="${target:a}/Contents/" REAL_TARGET="${target:A}/Contents/" LC_ALL=en_US.UTF-8 /usr/bin/awk '
      index($0, ENVIRON["TARGET"]) == 1 || index($0, ENVIRON["REAL_TARGET"]) == 1 { app = 1 }
      $0 == "/Library/Application Support/StaticExitManagerService/mihomo" { core = 1 }
      END { if (app) print "app"; else if (core) print "core" }
    '); then
    print -u2 "无法确认应用是否在使用，已取消覆盖。可指定新的目录单独构建。"
    return 1
  fi

  if [[ "$usage" == app ]]; then
    print -u2 "目标应用或后台操作仍在运行，已取消覆盖。请保存编辑并退出应用，或指定新的构建目录。"
    return 1
  fi

  if [[ "$usage" == core ]]; then
    # 允许覆盖与运行中服务无关的构建副本。签名要求沿用 install.sh 写入策略的原文。
    local installed_req target_req
    installed_req=$(/usr/bin/plutil -extract client_requirement raw -o - "$POLICY" 2>/dev/null || true)
    target_req=$(/usr/bin/codesign -d -r- "$target" 2>&1 | /usr/bin/sed -n 's/^#* *designated => //p' || true)
    if [[ -n "$installed_req" && -n "$target_req" && "$target_req" != "$installed_req" ]]; then
      return 0
    fi

    print -u2 "独立网络服务仍在使用内核，替换应用可能失去连接控制。已保留原包和连接，请指定新的构建目录。"
    return 1
  fi
}

TARGET="$DEST/静态出口管理器个人版.app"
require_idle_install_target "$TARGET" || exit 1

# 编译前先检查目标目录可写性，避免非管理员跑完全部构建后才在安装阶段报错。
CHECK_DIR="${DEST:A}"
while [[ ! -e "$CHECK_DIR" && "$CHECK_DIR" != "/" ]]; do
  CHECK_DIR="${CHECK_DIR:h}"
done
[[ -w "$CHECK_DIR" ]] || { print -u2 "目标目录不可写：$DEST（非管理员请改用 ./build.sh \"\$HOME/Applications\"）"; exit 1; }
# 独立 Python 来自 uv 管理的 python-build-standalone；也可用 PYTHON_HOME 指定解压后的根目录。
UV_SPEC="3.12"
[[ "$ARCH" != "$HOST_ARCH" ]] && UV_SPEC="cpython-3.12-macos-${UV_ARCH}"
if [[ -z "${PYTHON_HOME:-}" ]]; then
  PYTHON_BIN=$(uv python find --managed-python "$UV_SPEC" 2>/dev/null || true)
  if [[ -n "$PYTHON_BIN" ]]; then
    PYTHON_HOME=$(dirname "$(dirname "$(realpath "$PYTHON_BIN")")")
  fi
fi

if [[ -z "${PYTHON_HOME:-}" || ! -x "$PYTHON_HOME/bin/python3.12" ]]; then
  print -u2 "找不到独立 Python 3.12（$ARCH），请先执行 uv python install $UV_SPEC"
  exit 1
fi

lipo -archs "$PYTHON_HOME/bin/python3.12" | grep -qw "$ARCH" || { print -u2 "独立 Python 不是 $ARCH：$PYTHON_HOME/bin/python3.12"; exit 1; }

# 仓库保存双架构 Mihomo 官方发布压缩包；首次构建时按目标架构解压，并按 vendor/manifest.json 校验。
MIHOMO_BIN="vendor/mihomo-$ARCH"
MIHOMO_GZ="vendor/mihomo-$ARCH.gz"
[[ -f "$MIHOMO_GZ" ]] || { print -u2 "找不到 $MIHOMO_GZ"; exit 1; }
if [[ ! -x "$MIHOMO_BIN" ]]; then
  gunzip -c "$MIHOMO_GZ" > "$MIHOMO_BIN"
  chmod +x "$MIHOMO_BIN"
fi

MIHOMO_EXPECTED=$(sed -n "s/.*\"mihomo-$ARCH\": \"\\([0-9a-f]*\\)\".*/\\1/p" vendor/manifest.json)
[[ -n "$MIHOMO_EXPECTED" && "$(shasum -a 256 "$MIHOMO_BIN" | cut -d ' ' -f 1)" == "$MIHOMO_EXPECTED" ]] || {
  print -u2 "$MIHOMO_BIN 校验失败"
  exit 1
}
STAGE=$(mktemp -d /tmp/static-exit-standalone.XXXXXX)
STAGED=''
cleanup_build() {
  rm -rf "$STAGE"
  [[ -n "$STAGED" ]] && rm -rf "$STAGED"
}
trap cleanup_build EXIT
APP="$STAGE/静态出口管理器个人版.app"
RES="$APP/Contents/Resources"
mkdir -p "$APP/Contents/MacOS" "$RES/geodata" "$RES/service" "$RES/pylib"
cp App.swift "$STAGE/main.swift"
swiftc -target "$SWIFT_TARGET" -disable-sandbox -swift-version 5 -O -framework SwiftUI -framework Security "$STAGE/main.swift" ServiceClient.swift ServiceProtocol.swift UpdateTransfer.swift UpdateInstaller.swift UpdateViews.swift -o "$APP/Contents/MacOS/StaticExitManager"
cp Helper.swift "$STAGE/main.swift"
swiftc -target "$SWIFT_TARGET" -disable-sandbox -swift-version 5 -O -framework Foundation -framework SystemConfiguration "$STAGE/main.swift" ServiceProtocol.swift NetworkPolicy.swift VPNGateway.swift -o "$RES/service/local.staticexit.network"
cp backend.py "$RES/backend.py"
cp -R vendor/pylib/yaml vendor/pylib/LICENSE-pyyaml "$RES/pylib/"
# 图标由 make_icon.swift 生成并随源码保存；重新设计后执行 swift make_icon.swift Assets。
cp Assets/AppIcon.icns "$RES/AppIcon.icns"
cp "$MIHOMO_BIN" "$RES/mihomo"
cp vendor/LICENSE-mihomo "$RES/"
cp vendor/geodata/geosite.dat vendor/geodata/Country.mmdb "$RES/geodata/"
cp service-scripts/install.sh "$RES/service/install.sh"
cp service-scripts/update.sh "$RES/update.sh"

# 只保留后台用到的解释器和标准库，去掉 Tk、测试、pip、头文件等。
PY="$RES/python"
mkdir -p "$PY/bin" "$PY/lib"
cp "$PYTHON_HOME/bin/python3.12" "$PY/bin/python3"
rsync -a --exclude '__pycache__/' \
  --exclude 'test/' --exclude 'idlelib/' --exclude 'tkinter/' --exclude 'turtledemo/' --exclude 'ensurepip/' \
  --exclude 'lib2to3/' --exclude 'pydoc_data/' --exclude 'site-packages/*' --exclude 'config-3.12-darwin/' \
  --exclude 'lib-dynload/_tkinter*' --exclude 'turtle.py' \
  "$PYTHON_HOME/lib/python3.12" "$PY/lib/"
cp "$PYTHON_HOME/lib/python3.12/LICENSE.txt" "$PY/LICENSE-python.txt"
# 独立 Python 的配置和字节码会记录构建机路径（含用户名）：配置改为中性前缀，字节码在应用包内用中性路径重新编译。
NEUTRAL=/opt/static-exit-python
sed -i '' "s|$PYTHON_HOME|$NEUTRAL|g" "$PY/lib/python3.12/_sysconfigdata__darwin_darwin.py"

# 跨架构构建时优先使用构建机同版本本机 Python 生成 .pyc，不依赖 Rosetta 2。
COMPILE_PYTHON="$PY/bin/python3"
if [[ "$ARCH" != "$HOST_ARCH" ]]; then
  case "$HOST_ARCH" in
    arm64) HOST_UV_ARCH=aarch64 ;;
    x86_64) HOST_UV_ARCH=x86_64 ;;
    *) HOST_UV_ARCH="" ;;
  esac

  if [[ -n "$HOST_UV_ARCH" ]]; then
    HOST_PYTHON=$(uv python find --managed-python "cpython-3.12-macos-${HOST_UV_ARCH}" 2>/dev/null || true)
    if [[ -n "$HOST_PYTHON" && -x "$HOST_PYTHON" ]] && lipo -archs "$HOST_PYTHON" | grep -qw "$HOST_ARCH"; then
      COMPILE_PYTHON="$HOST_PYTHON"
    fi
  fi
fi

if ! "$COMPILE_PYTHON" -I -B -c "" 2>/dev/null; then
  print -u2 "当前构建机无法执行 $COMPILE_PYTHON 来编译字节码，请先执行 uv python install 3.12 安装本机 Python 3.12"
  exit 1
fi

"$COMPILE_PYTHON" -I -B -m compileall -q -f -j 0 -s "$PY" -p "$NEUTRAL" "$PY/lib/python3.12" >/dev/null
"$COMPILE_PYTHON" -I -B -m compileall -q -f -s "$RES/pylib" -p "$NEUTRAL/pylib" "$RES/pylib" >/dev/null

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>StaticExitManager</string><key>CFBundleIdentifier</key><string>local.staticexit.standalone</string><key>CFBundleName</key><string>静态出口管理器个人版</string><key>CFBundleIconFile</key><string>AppIcon</string><key>CFBundleVersion</key><string>$BUILD</string><key>CFBundleShortVersionString</key><string>$VERSION</string><key>LSMinimumSystemVersion</key><string>14.0</string><key>NSHighResolutionCapable</key><true/></dict></plist>
PLIST
cat > "$RES/service/local.staticexit.network.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>local.staticexit.network</string>
<key>ProgramArguments</key><array><string>/Library/PrivilegedHelperTools/local.staticexit.network</string></array>
<key>MachServices</key><dict><key>local.staticexit.network</key><true/></dict>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>ProcessType</key><string>Background</string>
<key>Umask</key><integer>63</integer><key>ExitTimeOut</key><integer>15</integer>
<key>AbandonProcessGroup</key><false/>
</dict></plist>
PLIST
# 核对主程序与资源目录内全部 Mach-O（含核心二进制与 Python 扩展）均包含目标架构，防止混包。
if ! lipo -archs "$APP/Contents/MacOS/StaticExitManager" | grep -qw "$ARCH"; then
  print -u2 "产物架构不匹配（期望 $ARCH）：$APP/Contents/MacOS/StaticExitManager"
  exit 1
fi

xattr -cr "$APP"
# 临时签名：先校验并签内部每个 Mach-O，再签整个应用。服务策略在目标电脑安装时按这份签名生成。
while IFS= read -r -d '' file; do
  if file -b "$file" | grep -q '^Mach-O'; then
    if ! lipo -archs "$file" | grep -qw "$ARCH"; then
      print -u2 "产物架构不匹配（期望 $ARCH）：$file"
      exit 1
    fi

    codesign --force --sign - "$file"
  fi
done < <(find "$RES" -type f \( -name '*.so' -o -name '*.dylib' -o -perm -u+x \) -print0)
codesign --force --sign - "$APP"

mkdir -p "$DEST"
STAGED="$DEST/.静态出口管理器个人版.app.new"
BACKUP="$DEST/.静态出口管理器个人版.app.old"
rm -rf "$STAGED" "$BACKUP"
ditto --norsrc --noextattr --noqtn "$APP" "$STAGED"
codesign --verify --deep --strict "$STAGED"

# 编译期间可能重新打开应用或发起连接，在移动旧包前再核对一次。
if [[ -e "$TARGET" ]]; then
  # zsh 在函数内因 errexit 退出时会跳过外层 EXIT 清理，显式退出以移除暂存包。
  require_idle_install_target "$TARGET" || exit 1
  mv "$TARGET" "$BACKUP"
  if ! mv "$STAGED" "$TARGET"; then
    mv "$BACKUP" "$TARGET" || true
    rm -rf "$STAGED" || true
    exit 1
  fi
  rm -rf "$BACKUP"

  # 网络服务按客户端签名授权，覆盖旧包后提示用户在下次连接前更新服务。
  if [[ -f "$POLICY" ]]; then
    CLIENT_REQ=$(/usr/bin/plutil -extract client_requirement raw -o - "$POLICY" 2>/dev/null || true)
    if [[ -n "$CLIENT_REQ" ]] && ! /usr/bin/codesign --verify --test-requirement "=$CLIENT_REQ" "$TARGET" 2>/dev/null; then
      print -u2 "新版应用与已安装服务的客户端签名不匹配，使用新版前请在应用中更新网络服务。"
    fi
  fi
else
  mv "$STAGED" "$TARGET"
fi
print "$TARGET"

# 检查另一处常见安装目录是否存在同名副本，避免两份应用签名不一致导致特权服务拒连。
DEST_REAL="${DEST:A}"
case "$DEST_REAL" in
  /Applications) OTHER_DIR="$HOME/Applications" ;;
  "$HOME/Applications") OTHER_DIR="/Applications" ;;
  *) OTHER_DIR="" ;;
esac
if [[ -n "$OTHER_DIR" && -e "$OTHER_DIR/静态出口管理器个人版.app" ]]; then
  print -u2 "提示：检测到另一份同名应用 $OTHER_DIR/静态出口管理器个人版.app，建议只保留一份以免服务签名不匹配。"
fi
