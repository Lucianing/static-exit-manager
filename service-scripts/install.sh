#!/bin/sh
# 由应用经管理员授权以 root 调用：install.sh <应用路径> <允许访问的 uid>。
# 安装网络服务前先停止旧服务并清理旧运行态，按这份应用的实际签名和发起安装的用户写入服务策略；
# 服务就绪后再清理 /Applications 中同 Bundle ID 的冲突旧应用副本（~/Applications 由用户态清理）。
set -eu

APP=$1
ALLOWED_UID=$2
case $ALLOWED_UID in ''|*[!0-9]*) echo 'invalid uid' >&2; exit 64 ;; esac
[ "$ALLOWED_UID" -gt 0 ] || { echo 'invalid uid' >&2; exit 64; }

BUNDLE_ID=local.staticexit.standalone
LABEL=local.staticexit.network
ROOT='/Library/Application Support/StaticExitManagerService'
HELPER="/Library/PrivilegedHelperTools/$LABEL"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
RUNTIME="$ROOT/runtime"
TZ_FILE="$RUNTIME/timezone-original.json"
TZ_BACKUP=''
REMOVED_APPS=0
FAILED_APPS=''

# 异常中止时还原已暂存的时区恢复记录，避免遗留修改后的系统时区无法回退。
cleanup_temp() {
  if [ -n "$TZ_BACKUP" ] && [ -f "$TZ_BACKUP" ]; then
    if [ -d "$ROOT" ] && [ ! -L "$ROOT" ] && [ ! -e "$TZ_FILE" ]; then
      /usr/bin/install -d -o root -g wheel -m 700 "$RUNTIME" 2>/dev/null || true
      /usr/bin/install -o root -g wheel -m 600 "$TZ_BACKUP" "$TZ_FILE" 2>/dev/null || true
    fi
    /bin/rm -f "$TZ_BACKUP" 2>/dev/null || true
  fi
}
trap cleanup_temp EXIT

requirement() {
  /usr/bin/codesign -d -r- "$1" 2>&1 | /usr/bin/sed -n 's/^#* *designated => //p'
}

json_escape() {
  printf '%s' "$1" | /usr/bin/sed 's/\\/\\\\/g; s/"/\\"/g'
}

# 根据调用方 uid 查询真实家目录，不依赖 SUDO_USER 且不使用 eval。
resolve_user_home() {
  user_name=$(/usr/bin/id -un "$1" 2>/dev/null || true)
  if [ -z "$user_name" ]; then
    return 0
  fi

  home_dir=$(/usr/bin/dscl . -read "/Users/$user_name" NFSHomeDirectory 2>/dev/null \
    | /usr/bin/awk 'NR==1 && $2 != "" {sub(/^NFSHomeDirectory: /, ""); print; exit} NR==2 {sub(/^ /, ""); print; exit}')
  case $home_dir in
    /*)
      if [ -d "$home_dir" ] && [ ! -L "$home_dir" ]; then
        printf '%s' "$home_dir"
      fi
      ;;
  esac
}

# 按完整可执行路径列出 root 进程 PID，避免误匹配非特权伪造进程或其他代理软件的 mihomo。
list_exact_pids() {
  target_path=$1
  LC_ALL=en_US.UTF-8 /bin/ps -axww -o pid=,uid=,command= | TARGET="$target_path" LC_ALL=en_US.UTF-8 /usr/bin/awk '
    BEGIN { target = ENVIRON["TARGET"] }
    {
      pid = $1
      proc_uid = $2
      if (proc_uid != 0) {
        next
      }
      sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+/, "")
      len = length(target)
      if ($0 == target || (substr($0, 1, len) == target && substr($0, len + 1, 1) == " ")) {
        print pid
      }
    }
  '
}

# 按指定匹配函数优雅停止进程：先发 SIGTERM 等满宽限期，再 SIGKILL 并限时复核。
stop_processes_by() {
  grace_ticks=$1
  kill_ticks=$2
  shift 2

  pids=$("$@")
  if [ -z "$pids" ]; then
    return 0
  fi

  for pid in $pids; do
    /bin/kill -TERM "$pid" 2>/dev/null || true
  done

  i=0
  while [ "$i" -lt "$grace_ticks" ]; do
    pids=$("$@")
    if [ -z "$pids" ]; then
      return 0
    fi
    /bin/sleep 0.25
    i=$((i + 1))
  done

  for pid in $pids; do
    /bin/kill -KILL "$pid" 2>/dev/null || true
  done

  # SIGKILL 后限时复核，防止不可中断内核态导致安装脚本无限阻塞。
  i=0
  while [ "$i" -lt "$kill_ticks" ]; do
    pids=$("$@")
    if [ -z "$pids" ]; then
      return 0
    fi
    /bin/sleep 0.25
    i=$((i + 1))
  done

  return 1
}

# 列出属于目标用户且位于指定旧应用 Contents/ 目录下的全部进程（含主程序、python3、mihomo）。
# 显式指定 UTF-8 locale 避免 osascript 默认 C locale 下 ps 将中文路径转义为 M-... 导致漏匹配。
list_bundle_pids() {
  target_uid=$1
  contents_prefix=$2
  LC_ALL=en_US.UTF-8 /bin/ps -axww -o pid=,uid=,command= | TARGET_UID="$target_uid" PREFIX="$contents_prefix" LC_ALL=en_US.UTF-8 /usr/bin/awk '
    BEGIN {
      uid = ENVIRON["TARGET_UID"]
      prefix = ENVIRON["PREFIX"]
    }
    {
      pid = $1
      proc_uid = $2
      if (proc_uid != uid) {
        next
      }
      sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+/, "")
      if (index($0, prefix) == 1) {
        print pid
      }
    }
  '
}

# 仅在当前包位于标准应用程序目录时，以 root 清理 /Applications 中同 Bundle ID 的其他旧副本；
# ~/Applications 属于普通用户可写目录，交由调用方进程降权清理，避免 root 跟随符号链接删除。
clean_conflicting_apps() {
  app_dir=$(/usr/bin/dirname "$APP_REAL")
  sys_apps=$(/bin/realpath /Applications)
  user_apps=''
  if [ -n "$USER_HOME" ] && [ -d "$USER_HOME/Applications" ] && [ ! -L "$USER_HOME/Applications" ]; then
    user_apps=$(/bin/realpath "$USER_HOME/Applications")
  fi

  if [ "$app_dir" != "$sys_apps" ] && { [ -z "$user_apps" ] || [ "$app_dir" != "$user_apps" ]; }; then
    return 0
  fi

  if [ ! -d "$sys_apps" ] || [ -L "$sys_apps" ] || [ "$(/usr/bin/stat -f %u "$sys_apps" 2>/dev/null || echo -1)" -ne 0 ]; then
    return 0
  fi

  for cand in "$sys_apps"/*.app; do
    if [ ! -d "$cand" ] || [ -L "$cand" ]; then
      continue
    fi

    cand_real=$(/bin/realpath "$cand" 2>/dev/null || true)
    if [ -z "$cand_real" ] || [ "$cand_real" = "$APP_REAL" ]; then
      continue
    fi

    if [ "$(/usr/bin/dirname "$cand_real")" != "$sys_apps" ]; then
      continue
    fi

    plist_path="$cand_real/Contents/Info.plist"
    if [ ! -f "$plist_path" ] || [ -L "$plist_path" ]; then
      continue
    fi

    cand_id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist_path" 2>/dev/null || true)
    if [ "$cand_id" != "$BUNDLE_ID" ]; then
      continue
    fi

    stop_processes_by 12 8 list_bundle_pids "$ALLOWED_UID" "$cand_real/Contents/" || true
    if /bin/rm -rf "$cand_real" 2>/dev/null && [ ! -e "$cand_real" ]; then
      REMOVED_APPS=$((REMOVED_APPS + 1))
    else
      FAILED_APPS="${FAILED_APPS}${cand_real}
"
    fi
  done
}

/usr/bin/codesign --verify --strict "$APP"
APP_REAL=$(/bin/realpath "$APP")
RES="$APP_REAL/Contents/Resources"
[ ! -L "$ROOT" ] || { echo 'invalid service root' >&2; exit 65; }

CLIENT=$(requirement "$APP_REAL")
[ -n "$CLIENT" ] || { echo 'missing app requirement' >&2; exit 65; }
VERSION=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$APP_REAL/Contents/Info.plist")
USER_HOME=$(resolve_user_home "$ALLOWED_UID")

# 卸载旧 LaunchDaemon 并轮询等待最多 18 秒（覆盖 plist 的 ExitTimeOut=15）。
if /bin/launchctl print "system/$LABEL" >/dev/null 2>&1; then
  /bin/launchctl bootout "system/$LABEL" || true
  i=0
  while /bin/launchctl print "system/$LABEL" >/dev/null 2>&1 && [ "$i" -lt 72 ]; do
    /bin/sleep 0.25
    i=$((i + 1))
  done
  if /bin/launchctl print "system/$LABEL" >/dev/null 2>&1; then
    echo 'old service did not unload in time' >&2
    exit 66
  fi
fi

# 按先 Helper（18 秒宽限，不截断时区恢复）后本服务专属 mihomo（8 秒宽限）顺序兜底收尾。
if ! stop_processes_by 72 12 list_exact_pids "$HELPER"; then
  echo "old service process still running: $HELPER" >&2
  exit 66
fi

if ! stop_processes_by 32 12 list_exact_pids "$ROOT/mihomo"; then
  echo "old service process still running: $ROOT/mihomo" >&2
  exit 66
fi

if [ -e "$PLIST" ] || [ -L "$PLIST" ]; then
  /bin/rm -f "$PLIST"
fi

# 清理旧服务目录中的临时策略与全部 runtime 残留，唯独保留未还原的系统时区记录。
if [ -d "$ROOT" ]; then
  for stale in "$ROOT"/policy.*; do
    if [ -f "$stale" ] || [ -L "$stale" ]; then
      /bin/rm -f "$stale"
    fi
  done

  if [ -d "$RUNTIME" ] && [ ! -L "$RUNTIME" ]; then
    if [ -f "$TZ_FILE" ] && [ ! -L "$TZ_FILE" ] && [ "$(/usr/bin/stat -f %u "$TZ_FILE" 2>/dev/null || echo -1)" -eq 0 ]; then
      tz_tmp=$(/usr/bin/mktemp /tmp/static-exit-tz.XXXXXX)
      /bin/chmod 600 "$tz_tmp"
      # 复制成功后再登记 TZ_BACKUP，防止 cp 失败时 trap 将 0 字节临时文件覆盖回原文件。
      if ! /bin/cp -p "$TZ_FILE" "$tz_tmp"; then
        /bin/rm -f "$tz_tmp" 2>/dev/null || true
        exit 67
      fi
      TZ_BACKUP=$tz_tmp
    fi
    /bin/rm -rf "$RUNTIME"
  elif [ -L "$RUNTIME" ]; then
    /bin/rm -f "$RUNTIME"
  fi
fi

/usr/bin/install -d -o root -g wheel -m 755 "$ROOT" "$ROOT/geodata" /Library/PrivilegedHelperTools
/usr/bin/install -o root -g wheel -m 755 "$RES/service/$LABEL" "$HELPER"
/usr/bin/install -o root -g wheel -m 755 "$RES/mihomo" "$ROOT/mihomo"
/usr/bin/install -o root -g wheel -m 644 "$RES/LICENSE-mihomo" "$ROOT/LICENSE-mihomo"
/usr/bin/install -o root -g wheel -m 644 "$RES/geodata/geosite.dat" "$RES/geodata/Country.mmdb" "$ROOT/geodata/"
/usr/bin/install -o root -g wheel -m 644 "$RES/service/$LABEL.plist" "$PLIST"
/usr/bin/xattr -c "$HELPER" "$ROOT/mihomo" "$PLIST"

# 放回未还原的时区记录，由紧接着启动的新 Helper 在 init 中自动恢复系统时区。
if [ -n "$TZ_BACKUP" ]; then
  /usr/bin/install -d -o root -g wheel -m 700 "$RUNTIME"
  /usr/bin/install -o root -g wheel -m 600 "$TZ_BACKUP" "$TZ_FILE"
  /bin/rm -f "$TZ_BACKUP"
  TZ_BACKUP=''
fi

HELPER_REQ=$(requirement "$HELPER")
[ -n "$HELPER_REQ" ] || { echo 'missing helper requirement' >&2; exit 65; }
POLICY=$(/usr/bin/mktemp "$ROOT/policy.XXXXXX")
printf '{\n  "uid": %s,\n  "version": "%s",\n  "client_requirement": "%s",\n  "helper_requirement": "%s"\n}\n' \
  "$ALLOWED_UID" "$(json_escape "$VERSION")" "$(json_escape "$CLIENT")" "$(json_escape "$HELPER_REQ")" > "$POLICY"
/usr/sbin/chown root:wheel "$POLICY"
/bin/chmod 644 "$POLICY"
/bin/mv -f "$POLICY" "$ROOT/policy.json"
/bin/launchctl bootstrap system "$PLIST"

# 新服务已就绪后再移除冲突旧副本，避免安装中途失败时误删原可用版本。
clean_conflicting_apps

# osascript 在退出码为 0 时会丢弃 stderr，统一经 stdout 返回清理摘要。
printf 'removed_apps=%s\n' "$REMOVED_APPS"
if [ -n "$FAILED_APPS" ]; then
  printf '%s' "$FAILED_APPS" | while IFS= read -r failed_path; do
    if [ -n "$failed_path" ]; then
      printf 'failed_app=%s\n' "$failed_path"
    fi
  done
fi
