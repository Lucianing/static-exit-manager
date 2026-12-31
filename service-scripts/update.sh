#!/bin/sh
# 普通用户更新脚本。prepare 只预检，apply 接收本次交接并在旧应用退出后替换、回滚和重开。
set -eu
umask 077
BUNDLE_ID='local.staticexit.standalone'

# 在挂载目录 $1 中查找唯一的本应用实体包，将其路径写到标准输出；缺失或重复返回 65。
find_app() {
  found=''
  for candidate in "$1"/*.app; do
    [ -d "$candidate" ] && [ ! -L "$candidate" ] || continue
    id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$candidate/Contents/Info.plist" 2>/dev/null || true)
    [ "$id" = "$BUNDLE_ID" ] || continue
    [ -z "$found" ] || return 65
    found=$candidate
  done

  [ -n "$found" ] || return 65
  printf '%s\n' "$found"
}

# 无参数。只释放本次预检的挂载和失败副本，卸载成功后才向应用返回签名要求。
finish_prepare() {
  status=$?
  # attach 中断时可能已挂载但尚未写入标记；未挂载的私有空目录可直接移除。
  if [ "$ATTACHED" = 1 ] || ! /bin/rmdir "$MOUNT" 2>/dev/null; then
    /usr/bin/hdiutil detach "$MOUNT" -quiet || /usr/bin/hdiutil detach "$MOUNT" -force -quiet || status=75
    /bin/rmdir "$MOUNT" || status=75
  fi

  if [ "$status" -ne 0 ]; then
    /bin/rm -rf "$STAGED"
    exit "$status"
  fi

  printf '%s\n' "$REQUIREMENT"
}

# 从 Swift 的独占交接记录读取 $1 指定的原始字段，字段缺失时返回失败。
record_field() {
  /usr/bin/plutil -extract "$1" raw "$RECORD"
}

# 无参数。检查本次暂存目录仍是预检时创建的私有实体目录，改名或替换后不再清理。
owns_stage() {
  [ "$(/usr/bin/stat -f '%d:%i:%p:%u' "$STAGE")" = "$STAGE_ID:40700:$OWNER" ]
}

# 核对实体应用 $1 的主程序与预检时的设备号和 inode $2，任一不符时返回失败。
matches_app() {
  [ -d "$1" ] && [ ! -L "$1" ] && [ ! -L "$1/Contents" ] && [ ! -L "$1/Contents/MacOS" ] &&
    [ -f "$1/Contents/MacOS/StaticExitManager" ] &&
    [ "$(/usr/bin/stat -f '%d:%i' "$1/Contents/MacOS/StaticExitManager")" = "$2" ]
}

# 检查应用 $1 的包标识与交接版本 $2，防止只替换元数据后继续安装。
matches_version() {
  info="$1/Contents/Info.plist"
  [ "$(/usr/bin/plutil -extract CFBundleIdentifier raw "$info")" = "$BUNDLE_ID" ] &&
    [ "$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$info")" = "$2" ]
}

# 使用同目录临时文件发布阶段 $1。只记录交接 ID 和阶段，写入失败返回非零。
write_result() {
  [ "$(/usr/bin/stat -f '%d:%i' "$RECORD")" = "$RECORD_ID" ] && [ ! -d "$RESULT" ] || return 1
  temporary=$(/usr/bin/mktemp "$RESULT.XXXXXX") || return 1

  if printf '%s %s\n' "$HANDOFF" "$1" > "$temporary" && /bin/mv -fh "$temporary" "$RESULT"; then
    return 0
  fi

  /bin/rm -f "$temporary"
  return 1
}

# 无参数。中断和命令失败都先尝试恢复原包，再写结果、清理本次暂存和重开应用。
finish_apply() {
  status=$?
  trap '' HUP INT TERM
  set +e

  if owns_stage; then
    # 两次移动之间失败时，不能把旧包移进后来出现的同名目录，也不能删掉唯一副本。
    if [ "$PHASE" = replace_failed ] && [ -d "$PREVIOUS" ]; then
      if ! { matches_app "$PREVIOUS" "$ORIGINAL_ID" && [ ! -e "$TARGET" ] && [ ! -L "$TARGET" ] &&
             /bin/mv -hn "$PREVIOUS" "$TARGET" && matches_app "$TARGET" "$ORIGINAL_ID"; }; then
        PHASE=rollback_failed
      fi
    fi

    # 仅在本次候选已就位时删除核对过的旧包。回滚失败时 previous.app 连同其父目录留在原地。
    if [ "$PHASE" = replaced ] && matches_app "$TARGET" "$CANDIDATE_ID" && matches_app "$PREVIOUS" "$ORIGINAL_ID"; then
      /bin/rm -rf "$PREVIOUS"
    fi

    /bin/rm -rf "$STAGED"
    /bin/rm -f "$STAGE/runner.sh"
    /bin/rmdir "$STAGE/applying" "$STAGE"
  fi

  # 先发布替换阶段并释放继承的交接锁，新进程首次打开时即可消费回执。
  write_result "$PHASE" || status=74
  exec </dev/null
  if [ "$PHASE" = replaced ] && matches_app "$TARGET" "$CANDIDATE_ID"; then
    if ! /usr/bin/open "$TARGET"; then
      write_result open_failed
      status=74
    fi
  elif [ "$WAITED" = 1 ] && matches_app "$TARGET" "$ORIGINAL_ID"; then
    # 打开恢复后的旧应用失败也不能覆盖最早的验签、替换或回滚错误。
    /usr/bin/open "$TARGET"
  fi

  exit "$status"
}

# 只有 apply 接受交接后才能注册替换和自动重开处理。
case ${1:-} in
  prepare)
    [ "$#" -eq 4 ] && [ -d "$4" ] && [ ! -L "$4" ] || exit 64
    STAGED="$4/candidate.app"
    [ ! -e "$STAGED" ] && [ ! -L "$STAGED" ] || exit 74

    ATTACHED=0
    MOUNT=$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/static-exit-update.XXXXXX")
    trap finish_prepare EXIT
    trap 'exit 74' HUP INT TERM
    /usr/bin/hdiutil attach "$2" -nobrowse -readonly -noautoopen -mountpoint "$MOUNT" -quiet || exit 68
    ATTACHED=1

    # 唯一性按 Bundle ID 判断，同一 ID 下有两个不同版本也不能任选其一。
    APP_SRC=$(find_app "$MOUNT") || exit 65
    version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP_SRC/Contents/Info.plist") || exit 66
    [ "$version" = "$3" ] || exit 66
    /usr/bin/codesign --verify --deep --strict "$APP_SRC" || exit 67
    REQUIREMENT=$(/usr/bin/codesign -d -r- "$APP_SRC" 2>&1 | /usr/bin/sed -n 's/^#* *designated => //p')
    [ -n "$REQUIREMENT" ] || exit 67

    # 复制失败可以重试，签名不符则拒绝使用该包。交接只使用复核过的同卷副本。
    /usr/bin/ditto "$APP_SRC" "$STAGED" || exit 74
    /usr/bin/codesign --verify --deep --strict --test-requirement "=$REQUIREMENT" "$STAGED" || exit 67
    exit 0
    ;;
  apply)
    [ "$#" -eq 7 ] || exit 64
    PID=$2
    TARGET=$3
    VERSION=$4
    STAGE=$5
    REQUIREMENT=$6
    RESULT=$7
    RECORD="$HOME/Library/Application Support/StaticExitManager/standalone/updates/install.json"
    OWNER=$(/usr/bin/id -u)
    case $PID in ''|*[!0-9]*) exit 64 ;; esac
    [ "$PID" -gt 1 ] && [ "$PID" -le 2147483647 ] || exit 64

    # 只接受 Swift 交给本进程的那份记录。不能凭调用方传入的任意路径注册替换或递归清理。
    RECORD_ID=$(/usr/bin/stat -f '%d:%i') || exit 64
    [ -f "$RECORD" ] && [ ! -L "$RECORD" ] && [ "$(/usr/bin/stat -f '%d:%i' "$RECORD")" = "$RECORD_ID" ] || exit 64
    HANDOFF=$(record_field id | /usr/bin/tr 'A-F' 'a-f')
    printf '%s\n' "$HANDOFF" | /usr/bin/grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' || exit 64
    [ "$RESULT" = "${RECORD%/*}/result-$HANDOFF" ] && [ ! -e "$RESULT" ] && [ ! -L "$RESULT" ] || exit 64
    [ "$STAGE" = "${TARGET%/*}/.static-exit-update-$HANDOFF" ] && [ "$0" = "$STAGE/runner.sh" ] || exit 64
    [ "$PID" = "$(record_field pid)" ] && [ "$TARGET" = "$(record_field target)" ] &&
      [ "$VERSION" = "$(record_field targetVersion)" ] && [ -n "$REQUIREMENT" ] &&
      [ "$REQUIREMENT" = "$(record_field requirement)" ] || exit 64

    STAGE_ID=$(record_field stageIdentity) || exit 64
    ORIGINAL_ID=$(record_field originalIdentity) || exit 64
    CANDIDATE_ID=$(record_field candidateIdentity) || exit 64
    STAGED="$STAGE/candidate.app"
    PREVIOUS="$STAGE/previous.app"
    owns_stage && [ "${STAGE_ID%%:*}" = "${ORIGINAL_ID%%:*}" ] && [ "${STAGE_ID%%:*}" = "${CANDIDATE_ID%%:*}" ] || exit 64
    [ ! -e "$PREVIOUS" ] && [ ! -L "$PREVIOUS" ] && /bin/mkdir "$STAGE/applying" || exit 74

    # 确认管道在等待旧 PID 前关闭，旧应用收到 ready 即可退出，不能相互等待。
    PHASE=verify_failed
    WAITED=0
    trap finish_apply EXIT
    trap 'exit 74' HUP INT TERM
    printf 'ready\n'
    exec >/dev/null
    while /bin/kill -0 "$PID" 2>/dev/null; do /bin/sleep 0.3; done
    WAITED=1

    # 等待期间可能发生手动覆盖。先核对应用身份，再验证同一候选的版本和指定签名。
    owns_stage && matches_app "$TARGET" "$ORIGINAL_ID" && matches_app "$STAGED" "$CANDIDATE_ID" || exit 67
    matches_version "$TARGET" "$(record_field originalVersion)" && matches_version "$STAGED" "$VERSION" || exit 67
    /usr/bin/codesign --verify --deep --strict --test-requirement "=$REQUIREMENT" "$STAGED" || exit 67

    PHASE=replace_failed
    [ "$(/usr/bin/stat -f '%d:%i' "$RECORD")" = "$RECORD_ID" ] && owns_stage &&
      matches_app "$TARGET" "$ORIGINAL_ID" && matches_app "$STAGED" "$CANDIDATE_ID" || exit 74
    [ ! -e "$PREVIOUS" ] && [ ! -L "$PREVIOUS" ] && /bin/mv -hn "$TARGET" "$PREVIOUS" || exit 74
    [ ! -e "$TARGET" ] && [ ! -L "$TARGET" ] && /bin/mv -hn "$STAGED" "$TARGET" &&
      matches_app "$TARGET" "$CANDIDATE_ID" || exit 74

    PHASE=replaced
    exit 0
    ;;
  *) exit 64 ;;
esac
