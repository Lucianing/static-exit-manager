import Foundation
import AppKit
import Security
import Darwin

private struct ExecutableFileIdentity: Equatable {
    let device: dev_t
    let inode: ino_t
}

/// 读取指定路径的设备号与 inode，用于判断磁盘上的应用二进制是否被原地替换或移除。
/// - Parameter path: 待检查的可执行文件绝对路径。
/// - Returns: 文件存在时返回其设备号与 inode，否则返回 nil。
private func executableFileIdentity(at path: String) -> ExecutableFileIdentity? {
    var info = stat()
    guard stat(path, &info) == 0 else {
        return nil
    }

    return ExecutableFileIdentity(device: info.st_dev, inode: info.st_ino)
}

private let launchExecutableIdentity = Bundle.main.executablePath.flatMap(executableFileIdentity)

/// 检查当前应用包在磁盘上的可执行文件是否已被原地替换或移除。
/// - Returns: 启动后磁盘文件身份与启动时不一致，或目标可执行文件已不存在时为 true。
func isRunningReplacedAppBundle() -> Bool {
    guard let initial = launchExecutableIdentity,
          let path = Bundle.main.executablePath else {
        return false
    }

    return executableFileIdentity(at: path) != initial
}

/// 在当前进程退出后重新打开磁盘上的应用包，不停止后台网络服务与当前连接。
/// - Returns: 重启守护子进程成功启动时为 true；磁盘上应用包不存在或启动失败时为 false。
func scheduleAppRelaunch() -> Bool {
    let bundlePath = Bundle.main.bundlePath
    guard FileManager.default.fileExists(atPath: bundlePath) else {
        return false
    }

    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/sh")
    // 等旧进程完全退出后再执行 open，避免 macOS 复用尚未退出的旧实例。
    task.arguments = [
        "-c",
        "pid=\"$1\"; app=\"$2\"; i=0; while /bin/kill -0 \"$pid\" 2>/dev/null && [ \"$i\" -lt 100 ]; do /bin/sleep 0.1; i=$((i + 1)); done; exec /usr/bin/open \"$app\"",
        "_",
        String(ProcessInfo.processInfo.processIdentifier),
        bundlePath
    ]
    task.standardInput = FileHandle.nullDevice
    task.standardOutput = FileHandle.nullDevice
    task.standardError = FileHandle.nullDevice

    do {
        try task.run()
        return true
    } catch {
        return false
    }
}

private func installedPolicy() -> [String: Any]? {
    let url = URL(fileURLWithPath: networkServiceRoot).appendingPathComponent("policy.json")
    for path in ["/Library", "/Library/Application Support", networkServiceRoot, url.path] {
        var st = stat()
        guard lstat(path, &st) == 0, st.st_uid == 0, st.st_mode & 0o022 == 0,
              st.st_mode & S_IFMT == (path == url.path ? S_IFREG : S_IFDIR) else { return nil }
    }
    guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
          (attrs[.ownerAccountID] as? NSNumber)?.intValue == 0,
          ((attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0) & 0o022 == 0,
          let data = try? Data(contentsOf: url),
          let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    return value
}

func serviceRegistrationStatus() -> String {
    guard let policy = installedPolicy(), let requirement = policy["client_requirement"] as? String else { return "notRegistered" }
    var rule: SecRequirement?
    var code: SecCode?
    guard SecRequirementCreateWithString(requirement as CFString, [], &rule) == errSecSuccess,
          SecCodeCopySelf([], &code) == errSecSuccess, let code,
          SecCodeCheckValidity(code, [], rule) == errSecSuccess else { return "notRegistered" }
    return "enabled"
}

/// 检查系统中是否已存在特权网络服务的策略或程序文件，用于区分旧版服务不匹配与首次未安装。
/// - Returns: 任一服务安装产物存在时为 true。
func hasInstalledServiceArtifacts() -> Bool {
    FileManager.default.fileExists(atPath: networkServiceRoot + "/policy.json")
        || FileManager.default.fileExists(atPath: "/Library/PrivilegedHelperTools/" + networkServiceName)
}

/// 返回当前用户的独立版数据目录路径，供清理旧运行态与写入后台取消标记共用。
/// - Returns: `~/Library/Application Support/StaticExitManager/standalone` 的目录 URL。
func userStandaloneDataURL() -> URL {
    FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/StaticExitManager/standalone", isDirectory: true)
}

/// 在特权服务安装成功后清理旧运行态、校验缓存及旧版命名的安装包，保留用户配置与备份。
private func cleanStaleUserRuntimeState() {
    let manager = FileManager.default
    let standaloneDir = userStandaloneDataURL()
    guard manager.fileExists(atPath: standaloneDir.path) else {
        return
    }

    // 仅删除重装服务后必然失效的运行态与缓存文件，不动业务配置、备份目录及 flock 锁文件。
    let fixedFiles = [
        "pending.json",
        "active.json",
        "config-validation-cache.json",
        "update-check.json"
    ]
    for name in fixedFiles {
        try? manager.removeItem(at: standaloneDir.appendingPathComponent(name))
    }

    if let entries = try? manager.contentsOfDirectory(at: standaloneDir, includingPropertiesForKeys: nil) {
        for entry in entries where entry.pathExtension == "cancel" {
            try? manager.removeItem(at: entry)
        }
    }

    // 新版只由管理器按重装前确认过的任务 ID 清理。此处兼容旧版固定文件名，保留回执和无关 DMG。
    if let updates = try? manager.contentsOfDirectory(at: UpdateStore.directory, includingPropertiesForKeys: nil) {
        let legacyName = #"^StaticExitManager-[0-9]+(?:\.[0-9]+){0,3}-(?:arm64|x86_64)\.dmg\z"#
        for item in updates where item.lastPathComponent.range(of: legacyName, options: .regularExpression) != nil {
            unlink(item.path)
        }
    }
}

/// 解析 `install.sh` 经 `stdout` 输出的旧应用副本清理摘要。
/// - Parameter output: `osascript` 标准输出文本（兼容 AppleScript 的 `\r` 与 `\n` 换行）。
/// - Returns: 成功移除的旧副本数量以及未能移除的旧副本路径列表。
private func parseInstallSummary(_ output: String) -> (removedApps: Int, failedApps: [String]) {
    var removedApps = 0
    var failedApps: [String] = []

    for rawLine in output.components(separatedBy: .newlines) {
        let line = rawLine.trimmingCharacters(in: .whitespaces)
        if line.hasPrefix("removed_apps=") {
            removedApps = Int(line.dropFirst("removed_apps=".count)) ?? 0
            continue
        }

        if line.hasPrefix("failed_app=") {
            let path = String(line.dropFirst("failed_app=".count))
            if !path.isEmpty {
                failedApps.append(path)
            }
        }
    }

    return (removedApps, failedApps)
}

/// 校验路径是否为真实目录或普通文件（拒绝符号链接）。
/// - Parameters:
///   - path: 待检查的文件系统路径。
///   - directory: 为 true 时要求目录，为 false 时要求普通文件。
/// - Returns: 路径存在、非符号链接且类型匹配时为 true。
private func isRealPath(_ path: String, directory: Bool) -> Bool {
    var info = stat()
    guard lstat(path, &info) == 0 else {
        return false
    }

    return (info.st_mode & S_IFMT) == (directory ? S_IFDIR : S_IFREG)
}

/// 列出属于当前用户且命令路径位于指定旧应用 `Contents/` 目录下的进程 PID。
/// - Parameter contentsPrefix: 旧应用 `Contents/` 目录绝对路径前缀。
/// - Returns: 匹配到的非当前进程 PID 列表。
private func listUserBundlePIDs(contentsPrefix: String) -> [pid_t] {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/ps")
    task.arguments = ["-axww", "-o", "pid=,uid=,command="]
    // 强制 UTF-8 locale，避免 C locale 下 ps 将中文应用路径转义为 M-... 导致漏匹配。
    task.environment = ["LC_ALL": "en_US.UTF-8"]

    let output = Pipe()
    task.standardOutput = output
    task.standardError = FileHandle.nullDevice
    guard (try? task.run()) != nil else {
        return []
    }

    let data = output.fileHandleForReading.readDataToEndOfFile()
    task.waitUntilExit()
    guard task.terminationStatus == 0,
          let text = String(data: data, encoding: .utf8) else {
        return []
    }

    let currentUID = getuid()
    let currentPID = getpid()
    var result: [pid_t] = []

    for rawLine in text.split(whereSeparator: \.isNewline) {
        let trimmed = rawLine.drop(while: { $0 == " " || $0 == "\t" })
        let pidPart = trimmed.prefix(while: { $0 >= "0" && $0 <= "9" })
        guard let pid = pid_t(pidPart), pid != currentPID else {
            continue
        }

        let afterPID = trimmed.dropFirst(pidPart.count).drop(while: { $0 == " " || $0 == "\t" })
        let uidPart = afterPID.prefix(while: { $0 >= "0" && $0 <= "9" })
        guard let uid = uid_t(uidPart), uid == currentUID else {
            continue
        }

        let command = afterPID.dropFirst(uidPart.count).drop(while: { $0 == " " || $0 == "\t" })
        if command.hasPrefix(contentsPrefix) {
            result.append(pid)
        }
    }

    return result
}

/// 以当前用户身份停止位于旧应用 `Contents/` 目录下的残留进程：先 `SIGTERM` 等 3 秒，再 `SIGKILL` 复核 2 秒。
/// - Parameter contentsPrefix: 旧应用 `Contents/` 目录绝对路径前缀。
private func stopUserBundleProcesses(contentsPrefix: String) {
    var pids = listUserBundlePIDs(contentsPrefix: contentsPrefix)
    guard !pids.isEmpty else {
        return
    }

    for pid in pids {
        kill(pid, SIGTERM)
    }

    for _ in 0..<12 {
        pids = listUserBundlePIDs(contentsPrefix: contentsPrefix)
        if pids.isEmpty {
            return
        }
        Thread.sleep(forTimeInterval: 0.25)
    }

    for pid in pids {
        kill(pid, SIGKILL)
    }

    for _ in 0..<8 {
        if listUserBundlePIDs(contentsPrefix: contentsPrefix).isEmpty {
            return
        }
        Thread.sleep(forTimeInterval: 0.25)
    }
}

/// 以当前用户身份清理 `~/Applications` 中同 Bundle ID 的冲突旧应用副本，避免 root 跟随用户目录软链删除。
/// - Returns: 本次成功移除的旧副本数量与删除失败的路径列表。
private func cleanConflictingUserApps() -> (removedApps: Int, failedApps: [String]) {
    let manager = FileManager.default
    let currentAppReal = Bundle.main.bundleURL.resolvingSymlinksInPath().path
    let currentAppDir = URL(fileURLWithPath: currentAppReal).deletingLastPathComponent().path
    let sysApps = URL(fileURLWithPath: "/Applications").resolvingSymlinksInPath().path
    let userAppsPath = manager.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path

    guard isRealPath(userAppsPath, directory: true) else {
        return (0, [])
    }

    let userAppsReal = URL(fileURLWithPath: userAppsPath).resolvingSymlinksInPath().path
    // 仅当当前包位于标准应用程序目录时才清理冲突副本，与 install.sh 保持同一边界。
    guard currentAppDir == sysApps || currentAppDir == userAppsReal else {
        return (0, [])
    }

    guard let entries = try? manager.contentsOfDirectory(atPath: userAppsReal) else {
        return (0, [])
    }

    var removedApps = 0
    var failedApps: [String] = []

    for name in entries where name.hasSuffix(".app") {
        let candPath = (userAppsReal as NSString).appendingPathComponent(name)
        guard isRealPath(candPath, directory: true) else {
            continue
        }

        let candReal = URL(fileURLWithPath: candPath).resolvingSymlinksInPath().path
        if candReal == currentAppReal
            || URL(fileURLWithPath: candReal).deletingLastPathComponent().path != userAppsReal {
            continue
        }

        let plistPath = (candReal as NSString).appendingPathComponent("Contents/Info.plist")
        guard isRealPath(plistPath, directory: false),
              let plist = NSDictionary(contentsOfFile: plistPath),
              plist["CFBundleIdentifier"] as? String == "local.staticexit.standalone" else {
            continue
        }

        stopUserBundleProcesses(contentsPrefix: candReal + "/Contents/")
        do {
            try manager.removeItem(atPath: candReal)
            if !manager.fileExists(atPath: candReal) {
                removedApps += 1
            } else {
                failedApps.append(candReal)
            }
        } catch {
            failedApps.append(candReal)
        }
    }

    return (removedApps, failedApps)
}

/// 经 macOS 管理员授权运行应用内的安装脚本：停止旧服务、清理服务运行态与 `/Applications` 冲突旧副本，
/// 再按当前应用签名写入服务策略，并在成功后以当前用户身份清理用户态旧运行文件与 `~/Applications` 旧副本。
/// - Returns: 包含 `ok` 及 `message` 或 `error` 的结果字典。
func registerNetworkService() -> [String: Any] {
    guard let script = Bundle.main.resourceURL?.appendingPathComponent("service/install.sh"),
          FileManager.default.fileExists(atPath: script.path) else {
        return ["ok": false, "error": "应用内缺少网络服务安装脚本，请重新安装完整应用。"]
    }

    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
    // 路径和 uid 以参数传入，经 quoted form 转义，避免拼接进 AppleScript 源码。
    task.arguments = ["-e", "on run argv",
                      "-e", "do shell script \"/bin/sh \" & quoted form of item 1 of argv & \" \" & quoted form of item 2 of argv & \" \" & item 3 of argv with prompt \"静态出口管理器需要安装网络服务。\" with administrator privileges",
                      "-e", "end run", script.path, Bundle.main.bundlePath, String(getuid())]

    let output = Pipe()
    let errors = Pipe()
    task.standardOutput = output
    task.standardError = errors

    do {
        try task.run()
    } catch {
        return ["ok": false, "error": "无法请求管理员授权。"]
    }

    // 并行读取 stdout 与 stderr，避免任一管道写满阻塞子进程退出。
    let readers = DispatchGroup()
    var stdoutData = Data()
    var stderrData = Data()
    readers.enter()
    DispatchQueue.global(qos: .utility).async {
        stdoutData = output.fileHandleForReading.readDataToEndOfFile()
        readers.leave()
    }
    readers.enter()
    DispatchQueue.global(qos: .utility).async {
        stderrData = errors.fileHandleForReading.readDataToEndOfFile()
        readers.leave()
    }

    task.waitUntilExit()
    readers.wait()

    let stdoutText = String(data: stdoutData, encoding: .utf8) ?? ""
    let detail = String(data: stderrData, encoding: .utf8) ?? ""

    if task.terminationStatus == 0 {
        cleanStaleUserRuntimeState()

        let rootSummary = parseInstallSummary(stdoutText)
        let userSummary = cleanConflictingUserApps()
        let removedApps = rootSummary.removedApps + userSummary.removedApps
        let failedApps = rootSummary.failedApps + userSummary.failedApps

        if !failedApps.isEmpty {
            let paths = failedApps.joined(separator: "、")
            return ["ok": true, "message": "网络服务已安装，旧运行态已清理；但未能移除旧应用副本：\(paths)，请手动删除以免签名冲突。"]
        }

        if removedApps > 0 {
            return ["ok": true, "message": "网络服务已安装，旧服务与运行态已清理，并移除 \(removedApps) 个旧版应用副本。"]
        }

        return ["ok": true, "message": "网络服务已安装，旧服务与运行态已清理。"]
    }

    if detail.contains("-128") {
        return ["ok": false, "error": "已取消安装网络服务。"]
    }

    if detail.contains("(66)") || detail.contains("old service") {
        return ["ok": false, "error": "旧版本网络服务未能及时停止，请确认没有其他程序占用后重试。"]
    }

    return ["ok": false, "error": "网络服务安装失败，请重试。"]
}

func serviceRequest(_ request: [String: Any]) -> [String: Any] {
    let registration = serviceRegistrationStatus()
    guard registration == "enabled", let policy = installedPolicy(), let helperRequirement = policy["helper_requirement"] as? String else {
        if request["op"] as? String == "status" {
            let exists = hasInstalledServiceArtifacts()
            return ["ok": true, "running": false, "tun": false, "state_known": !exists, "service_status": registration, "mixed_port": 17896,
                    "service_error": exists ? "已安装的服务与本应用版本不匹配，当前运行状态未知；请安装配套网络服务。" : ""]
        }
        return ["ok": false, "error": "请先安装本版本的网络服务，再启动连接。"]
    }
    let connection = NSXPCConnection(machServiceName: networkServiceName, options: .privileged)
    connection.remoteObjectInterface = NSXPCInterface(with: StaticExitNetworkProtocol.self)
    connection.setCodeSigningRequirement(helperRequirement)
    let signal = DispatchSemaphore(value: 0)
    let lock = NSLock()
    var result: [String: Any]?
    func finish(_ value: [String: Any]) {
        lock.lock(); defer { lock.unlock() }
        if result == nil { result = value; signal.signal() }
    }
    connection.invalidationHandler = { finish(["ok": false, "error": "网络服务连接已中断，请确认安装完成后重试。"] ) }
    connection.resume()
    guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in
        finish(["ok": false, "error": "无法连接网络服务，请重新安装本版本网络服务后重试。"])
    }) as? StaticExitNetworkProtocol else {
        connection.invalidate(); return ["ok": false, "error": "网络服务接口不可用。"]
    }
    proxy.request(jsonData(request)) { data in
        let value = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        finish(value ?? ["ok": false, "error": "网络服务返回格式异常。"])
    }
    if signal.wait(timeout: .now() + 70) == .timedOut { finish(["ok": false, "error": "网络服务响应超时，请刷新确认当前连接状态。"] ) }
    lock.lock(); let answer = result ?? ["ok": false, "error": "网络服务未响应。"] ; lock.unlock()
    connection.invalidate()
    return answer
}
