// 预检、交接并核对同卷应用替换。是否停连和退出由调用方决定。
import Darwin
import Foundation

struct PreparedUpdate {
    fileprivate let record: InstallRecord
    fileprivate let lock: FileHandle
    let directory: URL
    let runner: URL
}

struct InstallResult {
    enum Status: String {
        case completed = "replaced"
        case openFailed = "open_failed"
        case verifyFailed = "verify_failed"
        case replaceFailed = "replace_failed"
        case rollbackFailed = "rollback_failed"
        case missingResult, oldVersion, differentBundle
    }

    let status: Status
    let originalVersion: String
    let targetVersion: String
    let actualVersion: String
    let backupURL: URL?
    let consumed: Bool
    let cleanupWarning: String?

    /// 自动打开失败时也已核对当前主程序为这次交接的候选。
    var installed: Bool { status == .completed || status == .openFailed }

    /// 回执与运行包核对后的实际结论，自动打开失败不等同于安装失败。
    var summary: String {
        switch status {
        case .completed, .openFailed: return "已更新至 v\(actualVersion)。"
        case .verifyFailed: return "替换前复核 v\(targetVersion) 的应用或签名失败。"
        case .replaceFailed: return "未能将应用替换为 v\(targetVersion)。"
        case .rollbackFailed: return "安装 v\(targetVersion) 时未能恢复旧版应用。"
        case .missingResult: return "未收到有效的安装回执，无法确认 v\(targetVersion) 是否安装成功。"
        case .oldVersion: return "安装后仍在运行旧版 v\(originalVersion)，未切换至 v\(targetVersion)。"
        case .differentBundle: return "当前应用与本次交接的 v\(targetVersion) 不符。"
        }
    }
}

fileprivate struct InstallRecord: Codable {
    let id: UUID
    let packageID: UUID
    let pid: Int32
    let originalVersion: String
    let targetVersion: String
    let target: String
    let stageIdentity: String
    let originalIdentity: String
    let candidateIdentity: String
    let requirement: String

    var resultURL: URL {
        UpdateStore.directory.appendingPathComponent("result-" + id.uuidString.lowercased())
    }
}

enum UpdateInstallError: LocalizedError {
    case manualInstall(String)
    case redownload(String)
    case retry(String)

    var errorDescription: String? {
        switch self {
        case .manualInstall(let message), .redownload(let message), .retry(let message):
            return message
        }
    }
}

enum UpdateInstaller {
    private static var recordURL: URL {
        UpdateStore.directory.appendingPathComponent("install.json")
    }

    /// 交接记录存在时，其他路径的副本不能接管尚未消费的更新包。
    static var hasHandoff: Bool { FileManager.default.fileExists(atPath: recordURL.path) }

    /// 取得实体文件或私有暂存目录的设备号和 inode，格式与脚本 stat 一致。
    /// - Parameters:
    ///   - url: 待核对的路径。
    ///   - stage: 为真时只接受本用户独占的实体目录。
    /// - Returns: 同卷改名后仍可核对的标识，路径或类型不符时为 nil。
    private static func identity(_ url: URL, stage: Bool = false) -> String? {
        var info = stat()
        guard lstat(url.path, &info) == 0, info.st_mode & S_IFMT == (stage ? S_IFDIR : S_IFREG) else {
            return nil
        }
        if stage && (info.st_uid != getuid() || info.st_mode & 0o777 != 0o700) {
            return nil
        }

        return "\(info.st_dev):\(info.st_ino)"
    }

    /// 核对构建脚本指定的应用主程序，避免复用已缓存的 Bundle 元数据。
    /// - Parameter app: 运行包、候选或回滚副本的目录。
    /// - Returns: 主程序的文件身份，缺失或类型不符时为 nil。
    private static func executableIdentity(_ app: URL) -> String? {
        identity(app.appendingPathComponent("Contents/MacOS/StaticExitManager"))
    }

    /// 检查候选应用主程序是否包含当前进程运行架构，防止跨架构误替换。
    /// - Parameter app: 候选应用包目录。
    /// - Returns: 包含当前运行架构时为 true。
    private static func matchesCurrentArchitecture(_ app: URL) -> Bool {
        #if arch(arm64)
        let expected = NSNumber(value: NSBundleExecutableArchitectureARM64)
        #elseif arch(x86_64)
        let expected = NSNumber(value: NSBundleExecutableArchitectureX86_64)
        #else
        return false
        #endif

        return Bundle(url: app)?.executableArchitectures?.contains(expected) == true
    }

    /// 按发布检查使用的一至四段十进制版本号判断是否可升级。
    /// - Parameters:
    ///   - version: 安装包的目标版本。
    ///   - current: 当前应用的版本。
    /// - Returns: 两个版本均有效且目标版本更高时为真。
    static func isNewer(_ version: String, than current: String) -> Bool {
        let pattern = #"^[0-9]+(?:\.[0-9]+){0,3}\z"#
        guard version.range(of: pattern, options: .regularExpression) != nil,
              current.range(of: pattern, options: .regularExpression) != nil else {
            return false
        }

        return version.compare(current, options: .numeric) == .orderedDescending
    }

    /// 用户确认后复核当前应用与完整包，为后续停连和交接暂存已验签的候选。
    /// - Parameters:
    ///   - package: 已发布的本地更新包。
    ///   - target: 当前正在运行的应用包 URL。
    /// - Returns: 本次暂存目录、脚本及已独占的交接记录，未交接时由调用方撤销。
    /// - Throws: 安装位置不适用、包校验失败或临时资源不可用。
    static func prepare(_ package: UpdatePackage, target: URL) async throws -> PreparedUpdate {
        let files = FileManager.default
        let app = target.resolvingSymlinksInPath().standardizedFileURL
        let parent = app.deletingLastPathComponent()
        let current = UpdateSource.currentVersion

        // 禁止另一个路径的副本或已在磁盘上换过版本的应用接收此次更新。
        guard target.isFileURL, app.pathExtension.lowercased() == "app",
              app.path == Bundle.main.bundleURL.resolvingSymlinksInPath().standardizedFileURL.path,
              Bundle.main.bundleIdentifier == "local.staticexit.standalone", !isRunningReplacedAppBundle(),
              let originalIdentity = executableIdentity(app) else {
            throw UpdateInstallError.manualInstall("当前应用位置或文件已改变，请重新打开应用或从发布页手动安装。")
        }
        // 另一位置的应用可能仍在替换，不能先停连接再发现交接记录已被占用。
        guard !hasHandoff else {
            throw UpdateInstallError.retry("上一次更新尚未核对，请先打开原位置的应用。")
        }
        guard isNewer(package.version, than: current) else {
            throw UpdateInstallError.redownload("更新包版本无效或已过期，请重新检查更新。")
        }
        guard files.isWritableFile(atPath: parent.path), files.isWritableFile(atPath: app.path) else {
            throw UpdateInstallError.manualInstall("当前位置不可写，请从发布页下载并手动安装到可写目录。")
        }
        guard let script = Bundle.main.resourceURL?.appendingPathComponent("update.sh"),
              (try? script.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true,
              files.isReadableFile(atPath: script.path) else {
            throw UpdateInstallError.manualInstall("应用缺少可用的更新脚本，请从发布页手动安装。")
        }

        // 用户可能在就绪后删除或更改了安装包，校验失败时不挂载镜像。
        do {
            try await UpdateStore.verify(package)
        } catch {
            throw UpdateInstallError.redownload(error.localizedDescription)
        }

        let id = UUID()
        let directory = parent.appendingPathComponent(".static-exit-update-" + id.uuidString.lowercased(), isDirectory: true)
        let runner = directory.appendingPathComponent("runner.sh")
        do {
            // 在应用旁创建私有目录，后续替换和回滚都能在同一卷内改名。
            try files.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        } catch {
            throw UpdateInstallError.retry("无法创建更新目录，请检查磁盘空间和写入权限后重试安装。")
        }
        guard let stageIdentity = identity(directory, stage: true) else {
            throw UpdateInstallError.retry("无法确认更新目录的所有权，请检查目录权限。")
        }

        do {
            try files.copyItem(at: script, to: runner)
            // 挂载、复制和等待脚本退出可能耗时，放到后台队列执行。
            let requirement: String = try await withCheckedThrowingContinuation { continuation in
                DispatchQueue.global(qos: .userInitiated).async {
                    continuation.resume(with: Result { try runPrepare(package, runner: runner) })
                }
            }
            let candidateURL = directory.appendingPathComponent("candidate.app")
            guard let candidateIdentity = executableIdentity(candidateURL) else {
                throw UpdateInstallError.redownload("无法确认新版应用的主程序，请重新下载。")
            }

            // 使用 Foundation 原生读取候选包架构，避免调用命令行工具触发系统弹窗。
            guard matchesCurrentArchitecture(candidateURL) else {
                throw UpdateInstallError.redownload("更新包与当前电脑架构不匹配，请重新下载。")
            }

            // 先独占交接记录再请求停连，其他副本在停连和脚本接手之间也不能重启连接。
            let record = InstallRecord(id: id, packageID: package.id, pid: ProcessInfo.processInfo.processIdentifier,
                                       originalVersion: current, targetVersion: package.version, target: app.path,
                                       stageIdentity: stageIdentity, originalIdentity: originalIdentity,
                                       candidateIdentity: candidateIdentity, requirement: requirement)
            return PreparedUpdate(record: record, lock: try reserve(record), directory: directory, runner: runner)
        } catch {
            // 创建目录成功后才取得清理权，预检中断也只撤销本次暂存。
            try removeStage(directory, matching: stageIdentity)
            throw error as? UpdateInstallError ?? .retry("无法运行更新脚本，请检查应用和目录权限后重试安装。")
        }
    }

    /// 运行普通用户脚本的预检模式，按退出码区分包错误和临时故障。
    /// - Parameters:
    ///   - package: 已校验的 DMG 对应的版本和任务标识。
    ///   - runner: 复制到本次暂存目录的脚本。
    /// - Returns: 候选应用的指定签名要求。
    /// - Throws: 脚本无法启动、挂载或复制失败、候选身份或签名错误。
    private static func runPrepare(_ package: UpdatePackage, runner: URL) throws -> String {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [runner.path, "prepare", UpdateStore.dmgURL(package.id).path, package.version,
                             runner.deletingLastPathComponent().path]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice

        // 标准输出只接收预检完成后的签名要求，界面不展示子进程的原始错误。
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationReason == .exit else {
            throw UpdateInstallError.retry("更新预检中断，请重试安装。")
        }

        switch process.terminationStatus {
        case 0:
            let requirement = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !requirement.isEmpty else {
                throw UpdateInstallError.redownload("无法确认更新包的签名要求，请重新下载。")
            }

            return requirement
        case 65:
            throw UpdateInstallError.redownload("更新包内没有唯一匹配的应用，请重新下载。")
        case 66:
            throw UpdateInstallError.redownload("更新包内的应用版本与目标不符，请重新下载。")
        case 67:
            throw UpdateInstallError.redownload("更新包的应用签名校验失败，请重新下载。")
        case 68:
            throw UpdateInstallError.retry("无法挂载更新镜像，请重试安装或从发布页手动安装。")
        case 75:
            throw UpdateInstallError.retry("无法释放更新镜像，请检查磁盘使用情况后重试安装。")
        default:
            throw UpdateInstallError.retry("无法暂存新版应用，请检查磁盘空间和写入权限后重试安装。")
        }
    }

    /// 停连前原子发布已加独占锁的完整记录。
    /// - Parameter record: 交接双方共同核对的版本、路径与文件身份。
    /// - Returns: 持锁句柄，交接成功后由脚本继续持有。
    /// - Throws: 记录已占用、创建或写入失败。
    private static func reserve(_ record: InstallRecord) throws -> FileHandle {
        let temporary = UpdateStore.directory.appendingPathComponent(".install-" + record.id.uuidString)
        let descriptor = open(temporary.path, O_RDWR | O_CREAT | O_EXCL | O_EXLOCK | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else {
            throw UpdateInstallError.retry("无法创建安装交接记录，请检查更新目录权限。")
        }

        // 同目录硬链接只在写完后发布，不能覆盖另一份管理器的交接记录。
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { unlink(temporary.path) }
        try file.write(contentsOf: JSONEncoder().encode(record))
        try file.synchronize()
        guard link(temporary.path, recordURL.path) == 0 else {
            throw UpdateInstallError.retry("无法保存交接记录，请确认没有其他更新正在安装，并检查目录权限。")
        }

        return file
    }

    /// 核对交接路径是否仍然指向本次独占的文件。
    /// - Parameter file: 预检时取得的持锁句柄。
    /// - Returns: 当前设备号和 inode 均与句柄一致时为真。
    private static func ownsRecord(_ file: FileHandle) -> Bool {
        var info = stat()
        return fstat(file.fileDescriptor, &info) == 0 && identity(recordURL) == "\(info.st_dev):\(info.st_ino)"
    }

    /// 确认停连后让脚本继承交接锁，收到确认即返回，不等待旧进程退出。
    /// - Parameter prepared: 已验签且尚未交接的本次预检结果。
    /// - Throws: 交接对象改变、脚本启动失败或未确认接收，调用方仍需撤销预检。
    static func handoff(_ prepared: PreparedUpdate) throws {
        let record = prepared.record
        // 停连期间可能发生手动覆盖，不能让替换脚本接管一个已经变化的应用或脚本。
        guard ownsRecord(prepared.lock), !isRunningReplacedAppBundle(),
              executableIdentity(URL(fileURLWithPath: record.target)) == record.originalIdentity,
              identity(prepared.directory, stage: true) == record.stageIdentity,
              executableIdentity(prepared.directory.appendingPathComponent("candidate.app")) == record.candidateIdentity,
              let script = Bundle.main.resourceURL?.appendingPathComponent("update.sh"),
              identity(prepared.runner) != nil,
              FileManager.default.contentsEqual(atPath: prepared.runner.path, andPath: script.path) else {
            throw UpdateInstallError.retry("预检后的应用、更新脚本或交接记录已改变，请重新打开应用后重试。")
        }

        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [prepared.runner.path, "apply", String(record.pid), record.target, record.targetVersion,
                             prepared.directory.path, record.requirement, record.resultURL.path]
        process.standardInput = prepared.lock
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice

        // /bin/sh 能启动不代表 runner 已接收参数。脚本在等待旧 PID 之前关闭确认管道。
        do {
            try process.run()
        } catch {
            throw UpdateInstallError.retry("无法启动更新脚本，请检查应用和目录权限后重试安装。")
        }
        guard output.fileHandleForReading.readDataToEndOfFile() == Data("ready\n".utf8) else {
            throw UpdateInstallError.retry("更新脚本未能接收本次安装，请重试安装。")
        }

        // runner 的标准输入已指向同一份持锁文件，直到替换或回滚结束才释放。
        try? prepared.lock.close()
    }

    /// 首次打开应用时核对当前路径的交接，只消费一次。
    /// - Parameters:
    ///   - bundle: 本次运行的应用包 URL。
    ///   - version: 本次运行的实际版本。
    /// - Returns: 安装结果、交接记录是否已消费及清理告警。无记录、仍在交接或来自其他路径时返回 nil。
    /// - Throws: 交接记录无法读取或解码。
    static func consumeResult(bundle: URL, version: String) throws -> InstallResult? {
        let descriptor = open(recordURL.path, O_RDONLY | O_NOFOLLOW | O_EXLOCK | O_NONBLOCK | O_CLOEXEC)
        if descriptor < 0 {
            if errno == ENOENT || errno == EWOULDBLOCK {
                return nil
            }

            throw UpdateInstallError.retry("无法读取安装交接记录，请检查更新目录权限。")
        }

        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? file.close() }
        let app = bundle.resolvingSymlinksInPath().standardizedFileURL
        guard let data = try file.readToEnd(), let record = try? JSONDecoder().decode(InstallRecord.self, from: data) else {
            throw UpdateInstallError.manualInstall("安装交接记录损坏，请核对当前版本并从发布页手动安装。")
        }
        guard bundle.isFileURL, record.target == app.path else {
            return nil
        }

        // 回执同时核对文件名和内容中的交接 ID。缺失、未知阶段或串用旧回执都不能认定成功。
        let values = (try? String(contentsOf: record.resultURL, encoding: .utf8))?.split(whereSeparator: \.isWhitespace)
        var status = InstallResult.Status.missingResult
        if let values, values.count == 2, UUID(uuidString: String(values[0])) == record.id,
           let reported = InstallResult.Status(rawValue: String(values[1])) {
            status = reported
        }

        // 自动打开失败时，手动打开的也必须确实是那份候选，才可按已安装清理包。
        var installed = false
        if status == .completed || status == .openFailed {
            if version == record.originalVersion {
                status = .oldVersion
            } else if version != record.targetVersion || executableIdentity(app) != record.candidateIdentity {
                status = .differentBundle
            } else {
                installed = true
            }
        }

        let directory = app.deletingLastPathComponent().appendingPathComponent(".static-exit-update-" + record.id.uuidString.lowercased())
        let backup = directory.appendingPathComponent("previous.app")
        let ownsStage = identity(directory, stage: true) == record.stageIdentity
        let hasBackup = ownsStage && executableIdentity(backup) == record.originalIdentity
        let cleanup = clearHandoff(record, installed: installed)
        var warning = cleanup.warning

        // 替换已成功时，旧包可能只删除了一部分。仅提示本次目录的实际残留，不递归清除。
        if installed && ownsStage {
            let remaining = hasBackup ? "旧版副本未能清理，位于 \(backup.path)。" : "更新暂存目录未能清理，位于 \(directory.path)。"
            warning = (warning ?? "") + remaining
        }

        return InstallResult(status: status, originalVersion: record.originalVersion, targetVersion: record.targetVersion,
                             actualVersion: version, backupURL: hasBackup ? backup : nil,
                             consumed: cleanup.consumed, cleanupWarning: warning)
    }

    /// 持锁消费本次交接，文件清理失败只追加告警，不改变已核实的安装结果。
    /// - Parameters:
    ///   - record: 与运行路径匹配的交接记录。
    ///   - installed: 实际版本与主程序身份是否均已核对为本次替换的候选。
    /// - Returns: 交接记录是否已移除，以及未清理文件的提示。
    private static func clearHandoff(_ record: InstallRecord, installed: Bool) -> (consumed: Bool, warning: String?) {
        // 交接记录仍在时保留原始回执，恢复权限后才能再次核对真实阶段。
        guard unlink(recordURL.path) == 0 || errno == ENOENT else {
            return (false, "安装交接记录未能清除。请解除文件锁定或恢复更新目录的写入权限，再重新打开应用核对。")
        }

        // 后续清理彼此独立，单个文件被锁定不能阻塞新交接或跳过另一项清理。
        var remaining: [String] = []
        if unlink(record.resultURL.path) != 0 && errno != ENOENT {
            remaining.append("安装回执")
        }
        if installed, (try? UpdateStore.discard(record.packageID)) == nil {
            remaining.append("更新包")
        }

        guard !remaining.isEmpty else {
            return (true, nil)
        }

        return (true, "\(remaining.joined(separator: "和"))未能清理，请检查文件锁定状态和更新目录的写入权限。")
    }

    /// 撤销未交接的独占记录和候选，保留已校验的 DMG 供重试。
    /// - Parameter prepared: 预检通过但尚未交给替换脚本的更新。
    /// - Throws: 交接记录或暂存目录无法删除。
    static func discard(_ prepared: PreparedUpdate) throws {
        var warnings: [String] = []
        // 记录即使无法移除也要释放交接锁，其他副本仍能管理网络。
        if ownsRecord(prepared.lock), unlink(recordURL.path) != 0, errno != ENOENT {
            warnings.append("未能撤销安装交接记录，请恢复更新目录的写入权限后重新打开应用。")
        }
        try? prepared.lock.close()

        do {
            try removeStage(prepared.directory, matching: prepared.record.stageIdentity)
        } catch {
            warnings.append(error.localizedDescription)
        }

        if !warnings.isEmpty {
            throw UpdateInstallError.retry(warnings.joined())
        }
    }

    /// 只删除准备阶段创建的脚本和候选，未清空的目录留给用户核查。
    /// - Parameters:
    ///   - directory: 本次预检的暂存目录。
    ///   - expected: 创建目录时取得的设备号与 inode。
    /// - Throws: 清理失败时提示检查写入权限。
    private static func removeStage(_ directory: URL, matching expected: String) throws {
        let files = FileManager.default
        guard files.fileExists(atPath: directory.path) else {
            return
        }

        guard identity(directory, stage: true) == expected,
              !files.fileExists(atPath: directory.appendingPathComponent("applying").path) else {
            throw UpdateInstallError.retry("更新目录已移交或改变，未执行清理。")
        }

        let candidate = directory.appendingPathComponent("candidate.app")
        let runner = directory.appendingPathComponent("runner.sh")
        let cleanupError = UpdateInstallError.retry("无法清理更新暂存目录，请检查写入权限后重试安装。")
        if files.fileExists(atPath: candidate.path), (try? files.removeItem(at: candidate)) == nil {
            throw cleanupError
        }

        guard unlink(runner.path) == 0 || errno == ENOENT, rmdir(directory.path) == 0 else {
            throw cleanupError
        }
    }
}
