// 应用更新的下载、进度事件和本地安装包校验。由调用方决定何时发布或安装，不操作网络服务。
import Combine
import CryptoKit
import Darwin
import Foundation

struct UpdatePackage: Codable, Identifiable {
    let id: UUID
    let version: String
    let sha256: String
    let size: Int64?
}

struct UpdateEvent: Decodable {
    enum Kind: String, Decodable {
        case progress, verifying, result
    }

    let kind: Kind
    let task_id: String
    let received: Int64?
    let total: Int64?
    fileprivate let ok: Bool?
    fileprivate let code: String?
    fileprivate let error: String?
}

struct UpdateTransferError: LocalizedError {
    let code: String
    let message: String
    var errorDescription: String? { message }

    fileprivate static let invalidResponse = UpdateTransferError(code: "network", message: "更新下载响应异常，请重新下载。")
    fileprivate static let invalidLength = UpdateTransferError(code: "length", message: "更新文件长度与预期不符，请重新下载。")
}

/// 详情与工具栏共用本次任务的计量，逐块更新不触发主窗口重绘。
@MainActor final class UpdateProgress: ObservableObject {
    @Published private(set) var received: Int64 = 0
    @Published private(set) var waiting = false
    private(set) var total: Int64?
    private(set) var speed: Double?
    private var samples: [(time: TimeInterval, bytes: Int64)] = []
    private var stallTask: Task<Void, Never>?

    var fraction: Double? { total.map { min(1, Double(received) / Double($0)) } }
    var percent: Int? { total.map { min(99, Int(received * 100 / $0)) } }
    var remaining: Int? {
        guard let total, let speed, total > received else {
            return nil
        }

        return Int(ceil(Double(total - received) / speed))
    }

    /// 新下载从零计数，校验和离线恢复直接使用文件的最终字节数。
    /// - Parameters:
    ///   - total: 发布资产或最终响应的可信大小，未知时为空。
    ///   - received: 已写入的字节数。
    func reset(total: Int64?, received: Int64 = 0) {
        stopSampling()
        self.total = total
        self.received = received
    }

    /// 根据实际写入量和单调时间估算最近约三秒的平均速度。
    /// - Parameters:
    ///   - bytes: 本次响应累计写入临时包的字节数。
    ///   - total: 可信总量，未知时为空。
    func receive(_ bytes: Int64, total: Int64?) {
        guard bytes > received else {
            return
        }

        // 主线程忙时停滞计时器也会延迟，恢复后的首个样本不能沿用旧速度。
        let now = ProcessInfo.processInfo.systemUptime
        if let last = samples.last, now - last.time >= 5 {
            samples.removeAll(keepingCapacity: true)
            speed = nil
        }

        // 后端每秒最多报告约四次，保留窗口左边界的一个样本用于计算差值。
        samples.append((now, bytes))
        while samples.count > 1 && samples[1].time <= now - 3 {
            samples.removeFirst()
        }
        if let first = samples.first, now > first.time {
            speed = Double(bytes - first.bytes) / (now - first.time)
        }

        self.total = total
        received = bytes
        if waiting {
            waiting = false
        }

        // 同一下载只挂一个停滞检查，唤醒后按最新样本顺延，不轮询磁盘或服务。
        guard stallTask == nil else {
            return
        }
        stallTask = Task { [weak self] in
            while !Task.isCancelled, let last = self?.samples.last {
                let delay = 5 - (ProcessInfo.processInfo.systemUptime - last.time)
                if delay <= 0 {
                    self?.speed = nil
                    self?.waiting = true
                    self?.stallTask = nil
                    return
                }

                try? await Task.sleep(for: .seconds(delay))
            }
        }
    }

    /// 离开下载阶段后停止计时，保留最后一次写入量供失败详情显示。
    func stopSampling() {
        stallTask?.cancel()
        stallTask = nil
        samples.removeAll()
        speed = nil
        waiting = false
    }
}

enum UpdateTransfer {
    /// 运行一次独立下载，在主线程按顺序报告进度和校验阶段。
    /// - Parameters:
    ///   - info: 同一发布的版本、安装包地址、大小和摘要。
    ///   - id: 此次下载独占的任务标识。
    ///   - onEvent: 消费进度或校验事件的主线程回调。
    /// - Returns: 已通过后端校验、尚未发布的临时包信息。
    /// - Throws: 任务被取消、下载或清理失败、进程异常或协议无效。
    static func run(_ info: UpdateInfo, id: UUID,
                    onEvent: @escaping @MainActor (UpdateEvent) -> Void) async throws -> UpdatePackage {
        let box = CancellableProcessBox()
        do {
            let package = try await withTaskCancellationHandler {
                // 管道读取和等待进程退出都可能阻塞，交给后台队列，取消不依赖下一次读取。
                try await withCheckedThrowingContinuation { continuation in
                    DispatchQueue.global(qos: .userInitiated).async {
                        continuation.resume(with: Result {
                            try download(info, id: id, box: box, onEvent: onEvent)
                        })
                    }
                }
            } onCancel: {
                box.cancel()
            }

            // 末块到达后子进程可能先退出，已接受的取消仍优先于成功回包。
            try Task.checkCancellation()
            return package
        } catch {
            // 子进程收尾只撤销文件，主线程再按主动取消或彻底退出决定是否删除中断记录。
            try UpdateStore.discard(id, keepingRecord: true)
            try Task.checkCancellation()
            throw error
        }
    }

    /// 在后台启动内置 Python 并消费本次请求的全部输出。
    /// - Parameters:
    ///   - info: 已确认的发布信息。
    ///   - id: 本次任务标识。
    ///   - box: 与取消处理器共享的子进程引用。
    ///   - onEvent: 主线程进度回调。
    /// - Returns: 唯一成功结果对应的临时包信息。
    /// - Throws: 启动、管道、协议或下载错误。
    private static func download(_ info: UpdateInfo, id: UUID, box: CancellableProcessBox,
                                 onEvent: @MainActor (UpdateEvent) -> Void) throws -> UpdatePackage {
        let unavailable = UpdateTransferError(code: "disk", message: "无法启动更新下载，请检查应用是否完整。")
        guard let executable = Bundle.main.executableURL, let resources = Bundle.main.resourceURL else {
            throw unavailable
        }

        let taskID = id.uuidString.lowercased()
        let data = try JSONSerialization.data(withJSONObject: [
            "op": "download_update", "task_id": taskID, "version": info.latest,
            "url": info.url, "sha256": info.sha256, "size": info.size as Any
        ])
        let process = Process()
        process.executableURL = resources.appendingPathComponent("python/bin/python3")
        process.arguments = ["-I", "-B", resources.appendingPathComponent("backend.py").path, executable.path]
        let input = Pipe(), output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice

        let writer = input.fileHandleForWriting
        let reader = output.fileHandleForReading
        defer {
            try? writer.close()
            try? reader.close()
            box.clear()
        }

        // 取消可能发生在请求写入前，子进程提前退出时让 write 抛错。
        _ = fcntl(writer.fileDescriptor, F_SETNOSIGPIPE, 1)
        guard let started = try? box.start(process) else {
            throw unavailable
        }
        guard started else {
            throw CancellationError()
        }

        let result: UpdateEvent
        do {
            try writer.write(contentsOf: data)
            try writer.close()
            result = try readEvents(reader, taskID: taskID) { event in
                // 子进程退出前写入的末块可能晚于取消送达主线程。
                guard !box.isCancelled else {
                    return
                }

                onEvent(event)
            }
        } catch {
            // 解析中途失败时，先终止仍可能写满管道的进程，再等它退出。
            box.cancel()
            process.waitUntilExit()
            throw UpdateTransferError.invalidResponse
        }

        process.waitUntilExit()
        guard process.terminationReason == .exit, process.terminationStatus == 0 else {
            throw UpdateTransferError.invalidResponse
        }

        if result.ok == false, let code = result.code, let message = result.error {
            throw UpdateTransferError(code: code, message: message)
        }

        guard result.ok == true, let received = result.received, received > 0 else {
            throw UpdateTransferError.invalidResponse
        }

        return UpdatePackage(id: id, version: info.latest, sha256: info.sha256, size: received)
    }

    /// 从管道分帧读取本任务的事件，只允许最后一行给出终态。
    /// - Parameters:
    ///   - reader: 后端标准输出的读取端。
    ///   - taskID: 请求所用的小写 UUID 字符串。
    ///   - onEvent: 在返回终态前按序完成的主线程回调。
    /// - Returns: 后端的成功或失败结果。
    /// - Throws: 读取异常、坏行、阶段错乱、任务不符或缺少唯一终态。
    private static func readEvents(_ reader: FileHandle, taskID: String,
                                   onEvent: @MainActor (UpdateEvent) -> Void) throws -> UpdateEvent {
        let decoder = JSONDecoder()
        var buffer = [UInt8](repeating: 0, count: 4096)
        var line = Data()
        var result: UpdateEvent?
        var verifying = false
        var received: Int64 = 0

        // 一次读取可能只有半行或同时含多行，直接读可用字节，不等子进程退出。
        while true {
            let count = Darwin.read(reader.fileDescriptor, &buffer, buffer.count)
            if count < 0 && errno == EINTR {
                continue
            }
            guard count >= 0 else {
                throw UpdateTransferError.invalidResponse
            }
            if count == 0 {
                break
            }

            for byte in buffer.prefix(count) {
                // 事件只含阶段、计数或固定文案。限制残行大小，避免异常输出无限积压。
                guard result == nil, line.count < buffer.count else {
                    throw UpdateTransferError.invalidResponse
                }
                if byte != 0x0A {
                    line.append(byte)
                    continue
                }

                guard let event = try? decoder.decode(UpdateEvent.self, from: line), event.task_id == taskID else {
                    throw UpdateTransferError.invalidResponse
                }
                line.removeAll(keepingCapacity: true)

                if event.kind == .result {
                    // 成功只能跟在校验阶段之后；连接失败可以是第一条事件。
                    if event.ok == true && (!verifying || event.received != received) {
                        throw UpdateTransferError.invalidResponse
                    }
                    result = event
                    continue
                }

                guard !verifying, let bytes = event.received, bytes >= received else {
                    throw UpdateTransferError.invalidResponse
                }
                received = bytes
                verifying = event.kind == .verifying
                // 等本条进度被消费再继续，不让慢界面堆积回调或被终态反超。
                DispatchQueue.main.sync {
                    MainActor.assumeIsolated { onEvent(event) }
                }
            }
        }

        guard let result, line.isEmpty else {
            throw UpdateTransferError.invalidResponse
        }
        return result
    }
}

enum UpdateStore {
    private struct Record: Codable {
        let package: UpdatePackage
        let ready: Bool
    }

    static var directory: URL {
        userStandaloneDataURL().appendingPathComponent("updates", isDirectory: true)
    }

    private static var recordURL: URL { directory.appendingPathComponent("package.json") }

    /// 非阻塞地取得当前用户更新目录的独占使用权，锁不随包记录的原子改名而改变。
    /// - Returns: 由管理器持续持有的文件句柄，关闭或进程退出后释放锁。
    /// - Throws: 另一份应用已占用更新目录，或无法创建目录和锁文件。
    static func acquireLock() throws -> FileHandle {
        let unavailable = UpdateTransferError(code: "disk", message: "无法锁定更新目录，请检查写入权限后重新打开应用。")
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch {
            throw unavailable
        }

        // 固定文件只加锁不删除。后台 Python 和更新脚本不继承管理器的锁，脚本另持交接记录的锁。
        let path = directory.appendingPathComponent("manager.lock").path
        let descriptor = open(path, O_RDWR | O_CREAT | O_EXLOCK | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0o600)
        if descriptor < 0 && errno == EWOULDBLOCK {
            throw UpdateTransferError(code: "busy", message: "另一份管理器正在使用更新目录。请退出另一份管理器后重新打开本应用，再检查更新或安装网络服务。")
        }
        guard descriptor >= 0 else {
            throw unavailable
        }

        return FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    }

    /// 在同一私有目录内原子登记下载目标或已发布的完整包，不保存下载链接。
    /// - Parameters:
    ///   - package: 任务标识、目标版本、摘要和已知大小。
    ///   - ready: 仅在校验通过且 DMG 改名成功后为真。
    /// - Throws: 记录已换成其他任务，或目录及文件无法写入。
    static func save(_ package: UpdatePackage, ready: Bool) throws {
        let files = FileManager.default
        let temporary = directory.appendingPathComponent(".package-" + package.id.uuidString)
        do {
            defer { unlink(temporary.path) }

            // 先写好完整记录再改名，旧任务不得将新任务的未完成标记改为就绪。
            let data = try JSONEncoder().encode(Record(package: package, ready: ready))
            guard files.createFile(atPath: temporary.path, contents: data, attributes: [.posixPermissions: 0o600]),
                  try (!ready || load()?.package.id == package.id),
                  rename(temporary.path, recordURL.path) == 0 else {
                throw CocoaError(.fileWriteUnknown)
            }
        } catch {
            throw UpdateTransferError(code: "disk", message: "无法保存更新记录，请检查磁盘空间和写入权限。")
        }
    }

    /// 读取上次任务的恢复信息，是否可以安装还需复核本地文件。
    /// - Returns: 包信息和就绪标志，没有记录时为 nil。
    /// - Throws: 更新记录无法读取或内容损坏。
    static func load() throws -> (package: UpdatePackage, ready: Bool)? {
        do {
            let record = try JSONDecoder().decode(Record.self, from: Data(contentsOf: recordURL))
            return (record.package, record.ready)
        } catch CocoaError.fileReadNoSuchFile {
            return nil
        } catch {
            throw UpdateTransferError(code: "disk", message: "无法读取本地更新记录，请检查目录权限并重新下载。")
        }
    }

    /// 仅撤销仍属于本次任务的记录，迟到的失败或安装回执不能清掉新任务。
    /// - Parameter id: 要撤销的任务标识。
    /// - Throws: 记录无法读取或删除。
    static func clearRecord(_ id: UUID) throws {
        guard try load()?.package.id == id else {
            return
        }

        if unlink(recordURL.path) != 0 && errno != ENOENT {
            throw UpdateTransferError(code: "cleanup", message: "无法清理更新记录，请检查写入权限。")
        }
    }

    /// 定位已发布的安装包，路径只从任务标识派生。
    /// - Parameter id: 安装包所属任务的 UUID。
    /// - Returns: 用户更新目录内的 DMG 地址。
    static func dmgURL(_ id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString.lowercased() + ".dmg")
    }

    /// 定位尚未发布的安装包。
    /// - Parameter id: 下载任务的 UUID。
    /// - Returns: 与后端约定的临时文件地址。
    private static func partURL(_ id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString.lowercased() + ".part")
    }

    /// 由当前任务的调用方在接受成功结果后发布安装包。
    /// - Parameter package: 通过传输校验的包信息。
    /// - Throws: 临时文件丢失、同目录改名或就绪记录写入失败。
    static func publish(_ package: UpdatePackage) throws {
        do {
            try FileManager.default.moveItem(at: partURL(package.id), to: dmgURL(package.id))
        } catch {
            throw UpdateTransferError(code: "disk", message: "无法保存已下载的更新，请检查磁盘空间和写入权限。")
        }

        try save(package, ready: true)
    }

    /// 只清除指定任务的半包、完整包及对应记录，允许文件已被后端删除。
    /// - Parameters:
    ///   - id: 待清理的任务 UUID。
    ///   - keepingRecord: 中断退出或尚未决定退出原因时保留未完成记录。
    /// - Throws: 文件或记录清理失败。
    static func discard(_ id: UUID, keepingRecord: Bool = false) throws {
        var failed = false
        // 使用 unlink 限定为单个文件，避免递归清理同名目录。
        for url in [partURL(id), dmgURL(id)] {
            if unlink(url.path) != 0 && errno != ENOENT {
                failed = true
            }
        }

        if !keepingRecord {
            try clearRecord(id)
        }

        if failed {
            // 与下载写盘失败区分，已接受的取消也不能掩盖未清理的文件。
            throw UpdateTransferError(code: "cleanup", message: "无法清理更新文件，请检查写入权限。")
        }
    }

    /// 在后台离线复核已发布安装包的实际长度与 SHA-256。
    /// - Parameter package: 记录了下载实际大小和摘要的已发布包。
    /// - Throws: 文件丢失、无法读取、长度或摘要不符。
    static func verify(_ package: UpdatePackage) async throws {
        try await Task.detached(priority: .utility) {
            guard let expected = package.size, expected > 0, expected <= 300 * 1024 * 1024 else {
                throw UpdateTransferError.invalidLength
            }

            do {
                let url = dmgURL(package.id)
                let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
                guard values.isRegularFile == true, values.fileSize == Int(expected) else {
                    throw UpdateTransferError.invalidLength
                }

                // FileHandle 的临时对象逐块释放，避免自动释放池在整包读完前保留各块。
                let file = try FileHandle(forReadingFrom: url)
                defer { try? file.close() }
                var digest = SHA256()
                var received: Int64 = 0
                while let data = try autoreleasepool(invoking: { try file.read(upToCount: 64 * 1024) }), !data.isEmpty {
                    received += Int64(data.count)
                    guard received <= expected else {
                        throw UpdateTransferError.invalidLength
                    }
                    digest.update(data: data)
                }

                guard received == expected else {
                    throw UpdateTransferError.invalidLength
                }
                let actual = digest.finalize().map { String(format: "%02x", $0) }.joined()
                guard actual == package.sha256 else {
                    throw UpdateTransferError(code: "digest", message: "更新文件 SHA-256 校验失败，请重新下载。")
                }
            } catch let error as UpdateTransferError {
                throw error
            } catch {
                throw UpdateTransferError(code: "disk", message: "更新文件丢失或无法读取，请重新下载。")
            }
        }.value
    }
}
