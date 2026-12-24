import Foundation
import Darwin
import Network

private final class DelayProbeResults {
    private let lock = NSLock()
    private var values: [[String: Any]]
    init(names: [String]) { values = names.map { ["name": $0, "status": "error"] } }
    func set(_ value: [String: Any], at index: Int) { lock.lock(); defer { lock.unlock() }; values[index] = value }
    func snapshot() -> [[String: Any]] { lock.lock(); defer { lock.unlock() }; return values }
}

private final class DelayProbeOutput {
    var data = Data()
}

/// 自动选点运行状态，与规格 7.1 协议枚举一致。
private enum AutoRelayState: String {
    case inactive
    case probing
    case ready
    case degraded
    case unavailable
    case unknown
}

/// 单个候选池按需搜索的汇总结果。
private enum PoolSearchResult {
    case acceptable(candidate: AutoRelayCandidate, delayMs: Int)
    case bestSlow(candidate: AutoRelayCandidate, delayMs: Int)
    case allFailed
    case incompleteUnknown
}

/// 锁保护的只读内存摘要，供 `auto_relay_status` 无阻塞快速返回。
private struct AutoRelaySnapshot {
    var running = false
    var autoRelay = false
    var state: AutoRelayState = .inactive
    var activeRelay = ""
    var activeSubscriptionUID = ""
    var activeFallback = false
    var activeRelayDelayMs: Int?
    var autoGeneration = ""
    var networkGeneration = 0
    var selectionVersion = 0

    /// 输出 `status` 与 `auto_relay_status` 共用的自动选点摘要字段。
    func summaryFields() -> [String: Any] {
        let exposed = state == .ready || state == .degraded
        let delayValue: Any = exposed ? (activeRelayDelayMs.map { $0 as Any } ?? NSNull()) : NSNull()

        return [
            "auto_relay": autoRelay,
            "auto_relay_state": state.rawValue,
            "active_relay": exposed ? activeRelay : "",
            "active_subscription_uid": exposed ? activeSubscriptionUID : "",
            "active_fallback": exposed ? activeFallback : false,
            "active_relay_delay_ms": delayValue,
            "auto_generation": autoGeneration,
            "network_generation": networkGeneration,
            "selection_version": selectionVersion
        ]
    }
}

/// 跟踪并立即终止同批次或同代次的在途子进程，避免旧任务继续消耗带宽或回写状态。
private final class CancellableProcessGroup {
    private let lock = NSLock()
    private var cancelled = false
    private var processes: [ObjectIdentifier: Process] = [:]

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    func register(_ process: Process) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if cancelled {
            return false
        }

        processes[ObjectIdentifier(process)] = process
        return true
    }

    func unregister(_ process: Process) {
        lock.lock()
        defer { lock.unlock() }
        processes.removeValue(forKey: ObjectIdentifier(process))
    }

    func cancelAll() {
        lock.lock()
        cancelled = true
        let running = Array(processes.values)
        processes.removeAll()
        lock.unlock()

        for process in running where process.isRunning {
            kill(process.processIdentifier, SIGKILL)
        }
    }
}

/// 收集并发批次中各候选的探测结果。
private final class BatchProbeCollector {
    private let lock = NSLock()
    private var outcomes: [AutoDelayProbeOutcome]

    init(count: Int) {
        outcomes = Array(repeating: .unknown, count: count)
    }

    func set(_ outcome: AutoDelayProbeOutcome, at index: Int) {
        lock.lock()
        outcomes[index] = outcome
        lock.unlock()
    }

    func snapshot() -> [AutoDelayProbeOutcome] {
        lock.lock()
        defer { lock.unlock() }
        return outcomes
    }
}

final class NetworkService: NSObject, StaticExitNetworkProtocol, NSXPCListenerDelegate {
    let queue = DispatchQueue(label: "local.staticexit.network.operations")
    private let pathMonitorQueue = DispatchQueue(label: "local.staticexit.network.path")
    let root = URL(fileURLWithPath: networkServiceRoot)
    let policy: [String: Any]
    let requirement: String
    var child: pid_t = 0
    var active: [String: Any]?
    var activePlan: AutoRelayPlan?
    var lastError = ""
    var timer: DispatchSourceTimer?
    let controllerSecret = (0..<4).map { _ in UUID().uuidString.replacingOccurrences(of: "-", with: "") }.joined()
    let environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/var/root", "LANG": "en_US.UTF-8"]
    var runtime: URL { root.appendingPathComponent("runtime") }
    var core: String { root.appendingPathComponent("mihomo").path }

    // 自动选点状态仅在 queue 内修改，通过 snapshotLock 向 auto_relay_status 暴露只读副本。
    private let serviceInstanceID = UUID().uuidString.lowercased()
    private let snapshotLock = NSLock()
    private var snapshot = AutoRelaySnapshot()
    private var configGeneration = 0
    private var networkGeneration = 0
    private var selectionVersion = 0
    private var autoState: AutoRelayState = .inactive
    private var selectedCandidate: AutoRelayCandidate?
    private var activeDelayMs: Int?
    private var needsControlSync = false
    private var searchInProgress = false
    private var singleRecheckInProgress = false
    private var logWarningCooldownUntil: TimeInterval = 0
    private var pendingPrimarySearch = false
    private var activeSearchCancel: CancellableProcessGroup?
    private var logStreamCancel: CancellableProcessGroup?
    private var keepaliveTimer: DispatchSourceTimer?
    private var backoffTimer: DispatchSourceTimer?
    private var unavailableBackoffStep = 0
    private var unavailablePrimaryCursor = 0
    private var unavailableBackupCursor = 0
    private var unavailablePrimaryFailedSet = Set<String>()
    private var unavailablePrimaryCycleFailed = false

    // 物理网络路径防抖与睡眠唤醒漂移检测状态。
    private let pathMonitor = NWPathMonitor()
    private var lastObservedPhysicalFingerprint: String?
    private var committedPhysicalFingerprint: String?
    private var pendingPathDebounce: DispatchWorkItem?
    private var lastTickWallDate = Date()
    private var lastTickUptime = ProcessInfo.processInfo.systemUptime

    private static let autoControlTimeout: TimeInterval = 1.0
    private static let autoProbeCurlMaxTime: TimeInterval = 6.5
    private static let autoProbeHardWait: TimeInterval = 7.0
    private static let keepaliveInterval: TimeInterval = 60.0
    private static let logWarningCooldown: TimeInterval = 15.0
    private static let samePoolSwitchMarginMs = 50
    private static let pathDebounceInterval: TimeInterval = 0.4
    private static let wakeDriftThreshold: TimeInterval = 5.0
    private static let maxLogLineBytes = 16_384

    init(policy: [String: Any], requirement: String) {
        self.policy = policy; self.requirement = requirement; super.init()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [weak self] in self?.refresh() }
        timer.resume(); self.timer = timer
        startPathMonitoring()
        // 服务重启（含重启电脑）时不会有本服务的内核在运行，遗留的时区修改一律恢复。
        queue.async {
            self.restoreTimezone()
            self.syncSnapshot()
        }
    }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier == uid_t(policy["uid"] as? Int ?? -1) else { return false }
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: StaticExitNetworkProtocol.self)
        connection.exportedObject = self; connection.resume(); return true
    }

    /// 处理应用的 XPC 请求，只有内存摘要可跳过串行操作队列。
    /// - Parameters:
    ///   - payload: JSON 编码的操作和参数。
    ///   - reply: 接收 JSON 结果或错误的回调。
    func request(_ payload: Data, withReply reply: @escaping (Data) -> Void) {
        guard payload.count < 4_000_000 else { reply(jsonData(["ok": false, "error": "请求过大。"])); return }
        guard let request = (try? JSONSerialization.jsonObject(with: payload)) as? [String: Any],
              let op = request["op"] as? String else {
            reply(jsonData(["ok": false, "error": "请求格式不正确。"]))
            return
        }

        // 只读内存摘要直接返回，不排队等待配置操作，也不调用外部路由或内核接口。
        if op == "auto_relay_status" {
            guard Set(request.keys) == Set(["op"]) else {
                reply(jsonData(["ok": false, "error": "请求参数不受支持。"]))
                return
            }

            reply(jsonData(autoRelayStatusResponse()))
            return
        }

        queue.async {
            do {
                self.refresh()
                var value: [String: Any]
                switch op {
                case "status": value = self.status()
                case "stop": try self.stop(); value = self.status()
                case "set_timezone":
                    guard self.child > 0 else { throw NetworkFailure.message("请先连接，再让时区跟随出口。") }
                    guard let name = request["timezone"] as? String, validTimezoneName(name) else { throw NetworkFailure.message("时区名称无效。") }

                    // 查询时区期间可能换网，在选点所在的串行队列内核对实测出口版本。
                    let current = self.currentAutoRelaySnapshot()
                    if current.autoRelay || request["auto_generation"] != nil {
                        let relayOnly = (self.active?["rules"] as? [String])?.last == relayOnlyRules.last
                        guard current.state == .ready || current.state == .degraded,
                              request["auto_generation"] as? String == current.autoGeneration,
                              request["network_generation"] as? Int == current.networkGeneration,
                              !relayOnly || request["selection_version"] as? Int == current.selectionVersion else {
                            throw NetworkFailure.message("线路已变化，请重新检测出口后再同步时区。")
                        }
                    }

                    try self.setTimezone(name)
                    value = self.status()
                case "restore_timezone": self.restoreTimezone(); value = self.status()
                case "start", "apply":
                    guard let raw = request["config"] as? [String: Any] else { throw NetworkFailure.message("缺少配置。") }
                    var (config, plan) = try restrictedConfigurationWithPlan(raw)
                    config["secret"] = self.controllerSecret
                    try self.apply(config, plan: plan); value = self.status()
                case "recheck_auto_relay":
                    guard Set(request.keys) == Set(["op"]) else { throw NetworkFailure.message("请求参数不受支持。") }
                    self.handleManualRecheck()
                    value = self.autoRelayStatusResponse()
                case "api":
                    let path = request["path"] as? String ?? ""
                    guard ["/configs", "/proxies", "/rules", "/version"].contains(path), self.child > 0 else { throw NetworkFailure.message("内核未运行，或接口不受支持。") }
                    value = ["data": try self.api(path)]
                case "node_delays":
                    guard self.child > 0 else { throw NetworkFailure.message("请先连接，再测试节点延迟。") }
                    let names = try validatedNodeDelayNames(request, active: self.active)
                    let secret = self.controllerSecret
                    let socket = self.runtime.appendingPathComponent("controller.sock").path
                    // 测速只读内核接口，耗时可达数十秒；移出串行队列，避免挡住同时发起的连接、切换或停止。
                    DispatchQueue.global(qos: .utility).async {
                        reply(jsonData(["ok": true, "results": self.nodeDelays(names, secret: secret, socket: socket)]))
                    }
                    return
                default: throw NetworkFailure.message("服务不支持这个操作。")
                }
                value["ok"] = true; reply(jsonData(value))
            } catch { reply(jsonData(["ok": false, "error": error.localizedDescription])) }
        }
    }

    func refresh() {
        let nowWall = Date()
        let nowUptime = ProcessInfo.processInfo.systemUptime
        let wallDelta = nowWall.timeIntervalSince(lastTickWallDate)
        let uptimeDelta = nowUptime - lastTickUptime
        lastTickWallDate = nowWall
        lastTickUptime = nowUptime

        if child > 0 {
            var status: Int32 = 0
            if waitpid(child, &status, WNOHANG) == child {
                child = 0
                active = nil
                activePlan = nil
                lastError = "内核已经退出，连接已停止。请检查线路后重新连接。"
                invalidateAutoRelaySession(resetToInactive: true)
                restoreTimezone()
            }
        }

        // 「自动设置时区」等系统机制改回时区时，连接期间重新套用出口时区。
        if child > 0, let name = timezoneOverride, currentTimezone() != name { try? applyTimezone(name) }

        // systemUptime 在休眠期间暂停而墙钟继续前进，漂移超 5 秒视为睡眠唤醒。
        if abs(wallDelta - uptimeDelta) > Self.wakeDriftThreshold {
            handleEnvironmentChange()
        }
    }

    // 浏览器时区跟随出口：仅在连接期间修改系统时区并暂停「自动设置时区」；
    // 原设置存于 root 私有运行目录，停止、内核退出或服务重启时恢复。
    var timezoneOverride: String?
    var timezoneState: URL { runtime.appendingPathComponent("timezone-original.json") }
    let autoTimezone = "/Library/Preferences/com.apple.timezone.auto"
    func currentTimezone() -> String {
        let link = (try? FileManager.default.destinationOfSymbolicLink(atPath: "/etc/localtime")) ?? ""
        guard let range = link.range(of: "zoneinfo/") else { return "" }
        return String(link[range.upperBound...])
    }
    func setTimezone(_ name: String) throws {
        if !FileManager.default.fileExists(atPath: timezoneState.path) {
            let original = currentTimezone()
            guard validTimezoneName(original) else { throw NetworkFailure.message("无法读取当前系统时区，未做修改。") }
            let auto = (try? command("/usr/bin/defaults", ["read", autoTimezone, "Active"], timeout: 5))
                .flatMap { String(data: $0, encoding: .utf8) }?.trimmingCharacters(in: .whitespacesAndNewlines) == "1"
            try FileManager.default.createDirectory(at: runtime, withIntermediateDirectories: true)
            try jsonData(["timezone": original, "auto": auto]).write(to: timezoneState, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: timezoneState.path)
        }
        _ = try command("/usr/bin/defaults", ["write", autoTimezone, "Active", "-bool", "false"], timeout: 5)
        timezoneOverride = name
        do { try applyTimezone(name) } catch { restoreTimezone(); throw error }
    }
    func applyTimezone(_ name: String) throws {
        if currentTimezone() != name { _ = try command("/usr/sbin/systemsetup", ["-settimezone", name], timeout: 15) }
        guard currentTimezone() == name else { throw NetworkFailure.message("系统时区设置未生效。") }
    }
    func restoreTimezone() {
        timezoneOverride = nil
        guard let data = try? Data(contentsOf: timezoneState),
              let saved = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
        if let name = saved["timezone"] as? String, validTimezoneName(name), currentTimezone() != name {
            _ = try? command("/usr/sbin/systemsetup", ["-settimezone", name], timeout: 15)
        }
        if saved["auto"] as? Bool == true {
            _ = try? command("/usr/bin/defaults", ["write", autoTimezone, "Active", "-bool", "true"], timeout: 5)
        }
        try? FileManager.default.removeItem(at: timezoneState)
    }
    func status() -> [String: Any] {
        let routed = child > 0 && routeInterface() == "utun78"
        var value: [String: Any] = [
            "running": child > 0, "tun": routed, "state_known": true, "service_status": "enabled", "mixed_port": 17896,
            "pid": Int(child), "service_pid": Int(getpid()), "timezone": timezoneOverride ?? "",
            "capabilities": [autoRelayCapability],
            "service_error": child > 0 && !routed ? "内核运行中，但整机 TUN 路由未生效；请停止后检查其他 VPN。" : lastError
        ]
        for (key, item) in currentAutoRelaySnapshot().summaryFields() {
            value[key] = item
        }
        return value
    }

    /// 读取锁保护的内存摘要，供 `auto_relay_status` 与 `recheck_auto_relay` 返回。
    private func autoRelayStatusResponse() -> [String: Any] {
        snapshotLock.lock()
        let current = snapshot
        snapshotLock.unlock()

        var value = current.summaryFields()
        value["ok"] = true
        value["running"] = current.running
        value["state_known"] = true
        value["service_status"] = "enabled"
        value["capabilities"] = [autoRelayCapability]
        return value
    }

    /// 构造当前串行队列状态的只读快照（仅在 `queue` 内调用）。
    private func currentAutoRelaySnapshot() -> AutoRelaySnapshot {
        let isAuto = child > 0 && activePlan != nil
        let generationID = isAuto ? "\(serviceInstanceID)-\(configGeneration)" : ""
        return AutoRelaySnapshot(
            running: child > 0,
            autoRelay: isAuto,
            state: isAuto ? autoState : .inactive,
            activeRelay: selectedCandidate?.originalName ?? "",
            activeSubscriptionUID: selectedCandidate?.subscriptionUID ?? "",
            activeFallback: selectedCandidate?.isBackup ?? false,
            activeRelayDelayMs: activeDelayMs,
            autoGeneration: generationID,
            networkGeneration: networkGeneration,
            selectionVersion: isAuto ? selectionVersion : 0
        )
    }

    /// 将串行队列内的最新状态同步到锁保护快照，供只读 XPC 心跳即时读取。
    private func syncSnapshot() {
        let next = currentAutoRelaySnapshot()
        snapshotLock.lock()
        snapshot = next
        snapshotLock.unlock()
    }

    /// 监听系统物理网络接口变化，排除 utun 与回环接口防止本服务 TUN 自触发。
    private func startPathMonitoring() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let fingerprint = self.physicalPathFingerprint(path)

            // 首次回调只建立基线，committedPhysicalFingerprint 统一在 queue 内写入以保持单队列所有权。
            if self.lastObservedPhysicalFingerprint == nil {
                self.lastObservedPhysicalFingerprint = fingerprint
                self.queue.async {
                    if self.committedPhysicalFingerprint == nil {
                        self.committedPhysicalFingerprint = fingerprint
                    }
                }
                return
            }

            guard fingerprint != self.lastObservedPhysicalFingerprint else {
                return
            }

            self.lastObservedPhysicalFingerprint = fingerprint
            self.pendingPathDebounce?.cancel()

            let work = DispatchWorkItem { [weak self] in
                guard let self else { return }
                self.queue.async {
                    guard fingerprint != self.committedPhysicalFingerprint else { return }
                    self.committedPhysicalFingerprint = fingerprint
                    self.handleEnvironmentChange()
                }
            }
            self.pendingPathDebounce = work
            self.pathMonitorQueue.asyncAfter(deadline: .now() + Self.pathDebounceInterval, execute: work)
        }
        pathMonitor.start(queue: pathMonitorQueue)
    }

    /// 提取排除 utun* 和回环接口后的物理网络路径指纹。
    private func physicalPathFingerprint(_ path: NWPath) -> String {
        let interfaces = path.availableInterfaces
            .filter { iface in
                iface.type != .loopback && !iface.name.hasPrefix("utun") && !iface.name.hasPrefix("lo")
            }
            .map { "\($0.name):\($0.type)" }
            .sorted()
            .joined(separator: ",")

        let statusText: String
        switch path.status {
        case .satisfied: statusText = "satisfied"
        case .unsatisfied: statusText = "unsatisfied"
        case .requiresConnection: statusText = "requiresConnection"
        @unknown default: statusText = "other"
        }

        return statusText + "|" + interfaces
    }

    /// 重置不可用期的指数退避计数与主备轮询游标。
    private func resetUnavailableBackoffState() {
        unavailableBackoffStep = 0
        unavailablePrimaryCursor = 0
        unavailableBackupCursor = 0
        unavailablePrimaryFailedSet.removeAll()
        unavailablePrimaryCycleFailed = false
    }

    /// 取消当前代次的全部探测、日志流与定时任务，并递增配置代次防止旧任务回写。
    private func invalidateAutoRelaySession(resetToInactive: Bool) {
        configGeneration += 1
        activeSearchCancel?.cancelAll()
        activeSearchCancel = nil
        logStreamCancel?.cancelAll()
        logStreamCancel = nil
        cancelKeepaliveTimer()
        cancelBackoffTimer()

        searchInProgress = false
        singleRecheckInProgress = false
        logWarningCooldownUntil = 0
        pendingPrimarySearch = false
        needsControlSync = false
        resetUnavailableBackoffState()

        if resetToInactive {
            autoState = .inactive
            selectedCandidate = nil
            activeDelayMs = nil
            selectionVersion = 0
        }

        syncSnapshot()
    }

    /// 为已通过默认阻断校验的自动配置启动新代次：开启日志流与首轮主机场优先探测。
    private func startAutoRelaySession(plan: AutoRelayPlan) {
        invalidateAutoRelaySession(resetToInactive: true)
        activePlan = plan
        autoState = .probing
        selectionVersion = 0
        syncSnapshot()

        let expectedGen = configGeneration
        let expectedNetGen = networkGeneration
        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path

        let streamCancel = CancellableProcessGroup()
        logStreamCancel = streamCancel
        startLogWarningStream(configGen: expectedGen, secret: secret, socket: socket, cancelGroup: streamCancel)

        launchPoolSearch(
            plan: plan,
            configGen: expectedGen,
            netGen: expectedNetGen,
            currentCandidate: nil,
            preFailedInternalName: nil,
            isInitialSearch: true
        )
    }

    /// 在物理路径变化或唤醒后作废旧探测，按主机场优先重新选点。
    private func handleEnvironmentChange() {
        networkGeneration += 1
        guard child > 0, let plan = activePlan else {
            syncSnapshot()
            return
        }

        activeSearchCancel?.cancelAll()
        activeSearchCancel = nil
        cancelKeepaliveTimer()
        cancelBackoffTimer()
        searchInProgress = false
        singleRecheckInProgress = false
        logWarningCooldownUntil = 0
        resetUnavailableBackoffState()

        // 保留内核当前选择，但旧网络下的延迟和健康状态不能用于新一轮出口验证；记录待完成主池优先搜索。
        pendingPrimarySearch = true
        autoState = .probing
        activeDelayMs = nil
        syncSnapshot()

        guard syncSelectionIfNeeded(plan: plan) else {
            return
        }

        launchPoolSearch(
            plan: plan,
            configGen: configGeneration,
            netGen: networkGeneration,
            currentCandidate: selectedCandidate,
            preFailedInternalName: nil,
            isInitialSearch: false
        )
    }

    /// 处理手动重检，阻断或存在待完成的主池回切时重选，已有稳定线路时只复测该节点。
    private func handleManualRecheck() {
        guard child > 0, let plan = activePlan else {
            return
        }

        // 若不可用期小批退避探测恰在途，用户主动重检先重置退避步长。
        if autoState == .unavailable && searchInProgress {
            unavailableBackoffStep = 0
            return
        }

        guard autoState != .probing, !searchInProgress, syncSelectionIfNeeded(plan: plan) else {
            return
        }

        if let current = selectedCandidate, !pendingPrimarySearch {
            triggerActiveNodeRecheck(candidate: current, respectCooldown: true)
            return
        }

        // 切入探测态对外暴露重选进度，确认新目标前不改内核当前选择。
        resetUnavailableBackoffState()
        autoState = .probing
        activeDelayMs = nil
        syncSnapshot()

        launchPoolSearch(
            plan: plan,
            configGen: configGeneration,
            netGen: networkGeneration,
            currentCandidate: selectedCandidate,
            preFailedInternalName: nil,
            isInitialSearch: false
        )
    }

    /// 校验新加载的自动配置在 Mihomo 中处于预期拓扑且外层默认为 REJECT 阻断。
    private func ensureDefaultRejectBlocked(plan: AutoRelayPlan) throws {
        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path
        let proxies = try fetchCoreProxies(secret: secret, socket: socket)
        try validateCoreTopology(proxies: proxies, plan: plan)

        let outerNow = proxies[plan.outerGroupName]?["now"] as? String ?? ""
        if outerNow == "REJECT" {
            return
        }

        try putCoreProxySelection(group: plan.outerGroupName, target: "REJECT", plan: plan, secret: secret, socket: socket)
        let verified = try fetchCoreProxies(secret: secret, socket: socket)
        try validateCoreTopology(proxies: verified, plan: plan)

        guard verified[plan.outerGroupName]?["now"] as? String == "REJECT" else {
            throw NetworkFailure.message("内核未进入默认阻断状态，已取消启动。")
        }
    }

    /// 在控制写入结果不确定时核实内核实际选择。
    /// - Parameter plan: 本次配置的自动选点拓扑。
    /// - Returns: 选择已确认（含 REJECT）时为 true，回读失败时延后重试。
    private func syncSelectionIfNeeded(plan: AutoRelayPlan) -> Bool {
        guard needsControlSync else {
            return true
        }

        do {
            let socket = runtime.appendingPathComponent("controller.sock").path
            let proxies = try fetchCoreProxies(secret: controllerSecret, socket: socket)
            try validateCoreTopology(proxies: proxies, plan: plan)

            let outer = proxies[plan.outerGroupName]?["now"] as? String ?? ""
            var actual: AutoRelayCandidate?
            if outer != "REJECT" {
                guard let inner = proxies[outer]?["now"] as? String,
                      let candidate = plan.candidateByInternalName[inner], candidate.groupName == outer else {
                    throw NetworkFailure.message("内核中转选择与当前配置不一致。")
                }

                actual = candidate
            }

            // PUT 可能已生效，只在与上次确认的路径不同时补记一次变更。
            if actual != selectedCandidate {
                selectionVersion += 1
                selectedCandidate = actual
                activeDelayMs = nil
            }

            needsControlSync = false
            syncSnapshot()
            return true
        } catch {
            // 保留上次确认的选择仅供下次比对，不能用它的单点测速代替内核回读。
            autoState = .unknown
            activeDelayMs = nil
            syncSnapshot()
            scheduleKeepaliveTimer(configGen: configGeneration, netGen: networkGeneration)
            return false
        }
    }

    /// 安排 60 秒后仅对当前活动节点做单点保活，不遍历其余候选。
    private func scheduleKeepaliveTimer(configGen: Int, netGen: Int) {
        cancelKeepaliveTimer()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + Self.keepaliveInterval)
        timer.setEventHandler { [weak self] in
            self?.runKeepaliveTick(configGen: configGen, netGen: netGen)
        }
        timer.resume()
        keepaliveTimer = timer
    }

    private func cancelKeepaliveTimer() {
        keepaliveTimer?.cancel()
        keepaliveTimer = nil
    }

    /// 按本轮配置和网络代次复测已确认的活动节点。
    /// - Parameters:
    ///   - configGen: 定时器绑定的配置代次。
    ///   - netGen: 定时器绑定的物理网络代次。
    private func runKeepaliveTick(configGen: Int, netGen: Int) {
        cancelKeepaliveTimer()
        guard child > 0, configGeneration == configGen, networkGeneration == netGen, let plan = activePlan else {
            return
        }

        guard autoState != .inactive, autoState != .unavailable, autoState != .probing,
              !searchInProgress, syncSelectionIfNeeded(plan: plan) else {
            return
        }

        guard let current = selectedCandidate, !pendingPrimarySearch else {
            // 切网或唤醒后的主池优先探测若此前遇 unknown，下一周期直接重跑主池搜索而非困在备用节点。
            autoState = .probing
            activeDelayMs = nil
            syncSnapshot()

            launchPoolSearch(
                plan: plan,
                configGen: configGen,
                netGen: netGen,
                currentCandidate: selectedCandidate,
                preFailedInternalName: nil,
                isInitialSearch: false
            )
            return
        }

        triggerActiveNodeRecheck(candidate: current, respectCooldown: false)
    }

    /// 单点复测当前已确认的节点，明确失败才触发重选。
    /// - Parameters:
    ///   - candidate: 当前选中的中转节点。
    ///   - respectCooldown: 日志和手动重检共用告警冷却，定时保活忽略冷却。
    private func triggerActiveNodeRecheck(candidate: AutoRelayCandidate, respectCooldown: Bool) {
        guard child > 0, let plan = activePlan, !searchInProgress, !singleRecheckInProgress else {
            return
        }

        if respectCooldown && ProcessInfo.processInfo.systemUptime < logWarningCooldownUntil {
            return
        }

        let expectedGen = configGeneration
        let expectedNetGen = networkGeneration
        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path
        let probeCancel = CancellableProcessGroup()
        activeSearchCancel = probeCancel
        singleRecheckInProgress = true

        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            let outcome = self.probeAutoCandidate(
                candidate.internalName,
                secret: secret,
                socket: socket,
                groups: [probeCancel]
            )

            self.queue.async {
                guard self.child > 0,
                      self.configGeneration == expectedGen,
                      self.networkGeneration == expectedNetGen,
                      self.activePlan == plan else {
                    return
                }

                self.singleRecheckInProgress = false
                if self.activeSearchCancel === probeCancel {
                    self.activeSearchCancel = nil
                }

                guard self.selectedCandidate == candidate else {
                    return
                }

                switch outcome {
                case .ok(let delay):
                    // 只要当前节点在 1...5000 ms 内可用即保留，仅刷新延迟和状态，不递增 selection_version。
                    self.activeDelayMs = delay
                    self.autoState = delay <= autoDelayThresholdMilliseconds ? .ready : .degraded
                    if respectCooldown {
                        self.logWarningCooldownUntil = ProcessInfo.processInfo.systemUptime + Self.logWarningCooldown
                    }
                    self.syncSnapshot()
                    self.scheduleKeepaliveTimer(configGen: expectedGen, netGen: expectedNetGen)

                case .failed:
                    // 当前节点已明确返回 503/504，扫池期间对外切为探测中，避免继续标绿并触发误验证。
                    self.autoState = .probing
                    self.activeDelayMs = nil
                    self.syncSnapshot()

                    self.launchPoolSearch(
                        plan: plan,
                        configGen: expectedGen,
                        netGen: expectedNetGen,
                        currentCandidate: candidate,
                        preFailedInternalName: candidate.internalName,
                        isInitialSearch: false
                    )

                case .unknown:
                    // 控制异常或本机 curl 超时不直接切 REJECT，保留当前线路并延后继续单点复测。
                    self.autoState = .unknown
                    if respectCooldown {
                        self.logWarningCooldownUntil = ProcessInfo.processInfo.systemUptime + Self.logWarningCooldown
                    }
                    self.syncSnapshot()
                    self.scheduleKeepaliveTimer(configGen: expectedGen, netGen: expectedNetGen)
                }
            }
        }
    }

    /// 安排 `unavailable` 状态下的指数退避恢复探测（5s...60s ±20%）。
    private func scheduleUnavailableBackoff(configGen: Int, netGen: Int) {
        cancelBackoffTimer()
        let base = min(60.0, 5.0 * pow(2.0, Double(min(unavailableBackoffStep, 4))))
        let jitter = Double.random(in: 0.8...1.2)
        let delay = base * jitter

        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + delay)
        timer.setEventHandler { [weak self] in
            self?.runUnavailableBackoffTick(configGen: configGen, netGen: netGen)
        }
        timer.resume()
        backoffTimer = timer
    }

    private func cancelBackoffTimer() {
        backoffTimer?.cancel()
        backoffTimer = nil
    }

    /// 不可用期小批恢复探测：每轮最多 4 主候选，主池全败一轮后捎带 1 备用候选，主池可用无条件胜出。
    private func runUnavailableBackoffTick(configGen: Int, netGen: Int) {
        cancelBackoffTimer()
        guard child > 0,
              configGeneration == configGen,
              networkGeneration == netGen,
              autoState == .unavailable,
              !searchInProgress,
              let plan = activePlan else {
            return
        }

        let primaryCount = min(4, plan.primaryCandidates.count)
        var primaryBatch: [AutoRelayCandidate] = []
        for offset in 0..<primaryCount {
            let idx = (unavailablePrimaryCursor + offset) % plan.primaryCandidates.count
            primaryBatch.append(plan.primaryCandidates[idx])
        }
        unavailablePrimaryCursor = (unavailablePrimaryCursor + primaryBatch.count) % plan.primaryCandidates.count

        var backupCandidate: AutoRelayCandidate?
        if unavailablePrimaryCycleFailed && !plan.backupCandidates.isEmpty {
            backupCandidate = plan.backupCandidates[unavailableBackupCursor]
            unavailableBackupCursor = (unavailableBackupCursor + 1) % plan.backupCandidates.count
        }

        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path
        let probeCancel = CancellableProcessGroup()
        activeSearchCancel = probeCancel
        searchInProgress = true

        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            let allBatch = primaryBatch + (backupCandidate.map { [$0] } ?? [])
            let collector = BatchProbeCollector(count: allBatch.count)
            let group = DispatchGroup()

            for (idx, candidate) in allBatch.enumerated() {
                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer { group.leave() }
                    let outcome = self.probeAutoCandidate(
                        candidate.internalName,
                        secret: secret,
                        socket: socket,
                        groups: [probeCancel]
                    )
                    collector.set(outcome, at: idx)
                }
            }
            group.wait()

            let outcomes = collector.snapshot()
            self.queue.async {
                guard self.child > 0,
                      self.configGeneration == configGen,
                      self.networkGeneration == netGen,
                      self.activePlan == plan,
                      self.autoState == .unavailable else {
                    return
                }

                self.searchInProgress = false
                if self.activeSearchCancel === probeCancel {
                    self.activeSearchCancel = nil
                }

                // 当轮只要有任意主池候选可用，无条件优先恢复主池。
                var bestPrimary: (candidate: AutoRelayCandidate, delayMs: Int)?
                var primaryAllExplicitFailed = true
                for (idx, candidate) in primaryBatch.enumerated() {
                    switch outcomes[idx] {
                    case .ok(let delay):
                        primaryAllExplicitFailed = false
                        if bestPrimary == nil || delay < bestPrimary!.delayMs
                            || (delay == bestPrimary!.delayMs && candidate.order < bestPrimary!.candidate.order) {
                            bestPrimary = (candidate, delay)
                        }
                    case .failed:
                        self.unavailablePrimaryFailedSet.insert(candidate.internalName)
                    case .unknown:
                        primaryAllExplicitFailed = false
                    }
                }

                if let winner = bestPrimary {
                    self.applySelectedCandidate(
                        winner.candidate,
                        delayMs: winner.delayMs,
                        plan: plan,
                        configGen: configGen,
                        netGen: netGen
                    )
                    return
                }

                // 仅当主池内全部不同候选均明确返回 503/504，才视为完成一整轮失败验证。
                if self.unavailablePrimaryFailedSet.count >= plan.primaryCandidates.count {
                    self.unavailablePrimaryCycleFailed = true
                }

                // 仅当本轮主池全败且主池已完成过整轮失败验证时，才允许备用候选解除阻断。
                if primaryAllExplicitFailed,
                   self.unavailablePrimaryCycleFailed,
                   let backup = backupCandidate,
                   case .ok(let delay) = outcomes[primaryBatch.count] {
                    self.applySelectedCandidate(
                        backup,
                        delayMs: delay,
                        plan: plan,
                        configGen: configGen,
                        netGen: netGen
                    )
                    return
                }

                self.unavailableBackoffStep += 1
                self.scheduleUnavailableBackoff(configGen: configGen, netGen: netGen)
            }
        }
    }

    /// 启动一次主机场优先的异步按需搜索，在确认目标前不改动内核当前选择。
    private func launchPoolSearch(
        plan: AutoRelayPlan,
        configGen: Int,
        netGen: Int,
        currentCandidate: AutoRelayCandidate?,
        preFailedInternalName: String?,
        isInitialSearch: Bool
    ) {
        activeSearchCancel?.cancelAll()
        cancelKeepaliveTimer()
        cancelBackoffTimer()

        let searchCancel = CancellableProcessGroup()
        activeSearchCancel = searchCancel
        searchInProgress = true

        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path

        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }

            let primaryFocus = (currentCandidate?.isBackup == false && currentCandidate?.internalName != preFailedInternalName)
                ? currentCandidate
                : nil
            let primaryOutcome = self.searchPool(
                plan.primaryCandidates,
                preferredFirst: primaryFocus,
                preFailedInternalName: preFailedInternalName,
                secret: secret,
                socket: socket,
                searchCancel: searchCancel
            )

            var finalChoice: (candidate: AutoRelayCandidate, delayMs: Int)?
            var allCandidatesFailed = false
            var endedUnknown = false

            switch primaryOutcome {
            case .acceptable(let candidate, let delay):
                finalChoice = (candidate, delay)
            case .bestSlow(let candidate, let delay):
                finalChoice = (candidate, delay)
            case .incompleteUnknown:
                endedUnknown = true
            case .allFailed:
                // 主池全部候选明确返回 503/504 后，才按相同早停规则搜索备用池。
                let backupFocus = (currentCandidate?.isBackup == true && currentCandidate?.internalName != preFailedInternalName)
                    ? currentCandidate
                    : nil
                let backupOutcome = self.searchPool(
                    plan.backupCandidates,
                    preferredFirst: backupFocus,
                    preFailedInternalName: preFailedInternalName,
                    secret: secret,
                    socket: socket,
                    searchCancel: searchCancel
                )
                switch backupOutcome {
                case .acceptable(let candidate, let delay):
                    finalChoice = (candidate, delay)
                case .bestSlow(let candidate, let delay):
                    finalChoice = (candidate, delay)
                case .allFailed:
                    allCandidatesFailed = true
                case .incompleteUnknown:
                    endedUnknown = true
                }
            }

            self.queue.async {
                guard self.child > 0,
                      self.configGeneration == configGen,
                      self.networkGeneration == netGen,
                      self.activePlan == plan else {
                    return
                }

                self.searchInProgress = false
                if self.activeSearchCancel === searchCancel {
                    self.activeSearchCancel = nil
                }

                if let winner = finalChoice {
                    self.applySelectedCandidate(
                        winner.candidate,
                        delayMs: winner.delayMs,
                        plan: plan,
                        configGen: configGen,
                        netGen: netGen
                    )
                    return
                }

                if allCandidatesFailed {
                    self.applyRejectBlock(plan: plan, configGen: configGen, netGen: netGen)
                    return
                }

                if endedUnknown {
                    // 首次启动遇 unknown 直接暴露给 await_core 触发回滚；运行中保留现状等待下轮复测。
                    self.autoState = .unknown
                    self.syncSnapshot()
                    if !isInitialSearch {
                        self.scheduleKeepaliveTimer(configGen: configGen, netGen: netGen)
                    }
                }
            }
        }
    }

    /// 按 `1 → 4 →（整批全败升至）16` 并发探测单池候选，100 ms 早停并处理同池 50 ms 切换差。
    private func searchPool(
        _ candidates: [AutoRelayCandidate],
        preferredFirst: AutoRelayCandidate?,
        preFailedInternalName: String?,
        secret: String,
        socket: String,
        searchCancel: CancellableProcessGroup
    ) -> PoolSearchResult {
        if candidates.isEmpty {
            return .allFailed
        }

        // 若当前活动节点属于本池且未判死，先单独探活它以便达标时单请求确认并取得同池 50 ms 比较基准。
        var ordered: [AutoRelayCandidate] = []
        if let preferredFirst, candidates.contains(preferredFirst) {
            ordered.append(preferredFirst)
        }
        for candidate in candidates {
            if candidate.internalName == preFailedInternalName {
                continue
            }
            if candidate == preferredFirst {
                continue
            }
            ordered.append(candidate)
        }

        if ordered.isEmpty {
            return .allFailed
        }

        var index = 0
        var batchNumber = 0
        var nextBatchSize = 1
        var bestSlow: (candidate: AutoRelayCandidate, delayMs: Int)?
        var preferredDelayMs: Int?
        var sawUnknown = false

        while index < ordered.count {
            if searchCancel.isCancelled {
                return .incompleteUnknown
            }

            let size = min(nextBatchSize, ordered.count - index)
            let batch = Array(ordered[index..<(index + size)])
            index += size
            batchNumber += 1

            let batchCancel = CancellableProcessGroup()
            let collector = BatchProbeCollector(count: batch.count)
            let group = DispatchGroup()

            for (offset, candidate) in batch.enumerated() {
                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer { group.leave() }
                    let outcome = self.probeAutoCandidate(
                        candidate.internalName,
                        secret: secret,
                        socket: socket,
                        groups: [searchCancel, batchCancel]
                    )
                    collector.set(outcome, at: offset)
                    if case .ok(let delay) = outcome, delay <= autoDelayThresholdMilliseconds {
                        batchCancel.cancelAll()
                    }
                }
            }
            group.wait()

            if searchCancel.isCancelled {
                return .incompleteUnknown
            }

            let outcomes = collector.snapshot()
            var bestAcceptable: (candidate: AutoRelayCandidate, delayMs: Int)?
            var batchAllExplicitFailed = true

            for (offset, candidate) in batch.enumerated() {
                switch outcomes[offset] {
                case .ok(let delay):
                    batchAllExplicitFailed = false
                    if candidate == preferredFirst {
                        preferredDelayMs = delay
                    }

                    if delay <= autoDelayThresholdMilliseconds {
                        if bestAcceptable == nil || delay < bestAcceptable!.delayMs
                            || (delay == bestAcceptable!.delayMs && candidate.order < bestAcceptable!.candidate.order) {
                            bestAcceptable = (candidate, delay)
                        }
                        continue
                    }

                    if bestSlow == nil || delay < bestSlow!.delayMs
                        || (delay == bestSlow!.delayMs && candidate.order < bestSlow!.candidate.order) {
                        bestSlow = (candidate, delay)
                    }

                case .failed:
                    break

                case .unknown:
                    batchAllExplicitFailed = false
                    sawUnknown = true
                }
            }

            if let acceptable = bestAcceptable {
                // Batch 1 为单测 preferredFirst，能进入后续批次说明其未达 100 ms，命中达标候选直接采用。
                return .acceptable(candidate: acceptable.candidate, delayMs: acceptable.delayMs)
            }

            // 首轮固定从 1 升至 4；4/16 批次全明确失败（503/504）升至 16，否则保持或回落 4 并发。
            nextBatchSize = (batchNumber > 1 && batchAllExplicitFailed) ? 16 : 4
        }

        if let slow = bestSlow {
            // 同池健康节点均 > 100 ms 时，仅当新候选至少快 50 ms 才切换，避免小幅抖动频繁换线。
            if let current = preferredFirst, let currentDelay = preferredDelayMs, current != slow.candidate {
                if (currentDelay - slow.delayMs) < Self.samePoolSwitchMarginMs {
                    return .bestSlow(candidate: current, delayMs: currentDelay)
                }
            }

            return .bestSlow(candidate: slow.candidate, delayMs: slow.delayMs)
        }

        return sawUnknown ? .incompleteUnknown : .allFailed
    }

    /// 遵循先内层后外层及回读确认顺序切换目标节点，确认成功后更新摘要并启动 60 秒保活。
    private func applySelectedCandidate(
        _ target: AutoRelayCandidate,
        delayMs: Int,
        plan: AutoRelayPlan,
        configGen: Int,
        netGen: Int
    ) {
        guard child > 0, configGeneration == configGen, networkGeneration == netGen, activePlan == plan else {
            return
        }

        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path

        do {
            let before = try fetchCoreProxies(secret: secret, socket: socket)
            try validateCoreTopology(proxies: before, plan: plan)

            let outerBefore = before[plan.outerGroupName]?["now"] as? String ?? ""
            let innerBefore = before[outerBefore]?["now"] as? String ?? ""
            let targetInnerBefore = before[target.groupName]?["now"] as? String ?? ""

            if outerBefore == target.groupName {
                // 同子组换节点只改该子组，已选中时省略写入。
                if targetInnerBefore != target.internalName {
                    try putCoreProxySelection(group: target.groupName, target: target.internalName, plan: plan, secret: secret, socket: socket)
                }
            } else {
                // 跨子组或从 REJECT 恢复时先预选目标子组并回读确认，再切外层。
                if targetInnerBefore != target.internalName {
                    try putCoreProxySelection(group: target.groupName, target: target.internalName, plan: plan, secret: secret, socket: socket)
                    let mid = try fetchCoreProxies(secret: secret, socket: socket)
                    try validateCoreTopology(proxies: mid, plan: plan)
                    guard mid[target.groupName]?["now"] as? String == target.internalName else {
                        throw NetworkFailure.message("目标子组切换回读不一致。")
                    }
                }

                try putCoreProxySelection(group: plan.outerGroupName, target: target.groupName, plan: plan, secret: secret, socket: socket)
            }

            let after = try fetchCoreProxies(secret: secret, socket: socket)
            try validateCoreTopology(proxies: after, plan: plan)

            guard after[plan.outerGroupName]?["now"] as? String == target.groupName,
                  after[target.groupName]?["now"] as? String == target.internalName else {
                throw NetworkFailure.message("中转切换回读未匹配目标链路。")
            }

            let pathChanged = (outerBefore != target.groupName) || (innerBefore != target.internalName)
            if pathChanged {
                selectionVersion += 1
            }

            selectedCandidate = target
            activeDelayMs = delayMs
            autoState = delayMs <= autoDelayThresholdMilliseconds ? .ready : .degraded
            pendingPrimarySearch = false
            needsControlSync = false
            resetUnavailableBackoffState()
            syncSnapshot()
            scheduleKeepaliveTimer(configGen: configGen, netGen: netGen)
        } catch {
            // 写入超时可能已在内核生效，标记待同步并暴露 unknown，下一轮先读取真实状态。
            autoState = .unknown
            needsControlSync = true
            syncSnapshot()
            scheduleKeepaliveTimer(configGen: configGen, netGen: netGen)
        }
    }

    /// 全部候选明确失败后将外层切至 REJECT 并回读确认，然后进入退避恢复周期。
    private func applyRejectBlock(plan: AutoRelayPlan, configGen: Int, netGen: Int) {
        guard child > 0, configGeneration == configGen, networkGeneration == netGen, activePlan == plan else {
            return
        }

        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path

        do {
            let before = try fetchCoreProxies(secret: secret, socket: socket)
            try validateCoreTopology(proxies: before, plan: plan)
            let outerBefore = before[plan.outerGroupName]?["now"] as? String ?? ""

            if outerBefore != "REJECT" {
                try putCoreProxySelection(group: plan.outerGroupName, target: "REJECT", plan: plan, secret: secret, socket: socket)
            }

            let after = try fetchCoreProxies(secret: secret, socket: socket)
            try validateCoreTopology(proxies: after, plan: plan)
            guard after[plan.outerGroupName]?["now"] as? String == "REJECT" else {
                throw NetworkFailure.message("全失效阻断回读失败。")
            }

            if outerBefore != "REJECT" {
                selectionVersion += 1
            }

            selectedCandidate = nil
            activeDelayMs = nil
            autoState = .unavailable
            pendingPrimarySearch = false
            needsControlSync = false
            resetUnavailableBackoffState()
            cancelKeepaliveTimer()
            syncSnapshot()
            scheduleUnavailableBackoff(configGen: configGen, netGen: netGen)
        } catch {
            // 阻断写入失败绝不声称 unavailable，暴露 unknown 待下一轮复核。
            autoState = .unknown
            needsControlSync = true
            syncSnapshot()
            scheduleKeepaliveTimer(configGen: configGen, netGen: netGen)
        }
    }

    /// 通过标准输入传递短认证头，启动 curl 并登记到本轮取消组。
    /// - Parameters:
    ///   - task: 已设置请求参数和输出管道的 curl 进程。
    ///   - secret: 服务生成的固定长度控制令牌。
    ///   - groups: 可取消该请求的代次或批次，调用方在请求结束时解除登记。
    /// - Throws: 认证头写入、进程启动失败或请求已取消。
    private func startControllerCurl(_ task: Process, secret: String, groups: [CancellableProcessGroup]) throws {
        // 认证头只有一行，启动前读端仍由本进程持有，取消 curl 不会让写端收到 SIGPIPE。
        let input = Pipe()
        try input.fileHandleForWriting.write(contentsOf: Data("Authorization: Bearer \(secret)\n".utf8))
        try input.fileHandleForWriting.close()
        task.standardInput = input
        try task.run()

        // 只登记已启动的进程。若启动期间整批已取消，立即回收刚启动的请求。
        for group in groups {
            guard group.register(task) else {
                if task.isRunning {
                    kill(task.processIdentifier, SIGKILL)
                }
                task.waitUntilExit()
                throw CancellationError()
            }
        }
    }

    /// 后台监听当前配置的私有拨号告警。
    /// - Parameters:
    ///   - configGen: 用于丢弃重载前告警的配置代次。
    ///   - secret: 服务控制令牌。
    ///   - socket: 内核私有控制套接字路径。
    ///   - cancelGroup: 停止或重载时终止长连接的取消组。
    private func startLogWarningStream(
        configGen: Int,
        secret: String,
        socket: String,
        cancelGroup: CancellableProcessGroup
    ) {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }

            while !cancelGroup.isCancelled {
                let task = Process()
                task.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
                task.arguments = [
                    "-q", "-sS", "-N",
                    "--proxy", "", "--noproxy", "*",
                    "--unix-socket", socket,
                    "--header", "@-",
                    "http://localhost/logs?level=warning"
                ]
                task.environment = self.environment
                task.standardError = FileHandle.nullDevice

                let outputPipe = Pipe()
                task.standardOutput = outputPipe

                do {
                    try self.startControllerCurl(task, secret: secret, groups: [cancelGroup])
                } catch {
                    if !self.sleepCancellable(seconds: 2.0, cancelGroup: cancelGroup) {
                        return
                    }
                    continue
                }

                // 分块读取流式日志并限制单行缓冲上限，防止异常长行导致内存持续增长。
                let reader = outputPipe.fileHandleForReading
                var buffer = Data()
                var droppingOversizedLine = false

                while !cancelGroup.isCancelled {
                    let chunk = reader.availableData
                    if chunk.isEmpty {
                        break
                    }

                    for byte in chunk {
                        if byte == 10 {
                            if !droppingOversizedLine && !buffer.isEmpty {
                                self.handleLogWarningLine(buffer, configGen: configGen)
                            }
                            buffer.removeAll(keepingCapacity: true)
                            droppingOversizedLine = false
                            continue
                        }

                        if droppingOversizedLine {
                            continue
                        }

                        if buffer.count >= Self.maxLogLineBytes {
                            buffer.removeAll(keepingCapacity: false)
                            droppingOversizedLine = true
                            continue
                        }

                        buffer.append(byte)
                    }
                }

                if task.isRunning {
                    kill(task.processIdentifier, SIGKILL)
                }
                task.waitUntilExit()
                cancelGroup.unregister(task)

                if !self.sleepCancellable(seconds: 2.0, cancelGroup: cancelGroup) {
                    return
                }
            }
        }
    }

    /// 按 0.1 秒切片休眠，使停止或切换代次时日志重连线程可在 0.1 秒内退出。
    private func sleepCancellable(seconds: TimeInterval, cancelGroup: CancellableProcessGroup) -> Bool {
        let steps = max(1, Int((seconds / 0.1).rounded()))
        for _ in 0..<steps {
            if cancelGroup.isCancelled {
                return false
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        return !cancelGroup.isCancelled
    }

    /// 过滤内核拨号告警并在满足稳态条件时触发当前单节点复测。
    private func handleLogWarningLine(_ lineData: Data, configGen: Int) {
        guard let json = (try? JSONSerialization.jsonObject(with: lineData)) as? [String: Any],
              let payload = json["payload"] as? String else {
            return
        }

        // 只响应本服务代理链路的拨号报错，忽略无关日志；`/delay` 探测失败不会输出此类警告。
        guard payload.contains("dial "),
              payload.contains(staticExitName) || payload.contains(relayGroupName),
              payload.contains("error:") || payload.contains("timeout") || payload.contains("failed") else {
            return
        }

        queue.async { [weak self] in
            guard let self,
                  self.child > 0,
                  self.configGeneration == configGen,
                  self.activePlan != nil,
                  self.autoState == .ready || self.autoState == .degraded,
                  let current = self.selectedCandidate else {
                return
            }

            self.triggerActiveNodeRecheck(candidate: current, respectCooldown: true)
        }
    }

    /// 通过私有套接字发起单节点延迟探测，认证头经 stdin 传递且支持批次/代次即时取消。
    private func probeAutoCandidate(
        _ internalName: String,
        secret: String,
        socket: String,
        groups: [CancellableProcessGroup]
    ) -> AutoDelayProbeOutcome {
        if groups.contains(where: { $0.isCancelled }) {
            return .unknown
        }

        let response = runAutoControllerCurl(
            args: [
                "-q", "-sS",
                "--max-time", String(Self.autoProbeCurlMaxTime),
                "--connect-timeout", "1",
                "--proxy", "", "--noproxy", "*",
                "--path-as-is", "--max-filesize", "65536",
                "--unix-socket", socket,
                "--header", "@-",
                "--write-out", "\n%{http_code}",
                "http://localhost" + nodeDelayPath(internalName)
            ],
            secret: secret,
            hardWait: Self.autoProbeHardWait,
            groups: groups
        )

        if groups.contains(where: { $0.isCancelled }) {
            return .unknown
        }

        return classifyAutoDelayProbe(
            data: response.data,
            httpStatus: response.httpStatus,
            exitCode: response.exitCode
        )
    }

    /// 读取内核 `/proxies` 对象用于切换前后核对两级 Selector 状态。
    private func fetchCoreProxies(secret: String, socket: String) throws -> [String: [String: Any]] {
        let response = runAutoControllerCurl(
            args: [
                "-q", "-sS",
                "--max-time", String(Self.autoControlTimeout),
                "--connect-timeout", "1",
                "--proxy", "", "--noproxy", "*",
                "--unix-socket", socket,
                "--header", "@-",
                "--write-out", "\n%{http_code}",
                "http://localhost/proxies"
            ],
            secret: secret,
            hardWait: Self.autoControlTimeout + 0.5,
            groups: []
        )

        guard response.exitCode == 0, response.httpStatus == 200,
              let root = (try? JSONSerialization.jsonObject(with: response.data)) as? [String: Any],
              let proxies = root["proxies"] as? [String: [String: Any]] else {
            throw NetworkFailure.message("无法读取内核代理组状态。")
        }

        return proxies
    }

    /// 定向写入固定代理组选择，仅接受本代已校验的组名与成员。
    private func putCoreProxySelection(
        group: String,
        target: String,
        plan: AutoRelayPlan,
        secret: String,
        socket: String
    ) throws {
        let allowedTargets: [String]? = (group == plan.outerGroupName)
            ? plan.outerMembers
            : plan.subgroupMembersByName[group]
        guard let allowedTargets else {
            throw NetworkFailure.message("不允许修改未校验的代理组。")
        }

        guard allowedTargets.contains(target) else {
            throw NetworkFailure.message("目标节点不在已校验代理组成员中。")
        }

        let payloadString = String(data: jsonData(["name": target]), encoding: .utf8) ?? "{}"
        let response = runAutoControllerCurl(
            args: [
                "-q", "-sS",
                "--max-time", String(Self.autoControlTimeout),
                "--connect-timeout", "1",
                "--proxy", "", "--noproxy", "*",
                "--path-as-is",
                "--unix-socket", socket,
                "--header", "@-",
                "-X", "PUT",
                "-H", "Content-Type: application/json",
                "--data-raw", payloadString,
                "--write-out", "\n%{http_code}",
                "http://localhost/proxies/" + encodedProxyPathSegment(group)
            ],
            secret: secret,
            hardWait: Self.autoControlTimeout + 0.5,
            groups: []
        )

        guard response.exitCode == 0, response.httpStatus == 204 || response.httpStatus == 200 else {
            throw NetworkFailure.message("内核中转切换请求失败。")
        }
    }

    /// 核对内核实时 `/proxies` 中的外层与各子组类型和 `all` 成员与本代计划完全一致。
    private func validateCoreTopology(proxies: [String: [String: Any]], plan: AutoRelayPlan) throws {
        guard let outer = proxies[plan.outerGroupName],
              outer["type"] as? String == "Selector",
              outer["all"] as? [String] == plan.outerMembers else {
            throw NetworkFailure.message("内核外层代理组结构与当前配置不一致。")
        }

        for subgroup in plan.subgroups {
            guard let item = proxies[subgroup.name],
                  item["type"] as? String == "Selector",
                  item["all"] as? [String] == subgroup.members else {
                throw NetworkFailure.message("内核自动子组结构与当前配置不一致。")
            }
        }
    }

    /// 执行可取消的私有控制请求。
    /// - Parameters:
    ///   - args: 从标准输入读取认证头的 curl 参数。
    ///   - secret: 服务控制令牌。
    ///   - hardWait: 等待子进程退出的秒数上限。
    ///   - groups: 本轮探测所属的取消组，短控制请求为空。
    /// - Returns: 响应正文、HTTP 状态码和进程退出码。
    private func runAutoControllerCurl(
        args: [String],
        secret: String,
        hardWait: TimeInterval,
        groups: [CancellableProcessGroup]
    ) -> (data: Data, httpStatus: Int, exitCode: Int32) {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        task.arguments = args
        task.environment = environment
        task.standardError = FileHandle.nullDevice

        let outputPipe = Pipe()
        task.standardOutput = outputPipe

        // 后一个组可能已经取消，启动失败时也要解除前一个组的登记。
        defer {
            for group in groups {
                group.unregister(task)
            }
        }

        let done = DispatchSemaphore(value: 0)
        task.terminationHandler = { _ in done.signal() }

        do {
            try startControllerCurl(task, secret: secret, groups: groups)
        } catch {
            return (Data(), 0, -1)
        }

        let output = DelayProbeOutput()
        let reader = DispatchGroup()
        reader.enter()
        DispatchQueue.global().async {
            output.data = outputPipe.fileHandleForReading.readDataToEndOfFile()
            reader.leave()
        }

        if done.wait(timeout: .now() + hardWait) == .timedOut {
            if task.isRunning {
                kill(task.processIdentifier, SIGKILL)
            }
            task.waitUntilExit()
            reader.wait()
            return (Data(), 0, 28)
        }

        reader.wait()
        guard let separator = output.data.lastIndex(of: 10),
              let code = String(data: output.data.suffix(from: output.data.index(after: separator)), encoding: .utf8)
                .flatMap(Int.init) else {
            return (Data(), 0, task.terminationStatus)
        }

        return (output.data.prefix(upTo: separator), code, task.terminationStatus)
    }

    func routeInterface() -> String {
        let text = String(data: (try? command("/sbin/route", ["-n", "get", "1.1.1.1"], timeout: 2)) ?? Data(), encoding: .utf8) ?? ""
        return text.split(separator: "\n").first(where: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("interface:") })?.split(separator: ":").last?.trimmingCharacters(in: .whitespaces) ?? ""
    }

    /// 执行受限外部命令并等待其退出。
    /// - Parameters:
    ///   - path: 可执行文件绝对路径。
    ///   - args: 命令参数。
    ///   - input: 可选短标准输入（如单行认证头），在进程启动前写入并关闭写端避免子进程早退触发 SIGPIPE。
    ///   - timeout: 超时秒数。
    /// - Returns: 标准输出字节。
    func command(_ path: String, _ args: [String], input: Data? = nil, timeout: TimeInterval = 12) throws -> Data {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: path)
        task.arguments = args
        task.environment = environment

        let output = Pipe()
        task.standardOutput = output
        task.standardError = FileHandle.nullDevice

        if let input {
            // 仅传入短认证头，启动前写完关闭写端，子进程启动即退也不会让父进程写断管道。
            let dataPipe = Pipe()
            try dataPipe.fileHandleForWriting.write(contentsOf: input)
            try dataPipe.fileHandleForWriting.close()
            task.standardInput = dataPipe
        } else {
            task.standardInput = FileHandle.nullDevice
        }

        let done = DispatchSemaphore(value: 0)
        task.terminationHandler = { _ in done.signal() }
        try task.run()

        // 输出大小受支持接口限制；独立读线程防止管道写满。
        let group = DispatchGroup()
        group.enter()
        var bytes = Data()
        DispatchQueue.global().async {
            bytes = output.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        if done.wait(timeout: .now() + timeout) == .timedOut {
            if task.isRunning { task.terminate() }
            if done.wait(timeout: .now() + 2) == .timedOut { kill(task.processIdentifier, SIGKILL) }
            task.waitUntilExit()
            group.wait()
            throw NetworkFailure.message("内核操作超时。")
        }

        group.wait()
        guard task.terminationStatus == 0 else { throw NetworkFailure.message("内核校验或控制请求失败。") }
        return bytes
    }
    func api(_ path: String, body: [String: Any]? = nil, timeout: TimeInterval = 8) throws -> Any {
        let secret = active?["secret"] as? String ?? ""
        var args = ["-fsS", "--max-time", String(timeout), "--unix-socket", runtime.appendingPathComponent("controller.sock").path, "--header", "@-", "http://localhost" + path]
        // 只允许服务内部对自己的固定配置路径重载。
        if let body {
            let file = runtime.appendingPathComponent("reload-request.json")
            try jsonData(body).write(to: file, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            args += ["-X", "PUT", "-H", "Content-Type: application/json", "--data-binary", "@" + file.path]
        }
        let authHeader = Data("Authorization: Bearer \(secret)\n".utf8)
        let result = try command("/usr/bin/curl", args, input: authHeader, timeout: timeout + 1)
        if result.isEmpty { return [:] as [String: Any] }
        return try JSONSerialization.jsonObject(with: result)
    }
    /// 断开内核当前跟踪的全部连接；失败不影响已生效的配置，旧连接自然结束后同样按新规则走。
    func closeConnections() {
        let secret = active?["secret"] as? String ?? ""
        let authHeader = Data("Authorization: Bearer \(secret)\n".utf8)
        _ = try? command("/usr/bin/curl", ["-fsS", "--max-time", "3", "--unix-socket", runtime.appendingPathComponent("controller.sock").path,
                                           "--header", "@-", "-X", "DELETE", "http://localhost/connections"], input: authHeader, timeout: 4)
    }
    func nodeDelays(_ names: [String], secret: String, socket: String) -> [[String: Any]] {
        let results = DelayProbeResults(names: names)
        // 名称已在串行队列中按当时运行的配置校验；测速期间内核若被切换，未完成的探测只会记为失败。
        let slots = DispatchSemaphore(value: nodeDelayConcurrency)
        let group = DispatchGroup()
        for (index, name) in names.enumerated() {
            slots.wait(); group.enter()
            DispatchQueue.global(qos: .utility).async {
                defer { slots.signal(); group.leave() }
                self.probeNodeDelay(name, at: index, secret: secret, socket: socket, into: results)
            }
        }
        group.wait()
        return results.snapshot()
    }
    fileprivate func probeNodeDelay(_ name: String, at index: Int, secret: String, socket: String, into results: DelayProbeResults) {
        do {
            let task = Process(); task.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            task.arguments = ["-q", "-sS", "--max-time", "5.3", "--connect-timeout", "1", "--proxy", "", "--noproxy", "*", "--path-as-is", "--max-filesize", "65536",
                              "--unix-socket", socket, "--header", "@-",
                              "--write-out", "\n%{http_code}", "http://localhost" + nodeDelayPath(name)]
            task.environment = environment; task.standardError = FileHandle.nullDevice
            let inputPipe = Pipe()
            let pipe = Pipe(); task.standardOutput = pipe
            let done = DispatchSemaphore(value: 0)
            task.terminationHandler = { _ in done.signal() }

            // 先写完认证头再启动 curl，防止子进程启动失败早退导致写入端触发异常或 SIGPIPE。
            do {
                try inputPipe.fileHandleForWriting.write(contentsOf: Data("Authorization: Bearer \(secret)\n".utf8))
                try inputPipe.fileHandleForWriting.close()
                task.standardInput = inputPipe
                try task.run()
            } catch {
                return
            }

            let output = DelayProbeOutput()
            let reader = DispatchGroup(); reader.enter()
            DispatchQueue.global().async { output.data = pipe.fileHandleForReading.readDataToEndOfFile(); reader.leave() }
            if done.wait(timeout: .now() + 5.5) == .timedOut {
                if task.isRunning { kill(task.processIdentifier, SIGKILL) }
                task.waitUntilExit(); reader.wait()
                results.set(["name": name, "status": "timeout"], at: index)
                return
            }
            reader.wait()
            guard let separator = output.data.lastIndex(of: 10),
                  let code = String(data: output.data.suffix(from: output.data.index(after: separator)), encoding: .utf8).flatMap(Int.init) else {
                results.set(nodeDelayResult(name: name, data: Data(), httpStatus: 0, exitCode: task.terminationStatus), at: index)
                return
            }
            results.set(nodeDelayResult(name: name, data: output.data.prefix(upTo: separator), httpStatus: code, exitCode: task.terminationStatus), at: index)
        }
    }
    func writeConfig(_ config: [String: Any], name: String) throws -> URL {
        try FileManager.default.createDirectory(at: runtime, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        guard trustedRootPath(runtime.path, directory: true) else { throw NetworkFailure.message("服务运行目录权限异常，已拒绝写入。") }
        for asset in ["geosite.dat", "Country.mmdb"] {
            let dst = runtime.appendingPathComponent(asset)
            if !FileManager.default.fileExists(atPath: dst.path) { try FileManager.default.copyItem(at: root.appendingPathComponent("geodata/" + asset), to: dst) }
            guard trustedRootPath(dst.path, directory: false) else { throw NetworkFailure.message("地理规则文件权限异常。") }
        }
        let path = runtime.appendingPathComponent(name)
        try jsonData(config).write(to: path, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
        return path
    }
    func apply(_ config: [String: Any], plan: AutoRelayPlan?) throws {
        let candidate = try writeConfig(config, name: "candidate.json")
        _ = try command(core, ["-t", "-d", runtime.path, "-f", candidate.path])

        if child > 0 {
            let previous = active
            let previousPlan = activePlan
            // 重载前先作废旧代次并清理在途自动任务，避免旧写入与重载交错。
            activePlan = nil
            invalidateAutoRelaySession(resetToInactive: false)

            do {
                _ = try api("/configs?force=true", body: ["path": candidate.path])
                active = config
                try waitReady()
                _ = try writeConfig(config, name: "active.json")
                if shouldCloseConnections(previous: previous, next: config) { closeConnections() }

                if let plan {
                    try ensureDefaultRejectBlocked(plan: plan)
                    startAutoRelaySession(plan: plan)
                } else {
                    invalidateAutoRelaySession(resetToInactive: true)
                }
            } catch {
                if let previous {
                    do {
                        let rollback = try writeConfig(previous, name: "rollback.json")
                        _ = try api("/configs?force=true", body: ["path": rollback.path])
                        active = previous
                        activePlan = nil
                        try waitReady()
                        _ = try? writeConfig(previous, name: "active.json")

                        if let previousPlan {
                            try ensureDefaultRejectBlocked(plan: previousPlan)
                            startAutoRelaySession(plan: previousPlan)
                        } else {
                            invalidateAutoRelaySession(resetToInactive: true)
                        }
                    } catch {
                        try? stop()
                        throw NetworkFailure.message("配置应用及恢复均失败，已停止本应用的连接。")
                    }
                }
                throw error
            }
        } else {
            // 只检测冲突，不停止其他客户端或修改它们的配置。
            if routeInterface().hasPrefix("utun") || if_nametoindex("utun78") != 0 { throw NetworkFailure.message("检测到其他 VPN/TUN 正在接管网络。请先停止它，再开始连接。") }
            activePlan = nil
            invalidateAutoRelaySession(resetToInactive: true)
            let path = try writeConfig(config, name: "active.json")
            try spawnCore(path); active = config

            do {
                try waitReady()
                if let plan {
                    try ensureDefaultRejectBlocked(plan: plan)
                    startAutoRelaySession(plan: plan)
                } else {
                    syncSnapshot()
                }
            } catch {
                try? stop()
                throw error
            }
        }

        lastError = ""
    }
    func spawnCore(_ path: URL) throws {
        var actions: posix_spawn_file_actions_t?; posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)
        var attributes: posix_spawnattr_t?; posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        var defaults = sigset_t(); sigemptyset(&defaults); sigaddset(&defaults, SIGTERM); sigaddset(&defaults, SIGINT)
        var mask = sigset_t(); sigemptyset(&mask)
        posix_spawnattr_setsigdefault(&attributes, &defaults); posix_spawnattr_setsigmask(&attributes, &mask)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_CLOEXEC_DEFAULT))
        let arguments: [String] = [core, "-d", runtime.path, "-f", path.path]
        var argv: [UnsafeMutablePointer<CChar>?] = arguments.map { value in value.withCString { strdup($0) } }
        argv.append(nil)
        var envp: [UnsafeMutablePointer<CChar>?] = environment.map { item in (item.key + "=" + item.value).withCString { strdup($0) } }
        envp.append(nil)
        defer { for value in argv { free(value) }; for value in envp { free(value) } }
        var pid: pid_t = 0
        let code = argv.withUnsafeBufferPointer { args in envp.withUnsafeBufferPointer { env in
            posix_spawn(&pid, core, &actions, &attributes, args.baseAddress!, env.baseAddress!)
        } }
        guard code == 0 else { throw NetworkFailure.message("无法启动内置内核。") }
        child = pid
        guard getpgid(child) == getpgrp() else { try? stop(); throw NetworkFailure.message("内核进程组不匹配，已停止以保证退出清理。") }
    }
    func waitReady() throws {
        let deadline = ProcessInfo.processInfo.systemUptime + 10
        while ProcessInfo.processInfo.systemUptime < deadline {
            refresh(); if child == 0 { throw NetworkFailure.message("内核启动失败，端口或 TUN 可能冲突。") }
            if let config = try? api("/configs", timeout: 0.5) as? [String: Any],
               let tun = config["tun"] as? [String: Any], tun["enable"] as? Bool == true,
               if_nametoindex("utun78") != 0, routeInterface() == "utun78" {
                try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: runtime.appendingPathComponent("controller.sock").path)
                return
            }
            Thread.sleep(forTimeInterval: 0.1)
        }
        throw NetworkFailure.message("内核尚未就绪。")
    }
    func stop() throws {
        activePlan = nil
        invalidateAutoRelaySession(resetToInactive: true)

        if child > 0 {
            let pid = child; kill(pid, SIGTERM)
            for _ in 0..<80 {
                var state: Int32 = 0
                if waitpid(pid, &state, WNOHANG) == pid { child = 0; break }
                Thread.sleep(forTimeInterval: 0.1)
            }
            if child > 0 { kill(pid, SIGKILL); var state: Int32 = 0; waitpid(pid, &state, 0); child = 0 }
        }
        active = nil; lastError = ""
        restoreTimezone()
        try? FileManager.default.removeItem(at: runtime.appendingPathComponent("controller.sock"))
        syncSnapshot()
    }
}

// 启动信息来自安装包的 root 所有固定数据，不接受请求指定路径或身份。
func trustedRootPath(_ path: String, directory: Bool) -> Bool {
    var info = stat()
    guard lstat(path, &info) == 0, info.st_uid == 0, info.st_mode & 0o022 == 0,
          info.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG) else { return false }
    return true
}
guard geteuid() == 0,
      ["/Library", "/Library/Application Support", networkServiceRoot, networkServiceRoot + "/geodata"].allSatisfy({ trustedRootPath($0, directory: true) }),
      [networkServiceRoot + "/policy.json", networkServiceRoot + "/mihomo", networkServiceRoot + "/geodata/geosite.dat", networkServiceRoot + "/geodata/Country.mmdb", "/Library/PrivilegedHelperTools/local.staticexit.network"].allSatisfy({ trustedRootPath($0, directory: false) }),
      let bytes = try? Data(contentsOf: URL(fileURLWithPath: networkServiceRoot + "/policy.json")),
      let policy = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any],
      let requirement = policy["client_requirement"] as? String,
      let allowedUID = policy["uid"] as? Int, allowedUID > 0, allowedUID <= Int(UInt32.max) else { exit(78) }
umask(0o077)
let service = NetworkService(policy: policy, requirement: requirement)
let listener = NSXPCListener(machServiceName: networkServiceName)
listener.setConnectionCodeSigningRequirement(requirement)
listener.delegate = service
signal(SIGTERM, SIG_IGN); signal(SIGINT, SIG_IGN); signal(SIGPIPE, SIG_IGN)
let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: service.queue)
term.setEventHandler { try? service.stop(); exit(0) }; term.resume()
let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: service.queue)
interrupt.setEventHandler { try? service.stop(); exit(0) }; interrupt.resume()
listener.resume()
RunLoop.current.run()
