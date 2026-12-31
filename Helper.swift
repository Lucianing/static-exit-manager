import Foundation
import Darwin
import notify
import SystemConfiguration

// 完整状态和自动选点摘要使用同一组能力，避免两种回包给出不同的升级提示。
private let networkCapabilities = [
    autoRelayCapability, networkRecoveryCapability, tunRouteExcludeCapability,
    vpnGatewayCapability, relayOnlyTargetsCapability, autoRelayManualFastestCapability
]

/// 排除虚拟/非物理接口与无效地址后的物理 IPv4 网络快照。
struct PhysicalNetworkSnapshot: Equatable {
    let hasPhysicalIPv4: Bool
    let fingerprint: String
    var primaryInterface = ""
}

/// 触发物理网络环境变更处理的原因。
enum EnvironmentChangeReason {
    case physicalChange
    case wake
}

private let ignoredPhysicalInterfacePrefixes = [
    "utun", "lo", "awdl", "llw", "anpi", "ap", "gif", "stf", "ipsec", "bridge", "XHC"
]

/// 判断接口名是否属于应排除的虚拟或非物理接口。
/// - Parameter name: 系统接口名称（如 `en0`、`utun78`）。
/// - Returns: 命中虚拟或非物理接口前缀时为 true。
func isIgnoredPhysicalInterface(_ name: String) -> Bool {
    ignoredPhysicalInterfacePrefixes.contains { name.hasPrefix($0) }
}

/// 判断 IPv4 字符串是否为可用于真实出网的物理地址。
/// - Parameter ip: 点分十进制 IPv4 字符串。
/// - Returns: 合法且不属于 `0.0.0.0`、`127.0.0.0/8` 或 `169.254.0.0/16` 时为 true。
func isUsablePhysicalIPv4(_ ip: String) -> Bool {
    var addr = in_addr()
    let parsed = ip.withCString { inet_pton(AF_INET, $0, &addr) }
    guard parsed == 1 else {
        return false
    }

    // inet_pton 产出网络字节序（大端），按大端解析为主机字节序无符号整数后再提取首两字节判断网段。
    let value = UInt32(bigEndian: addr.s_addr)
    let firstOctet = (value >> 24) & 0xFF
    let secondOctet = (value >> 16) & 0xFF
    return value != 0 && firstOctet != 127 && !(firstOctet == 169 && secondOctet == 254)
}

/// 解析 `SCDynamicStore` 的全局与接口 IPv4 字典，生成稳定可比对的物理网络快照。
/// - Parameters:
///   - globalIPv4: `State:/Network/Global/IPv4` 字典，可为空。
///   - interfaceIPv4Map: 以接口名为键的 `State:/Network/Interface/<name>/IPv4` 字典集合。
/// - Returns: 过滤虚拟接口与无效地址后的物理网络快照；无有效物理地址时标记离线。
func parsePhysicalNetworkSnapshot(
    globalIPv4: [String: Any]?,
    interfaceIPv4Map: [String: [String: Any]]
) -> PhysicalNetworkSnapshot {
    var validInterfaces: [String: [String]] = [:]

    for (name, dict) in interfaceIPv4Map {
        if isIgnoredPhysicalInterface(name) {
            continue
        }

        let addresses = dict["Addresses"] as? [String] ?? []
        let usable = Array(Set(addresses.filter(isUsablePhysicalIPv4))).sorted()
        if usable.isEmpty {
            continue
        }

        validInterfaces[name] = usable
    }

    if validInterfaces.isEmpty {
        return PhysicalNetworkSnapshot(hasPhysicalIPv4: false, fingerprint: "offline")
    }

    let sortedNames = validInterfaces.keys.sorted()
    let rawPrimary = (globalIPv4?["PrimaryInterface"] as? String ?? "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    let rawRouter = (globalIPv4?["Router"] as? String ?? "")
        .trimmingCharacters(in: .whitespacesAndNewlines)

    // 主接口缺失、命中虚拟前缀或无有效物理地址时回退到排序首项，并清空路由避免残留虚拟/旧接口路由。
    let useGlobalPrimary = !rawPrimary.isEmpty
        && !isIgnoredPhysicalInterface(rawPrimary)
        && validInterfaces[rawPrimary] != nil
    let primary = useGlobalPrimary ? rawPrimary : sortedNames[0]
    let router = useGlobalPrimary ? rawRouter : ""

    let sortedPairs = sortedNames.map { name in
        "\(name)=\(validInterfaces[name, default: []].joined(separator: "+"))"
    }.joined(separator: ",")

    return PhysicalNetworkSnapshot(
        hasPhysicalIPv4: true,
        fingerprint: "\(primary)|\(router)|\(sortedPairs)",
        primaryInterface: useGlobalPrimary || sortedNames.count == 1 ? primary : ""
    )
}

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
    case bestSlow(candidate: AutoRelayCandidate, delayMs: Int, incomplete: Bool)
    case allFailed
    case incompleteUnknown(preferredExplicitlyFailed: Bool)
}

/// 手动重新检测最低延迟寻优的生命周期状态。
private enum ManualReselectStatus: String {
    case idle
    case running
    case switched
    case kept
    case fallbackKept = "fallback_kept"
    case unavailable
    case cancelled
}

/// 单池候选探测策略：区分常规按需搜索与手动重检最低延迟寻优。
private struct PoolSearchPolicy {
    let earlyStopDelayMs: Int
    let initialBatchSize: Int
    let adaptiveBatchSizing: Bool
    let samePoolSwitchMarginMs: Int
    let preferCurrentOnTie: Bool
    let hardBudgetSeconds: TimeInterval?

    static let standard = PoolSearchPolicy(
        earlyStopDelayMs: autoDelayThresholdMilliseconds,
        initialBatchSize: 1,
        adaptiveBatchSizing: true,
        samePoolSwitchMarginMs: 50,
        preferCurrentOnTie: false,
        hardBudgetSeconds: nil
    )

    static let manualFastest = PoolSearchPolicy(
        earlyStopDelayMs: autoFastestDelayThresholdMilliseconds,
        initialBatchSize: nodeDelayConcurrency,
        adaptiveBatchSizing: false,
        samePoolSwitchMarginMs: 0,
        preferCurrentOnTie: true,
        hardBudgetSeconds: 100.0
    )
}

/// 主备两级候选池按顺序搜索后的汇总结果。
private struct TwoPoolSearchOutcome {
    var winner: (candidate: AutoRelayCandidate, delayMs: Int)?
    var incomplete = false
    var allCandidatesFailed = false
    var endedUnknown = false
    var preferredExplicitlyFailed = false
}

/// 向内核应用目标候选节点的结果分类，供手动寻优精确写入收口状态。
private enum CandidateApplyOutcome {
    case switched
    case kept
    case writeFailedPreserved
    case writeFailedUnknown
}

/// 统一物理链路恢复状态，与规格 4.1 协议枚举一致。
enum LinkState: String {
    case inactive
    case offline
    case recovering
    case waiting
    case ready
    case tunConflict = "tun_conflict"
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
    var configGenerationID = ""
    var networkGeneration = 0
    var selectionVersion = 0
    var linkState: LinkState = .inactive
    var tunHealthy = false
    var hasPhysicalIPv4 = false
    var gateways = VPNGatewaySession()
    var manualReselectSeq = 0
    var manualReselectStatus: ManualReselectStatus = .idle
    var manualReselectIncomplete = false

    /// 输出 `status` 与 `auto_relay_status` 共用的链路与自动选点摘要字段。
    /// - Returns: 不含控制密钥及节点凭据的运行状态字典。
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
            "config_generation": configGenerationID,
            "network_generation": networkGeneration,
            "selection_version": selectionVersion,
            "manual_reselect_seq": manualReselectSeq,
            "manual_reselect_status": manualReselectStatus.rawValue,
            "manual_reselect_incomplete": manualReselectIncomplete,
            "link_state": linkState.rawValue,
            "tun_healthy": tunHealthy,
            "vpn_gateway_addresses": gateways.addresses,
            "vpn_gateway_retained": gateways.retained,
            "vpn_gateway_private_cidrs": gateways.extraPrivateCIDRs,
            "vpn_gateway_pending": gateways.pending,
            "vpn_gateway_verified": gateways.verified && tunHealthy && hasPhysicalIPv4,
            "vpn_gateway_warning": gateways.warning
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

/// 仅保留上一次运行的受限配置，客户端只能用对应的服务代次请求恢复。
private struct GatewayRollback {
    let generation: String
    let config: [String: Any]
    let plan: AutoRelayPlan?
    let gateways: VPNGatewaySession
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
    private var manualReselectSeq = 0
    private var manualReselectStatus: ManualReselectStatus = .idle
    private var manualReselectIncomplete = false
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
    private var linkState: LinkState = .inactive
    private var tunHealthy = false
    private var networkConfirmedOnCurrentGen = false
    private var manualRelayName: String?
    private var tunHealAttempts = 0
    private var tunCheckGeneration = 0
    private var tunBackoffStep = 0
    private var tunBackoffTimer: DispatchSourceTimer?
    private var manualBackoffStep = 0
    private var manualBackoffTimer: DispatchSourceTimer?
    private var manualProbeCooldownUntil: TimeInterval = 0
    private var unknownRetryStep = 0

    // 物理网络动态存储监听、防抖与睡眠唤醒漂移检测状态。
    private var dynamicStore: SCDynamicStore?
    private var hasPhysicalIPv4 = false
    private var lastObservedPhysicalSnapshot: PhysicalNetworkSnapshot?
    private var committedPhysicalSnapshot: PhysicalNetworkSnapshot?
    private var pendingPathDebounce: DispatchWorkItem?
    private var pendingEnvironmentReason: EnvironmentChangeReason?
    private var offlineObservedSinceCommit = false
    private var lastTickWallDate = Date()
    private var lastTickUptime = ProcessInfo.processInfo.systemUptime
    private var gateways = VPNGatewaySession()
    private var gatewayRollback: GatewayRollback?

    private static let autoControlTimeout: TimeInterval = 1.0
    private static let autoProbeCurlMaxTime: TimeInterval = 6.5
    private static let autoProbeHardWait: TimeInterval = 7.0
    private static let keepaliveInterval: TimeInterval = 60.0
    private static let logWarningCooldown: TimeInterval = 15.0
    private static let offlineDebounceInterval: TimeInterval = 0.5
    private static let onlineDebounceInterval: TimeInterval = 1.5
    private static let wakeDriftThreshold: TimeInterval = 5.0
    private static let tunBackoffSchedule: [TimeInterval] = [5, 10, 20, 40, 60]
    private static let manualBackoffSchedule: [TimeInterval] = [2, 5, 10, 20, 40, 60]
    private static let unknownRetrySchedule: [TimeInterval] = [5, 15, 30, 60]
    private static let maxLogLineBytes = 16_384

    init(policy: [String: Any], requirement: String) {
        self.policy = policy; self.requirement = requirement; super.init()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.refresh()
            self.checkVPNGatewaysIfDue()
        }
        timer.resume(); self.timer = timer
        startPhysicalNetworkMonitoring()
        // 服务重启（含重启电脑）时不会有本服务的内核在运行，遗留的时区修改一律恢复。
        queue.async {
            self.restoreTimezone()
            self.syncSnapshot()
        }
    }

    deinit {
        pendingPathDebounce?.cancel()
        if let store = dynamicStore {
            SCDynamicStoreSetDispatchQueue(store, nil)
            dynamicStore = nil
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
                case "start", "apply", "refresh_gateways":
                    guard Set(request.keys).isSubset(of: ["op", "config", "gateway_private_cidrs"]) else {
                        throw NetworkFailure.message("请求参数不受支持。")
                    }
                    guard let raw = request["config"] as? [String: Any] else { throw NetworkFailure.message("缺少配置。") }
                    var (config, plan, hosts) = try restrictedConfigurationWithPlan(raw)
                    let extraPrivateCIDRs = try validatedVPNGatewayPrivateCIDRs(request["gateway_private_cidrs"])
                    config["secret"] = self.controllerSecret

                    // 切换节点、订阅或白名单不会顺带接受物理 DNS 中的新地址。
                    let hasGateway = !self.gateways.addresses.isEmpty || !hosts.isEmpty
                    let wasRunning = self.child > 0
                    do {
                        let next = try self.gateways.preparing(
                            hosts, refresh: op == "refresh_gateways", extraPrivateCIDRs: extraPrivateCIDRs
                        ) {
                            try resolveVPNGateways($0, interface: self.gatewayInterface())
                        }

                        if !hosts.isEmpty {
                            config = try pinVPNGateways(
                                next.addresses, in: config, retaining: next.retained,
                                extraPrivateCIDRs: extraPrivateCIDRs
                            )
                        }

                        try self.apply(config, plan: plan, gateways: next)
                    } catch {
                        // 原进程仍在时已完成内部回滚，启动失败时则已停止新内核。原连接丢失需保留恢复记录。
                        guard hasGateway, wasRunning == (self.child > 0) else { throw error }

                        reply(jsonData(["ok": false, "gateway_rejected": true, "error": error.localizedDescription]))
                        return
                    }

                    value = self.status()
                case "restore_runtime":
                    guard Set(request.keys) == ["op", "generation"], let id = request["generation"] as? String,
                          !id.isEmpty, self.child > 0 else {
                        throw NetworkFailure.message("缺少可恢复的运行配置代次。")
                    }

                    try self.restoreRuntime(id)
                    value = self.status()
                case "recheck_auto_relay":
                    guard Set(request.keys) == Set(["op"]) else { throw NetworkFailure.message("请求参数不受支持。") }
                    self.handleManualRecheck()
                    value = self.autoRelayStatusResponse()
                case "reselect_auto_relay":
                    guard Set(request.keys) == Set(["op"]) else { throw NetworkFailure.message("请求参数不受支持。") }
                    self.handleManualFastestReselect()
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

    /// 处理服务计时器与请求前的进程状态，休眠恢复后由物理网络事件重新核对网关。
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
                gateways = VPNGatewaySession()
                gatewayRollback = nil
                lastError = "内核已经退出，连接已停止。请检查线路后重新连接。"
                invalidateAutoRelaySession(resetToInactive: true)
                restoreTimezone()
            }
        }

        // 「自动设置时区」等系统机制改回时区时，连接期间重新套用出口时区。
        if child > 0, let name = timezoneOverride, currentTimezone() != name { try? applyTimezone(name) }

        // systemUptime 在休眠期间暂停而墙钟继续前进，漂移超 5 秒视为睡眠唤醒。
        if abs(wallDelta - uptimeDelta) > Self.wakeDriftThreshold {
            pathMonitorQueue.async { [weak self] in
                guard let self, self.dynamicStore != nil else { return }
                let snapshot = self.readPhysicalNetworkSnapshot()
                self.setHasPhysicalIPv4(snapshot.hasPhysicalIPv4)
                self.lastObservedPhysicalSnapshot = snapshot
                self.scheduleEnvironmentChange(snapshot: snapshot, reason: .wake)
            }
        }
    }

    /// 获取当前默认物理接口，不能用未限定接口的系统解析器回查自身的 Fake-IP。
    /// - Returns: 物理接口索引，主接口不明确时返回 0 并由解析器拒绝查询。
    private func gatewayInterface() -> UInt32 {
        let name = pathMonitorQueue.sync { readPhysicalNetworkSnapshot().primaryInterface }

        if !name.isEmpty { return if_nametoindex(name) }

        // 多网卡且全局主接口暂为虚拟接口时，只接受系统默认路由明确选出的物理接口。
        let fallback = routeInterface("default")
        guard !fallback.isEmpty, !isIgnoredPhysicalInterface(fallback) else { return 0 }

        return if_nametoindex(fallback)
    }

    /// 使用系统默认解析范围验证绑定结果，逐个核对实际内核路由。
    /// - Parameters:
    ///   - session: 本次要核对的网关及旧连接保护地址。
    ///   - afterReload: 热重载后给系统缓存的旧记录留出失效时间。
    ///   - previousPrivateIPs: 热重载前 Mihomo 已发布的旧私网 IP，缓存期内须等待刷新。
    /// - Throws: 系统仍返回 Fake-IP、未放行公网地址或路由落回本应用时抛出失败原因。
    private func verifyGatewayPaths(_ session: VPNGatewaySession, afterReload: Bool = false,
                                    previousPrivateIPs: Set<String> = []) throws {
        guard !session.addresses.isEmpty else { return }

        let hosts = session.addresses.keys.sorted()
        let deadline = ProcessInfo.processInfo.systemUptime + (afterReload ? 11 : 0)
        var delay = 0.25
        var observedIPs = Set<String>()
        while true {
            var checkedAt: TimeInterval?
            do {
                let resolved = try systemGatewayIPv4(hosts)
                let now = ProcessInfo.processInfo.systemUptime
                checkedAt = now
                let cacheExpired = !afterReload || now >= deadline
                observedIPs = try session.verifyDNS(
                    resolved,
                    allowExternalPrivate: true,
                    stalePrivateIPs: cacheExpired ? [] : previousPrivateIPs
                )
                break
            } catch {
                // 复用本次核对时刻判断截止时间，避免核对期间跨过 deadline 而跳过最终放行检查。
                let remaining = deadline - (checkedAt ?? ProcessInfo.processInfo.systemUptime)
                guard remaining > 0 else { throw error }

                Thread.sleep(forTimeInterval: min(remaining, delay))
                delay = min(4, delay * 2)
            }
        }

        // 路由查找与 DNS 缓存过期无关，放在重试循环外执行，并一并核对企业 Split-DNS 返回的私网 IP。
        try session.verifyRoutes(including: observedIPs, routeInterface)
    }

    /// 提取指定会话当前已绑定的合法私网 IPv4 集合，供重载或回滚缓存失效期比对。
    /// - Parameter session: 目标网关会话。
    /// - Returns: 落入 RFC 1918 或该会话允许的 `100.64.0.0/10` 内的 IPv4 集合。
    private func privateIPs(in session: VPNGatewaySession) -> Set<String> {
        Set(session.addresses.values.joined()).filter {
            isPrivateGatewayIPv4($0, extraPrivateCIDRs: session.extraPrivateCIDRs)
        }
    }

    /// 物理网络与 TUN 均恢复后即可检查网关，不等待中转选点或出口验证。
    private func checkVPNGatewaysIfDue() {
        // 中转暂不可达时会进入 waiting，但 tunHealthy 仍为 true（TUN 异常进入的 waiting 由 tunHealthy 排除）。
        guard child > 0, !gateways.addresses.isEmpty, tunHealthy,
              [.ready, .recovering, .waiting].contains(linkState),
              ProcessInfo.processInfo.systemUptime >= gateways.checkAt, currentHasPhysicalIPv4() else { return }

        let current = gateways
        let configGen = configGeneration
        let netGen = networkGeneration
        let interface = gatewayInterface()
        let retryAt = ProcessInfo.processInfo.systemUptime + 60
        gateways.checkAt = retryAt

        // 物理 DNS 轮换和当前绑定的实际可用性分开判断，任一失败都不重载连接。
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            let result = Result { () throws -> VPNGatewayAnswers in
                let answers = try resolveVPNGateways(current.addresses.keys.sorted(), interface: interface)
                _ = try validatedVPNGatewayRoutes(answers.addresses, extraPrivateCIDRs: current.extraPrivateCIDRs)
                return answers
            }
            let paths = Result {
                try self.verifyGatewayPaths(
                    current,
                    afterReload: current.waitForReloadCache,
                    previousPrivateIPs: current.stalePrivateIPs
                )
            }

            self.queue.async { [weak self] in
                // 自愈重载不会改变配置代次，但会重置复查时间。过期的结果不能覆盖新一轮检查。
                guard let self, self.child > 0, self.configGeneration == configGen, self.gateways.checkAt == retryAt,
                      self.networkGeneration == netGen, self.tunHealthy, self.currentHasPhysicalIPv4(),
                      [.ready, .recovering, .waiting].contains(self.linkState) else { return }

                self.gateways.waitForReloadCache = false
                self.gateways.stalePrivateIPs.removeAll()

                var messages: [String] = []
                do {
                    let answers = try result.get()
                    self.gateways.pending = answers.addresses != current.addresses
                    self.gateways.checkAt = ProcessInfo.processInfo.systemUptime + answers.refreshAfter
                } catch {
                    // 保留解析或策略拒绝的具体原因，同时说明当前仍沿用原地址。
                    messages.append("\(error.localizedDescription) 当前保留原地址，稍后重试。")
                }

                switch paths {
                case .success:
                    self.gateways.verified = true
                case .failure(let error):
                    self.gateways.verified = false
                    self.gateways.checkAt = ProcessInfo.processInfo.systemUptime + 60
                    messages.append(error.localizedDescription)
                }

                if self.gateways.pending {
                    messages.append("网关 IP 已变化，请更新网关地址或重新连接。")
                }

                self.gateways.warning = messages.joined(separator: " ")
                self.syncSnapshot()
            }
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

    /// 采集运行态、实时默认路由冲突及链路摘要，并在其他 VPN 接管或退出时同步冲突态。
    /// - Returns: 供 XPC 客户端与 `backend.py` 消费的服务状态字典。
    func status() -> [String: Any] {
        let routeIface = child > 0 ? routeInterface() : ""
        let routed = child > 0 && routeIface == "utun78"
        let conflict = child > 0 && isConflictingUtunInterface(routeIface)

        if conflict {
            if linkState != .tunConflict || tunHealthy {
                cancelAllProbesAndTimers()
                tunHealthy = false
                linkState = .tunConflict
                syncSnapshot()
            }
        } else if child > 0 && linkState == .tunConflict {
            // 其他 VPN 已释放默认路由，重新走本网络代次的 TUN/DNS 校验与探活。
            startTunRecoveryCheck()
        } else if child > 0 && !routed && linkState == .ready {
            // 同网段内默认路由掉出 utun78（如 DHCP 续租重置）且无其他 VPN 冲突时，触发 TUN 校验与自愈。
            startTunRecoveryCheck()
        }

        let serviceError: String
        if child > 0 && !conflict && [.offline, .recovering, .waiting].contains(linkState) {
            // 过渡态不填 service_error，避免 known_service_status 拒绝前台切换或断开操作。
            serviceError = ""
        } else if child > 0 && !routed {
            serviceError = "内核运行中，但整机 TUN 路由未生效；请停止后检查其他 VPN。"
        } else {
            serviceError = lastError
        }

        var value: [String: Any] = [
            "running": child > 0, "tun": routed, "state_known": true, "service_status": "enabled", "mixed_port": 17896,
            "pid": Int(child), "service_pid": Int(getpid()), "timezone": timezoneOverride ?? "",
            "capabilities": networkCapabilities,
            "service_error": serviceError,
            "rollback_generation": gatewayRollback?.generation ?? ""
        ]
        for (key, item) in currentAutoRelaySnapshot().summaryFields() {
            value[key] = item
        }
        return value
    }

    /// 读取锁保护的内存摘要，供 `auto_relay_status` 与 `recheck_auto_relay` 返回。
    /// - Returns: 当前能力列表及最近一次发布的状态。
    private func autoRelayStatusResponse() -> [String: Any] {
        snapshotLock.lock()
        let current = snapshot
        snapshotLock.unlock()

        var value = current.summaryFields()
        value["ok"] = true
        value["running"] = current.running
        value["state_known"] = true
        value["service_status"] = "enabled"
        value["capabilities"] = networkCapabilities
        return value
    }

    /// 构造当前串行队列状态的只读快照（仅在 `queue` 内调用）。
    /// - Parameter hasPhysicalIPv4: 调用方已持有 `snapshotLock` 时传入最新值，避免重复加锁。
    /// - Returns: 当前服务代次的线路与网关状态。
    private func currentAutoRelaySnapshot(hasPhysicalIPv4: Bool? = nil) -> AutoRelaySnapshot {
        let isRunning = child > 0
        let isAuto = isRunning && activePlan != nil
        let configGenID = isRunning ? "\(serviceInstanceID)-\(configGeneration)" : ""
        let autoGenID = isAuto ? configGenID : ""
        return AutoRelaySnapshot(
            running: isRunning,
            autoRelay: isAuto,
            state: isAuto ? autoState : .inactive,
            activeRelay: selectedCandidate?.originalName ?? "",
            activeSubscriptionUID: selectedCandidate?.subscriptionUID ?? "",
            activeFallback: selectedCandidate?.isBackup ?? false,
            activeRelayDelayMs: activeDelayMs,
            autoGeneration: autoGenID,
            configGenerationID: configGenID,
            networkGeneration: networkGeneration,
            selectionVersion: isAuto ? selectionVersion : 0,
            linkState: isRunning ? linkState : .inactive,
            tunHealthy: isRunning ? tunHealthy : false,
            hasPhysicalIPv4: hasPhysicalIPv4 ?? currentHasPhysicalIPv4(),
            gateways: isRunning ? gateways : VPNGatewaySession(),
            manualReselectSeq: isAuto ? manualReselectSeq : 0,
            manualReselectStatus: isAuto ? manualReselectStatus : .idle,
            manualReselectIncomplete: isAuto ? manualReselectIncomplete : false
        )
    }

    /// 将串行队列内的最新状态同步到锁保护快照，关键状态跳变时发送 Darwin 通知。
    private func syncSnapshot() {
        snapshotLock.lock()
        let previous = snapshot
        let next = currentAutoRelaySnapshot(hasPhysicalIPv4: hasPhysicalIPv4)
        snapshot = next
        snapshotLock.unlock()

        // 仅在关键元组变化且曾运行或当前运行时广播，避免空闲切网或 60 秒延迟刷新唤醒客户端。
        let changed = previous.running != next.running
            || previous.configGenerationID != next.configGenerationID
            || previous.networkGeneration != next.networkGeneration
            || previous.selectionVersion != next.selectionVersion
            || previous.state != next.state
            || previous.linkState != next.linkState
            || previous.tunHealthy != next.tunHealthy
            || previous.gateways.verified != next.gateways.verified
            || previous.gateways.pending != next.gateways.pending
            || previous.gateways.warning != next.gateways.warning
        if changed && (previous.running || next.running) {
            notify_post(networkStateChangedNotification)
        }
    }

    /// 线程安全读取最新物理 IPv4 在线状态，供后台探测与退避逻辑快速门控。
    /// - Returns: 当前物理网络快照包含可用 IPv4 地址时为 true。
    func currentHasPhysicalIPv4() -> Bool {
        snapshotLock.lock()
        defer { snapshotLock.unlock() }
        return hasPhysicalIPv4
    }

    /// 线程安全更新物理 IPv4 在线状态标记，并同步写入内存快照。
    /// - Parameter online: 最新快照是否包含可用物理 IPv4 地址。
    private func setHasPhysicalIPv4(_ online: Bool) {
        snapshotLock.lock()
        hasPhysicalIPv4 = online
        snapshot.hasPhysicalIPv4 = online
        snapshotLock.unlock()
    }

    /// 通过 `SCDynamicStore` 监听物理 IPv4 状态变化，并在启动时同步建立基线而不触发切网。
    func startPhysicalNetworkMonitoring() {
        pathMonitorQueue.sync {
            // NetworkService 为进程级单例，生命周期覆盖整个守护进程，使用 passUnretained 不会悬垂。
            var context = SCDynamicStoreContext(
                version: 0,
                info: Unmanaged.passUnretained(self).toOpaque(),
                retain: nil,
                release: nil,
                copyDescription: nil
            )
            let callback: SCDynamicStoreCallBack = { _, _, info in
                guard let info else { return }
                let service = Unmanaged<NetworkService>.fromOpaque(info).takeUnretainedValue()
                service.handleDynamicStoreUpdate()
            }

            guard let store = SCDynamicStoreCreate(
                nil,
                "local.staticexit.network.monitor" as CFString,
                callback,
                &context
            ) else {
                // 系统存储创建失败时放行在线标记，避免永久阻断自动探测。
                setHasPhysicalIPv4(true)
                return
            }

            let keys = ["State:/Network/Global/IPv4"] as CFArray
            let patterns = ["State:/Network/Interface/[^/]+/IPv4"] as CFArray
            guard SCDynamicStoreSetNotificationKeys(store, keys, patterns),
                  SCDynamicStoreSetDispatchQueue(store, pathMonitorQueue) else {
                setHasPhysicalIPv4(true)
                return
            }

            dynamicStore = store

            // 首次读取仅建立基线；committedPhysicalSnapshot 在 queue 内写入以保持单队列所有权。
            let baseline = readPhysicalNetworkSnapshot()
            lastObservedPhysicalSnapshot = baseline
            setHasPhysicalIPv4(baseline.hasPhysicalIPv4)
            queue.async { [weak self] in
                guard let self, self.committedPhysicalSnapshot == nil else { return }
                self.committedPhysicalSnapshot = baseline
            }
        }
    }

    /// 在 `pathMonitorQueue` 上读取当前 `SCDynamicStore` 的全局与物理接口 IPv4 快照。
    /// - Returns: 过滤虚拟接口与无效地址后的物理网络快照。
    func readPhysicalNetworkSnapshot() -> PhysicalNetworkSnapshot {
        guard let store = dynamicStore else {
            return PhysicalNetworkSnapshot(hasPhysicalIPv4: false, fingerprint: "offline")
        }

        let globalIPv4 = SCDynamicStoreCopyValue(
            store,
            "State:/Network/Global/IPv4" as CFString
        ) as? [String: Any]
        var interfaceIPv4Map: [String: [String: Any]] = [:]

        if let keys = SCDynamicStoreCopyKeyList(
            store,
            "State:/Network/Interface/[^/]+/IPv4" as CFString
        ) as? [String] {
            for key in keys {
                let parts = key.split(separator: "/")
                guard parts.count == 5 else { continue }
                let interfaceName = String(parts[3])
                if isIgnoredPhysicalInterface(interfaceName) {
                    continue
                }

                if let dict = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any] {
                    interfaceIPv4Map[interfaceName] = dict
                }
            }
        }

        return parsePhysicalNetworkSnapshot(globalIPv4: globalIPv4, interfaceIPv4Map: interfaceIPv4Map)
    }

    /// 处理 `SCDynamicStore` 回调，刷新在线状态并按需调度双档防抖变更。
    private func handleDynamicStoreUpdate() {
        let snapshot = readPhysicalNetworkSnapshot()
        setHasPhysicalIPv4(snapshot.hasPhysicalIPv4)

        // 记录自上次提交后曾观测到离线，避免瞬时断网回到同指纹时跳过恢复。
        if !snapshot.hasPhysicalIPv4 {
            offlineObservedSinceCommit = true
        }

        guard snapshot != lastObservedPhysicalSnapshot else {
            return
        }

        lastObservedPhysicalSnapshot = snapshot
        scheduleEnvironmentChange(snapshot: snapshot, reason: .physicalChange)
    }

    /// 取消旧防抖任务，按在线/离线档位与触发原因安排环境变更处理（在 `pathMonitorQueue` 调用）。
    /// - Parameters:
    ///   - snapshot: 最新读取的物理网络快照。
    ///   - reason: 变更来源（物理事件或睡眠唤醒）。
    func scheduleEnvironmentChange(snapshot: PhysicalNetworkSnapshot, reason: EnvironmentChangeReason) {
        pendingPathDebounce?.cancel()
        pendingPathDebounce = nil

        // 唤醒原因在防抖窗口内保持粘性，防止 A→B→A 抖动冲掉待执行的唤醒恢复。
        let effectiveReason: EnvironmentChangeReason = (pendingEnvironmentReason == .wake || reason == .wake)
            ? .wake
            : reason

        // 睡眠唤醒且当前离线时立即入队收口，避免继续等待防抖窗口。
        if effectiveReason == .wake && !snapshot.hasPhysicalIPv4 {
            pendingEnvironmentReason = nil
            offlineObservedSinceCommit = false
            queue.async { [weak self] in
                guard let self else { return }
                self.committedPhysicalSnapshot = snapshot
                self.handleEnvironmentChange(snapshot: snapshot)
            }
            return
        }

        pendingEnvironmentReason = effectiveReason
        let interval = snapshot.hasPhysicalIPv4 ? Self.onlineDebounceInterval : Self.offlineDebounceInterval
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            let forceRecovery = self.offlineObservedSinceCommit
            self.pendingPathDebounce = nil
            self.pendingEnvironmentReason = nil
            self.offlineObservedSinceCommit = false

            self.queue.async { [weak self] in
                guard let self else { return }
                // 唤醒或期间发生过瞬时离线时绕过指纹去重，避免同指纹回弹卡在离线中止后的旧状态。
                if effectiveReason != .wake && !forceRecovery && snapshot == self.committedPhysicalSnapshot {
                    return
                }

                self.committedPhysicalSnapshot = snapshot
                self.handleEnvironmentChange(snapshot: snapshot)
            }
        }
        pendingPathDebounce = work
        pathMonitorQueue.asyncAfter(deadline: .now() + interval, execute: work)
    }

    /// 重置不可用期的指数退避计数与主备轮询游标。
    private func resetUnavailableBackoffState() {
        unavailableBackoffStep = 0
        unavailablePrimaryCursor = 0
        unavailableBackupCursor = 0
        unavailablePrimaryFailedSet.removeAll()
        unavailablePrimaryCycleFailed = false
    }

    /// 判断默认路由接口是否为本服务以外的 VPN/TUN 接口。
    /// - Parameter routeIface: `routeInterface()` 返回的网卡名称。
    /// - Returns: 命中非 `utun78` 的 `utun*` 接口时为 true。
    private func isConflictingUtunInterface(_ routeIface: String) -> Bool {
        routeIface.hasPrefix("utun") && routeIface != "utun78"
    }

    /// 取消全部在途探测与恢复定时器，并清空进行中标记（保留日志流与配置代次）。
    private func cancelAllProbesAndTimers() {
        tunCheckGeneration += 1
        activeSearchCancel?.cancelAll()
        activeSearchCancel = nil
        cancelKeepaliveTimer()
        cancelBackoffTimer()
        cancelTunBackoffTimer()
        cancelManualBackoffTimer()
        searchInProgress = false
        singleRecheckInProgress = false
        // 在途手动寻优被切网、冲突或停止打断时显式标记取消，供轮询方立刻终止等待。
        if manualReselectStatus == .running {
            manualReselectStatus = .cancelled
            manualReselectIncomplete = false
        }
    }

    /// 取消当前代次的全部探测、日志流与定时任务，并递增配置代次防止旧任务回写。
    /// - Parameters:
    ///   - resetToInactive: 是否将链路与选点状态重置为未运行初始态。
    ///   - sync: 是否立即刷新快照并评估通知；紧接着会切换为新会话或退出时可传 false 合并通知。
    private func invalidateAutoRelaySession(resetToInactive: Bool, sync: Bool = true) {
        configGeneration += 1
        cancelAllProbesAndTimers()
        logStreamCancel?.cancelAll()
        logStreamCancel = nil

        logWarningCooldownUntil = 0
        manualProbeCooldownUntil = 0
        pendingPrimarySearch = false
        needsControlSync = false
        manualRelayName = nil
        tunHealAttempts = 0
        tunBackoffStep = 0
        manualBackoffStep = 0
        unknownRetryStep = 0
        resetUnavailableBackoffState()

        if resetToInactive {
            autoState = .inactive
            selectedCandidate = nil
            activeDelayMs = nil
            selectionVersion = 0
            manualReselectSeq = 0
            manualReselectStatus = .idle
            manualReselectIncomplete = false
            networkConfirmedOnCurrentGen = false
            tunHealthy = false
            linkState = .inactive
        }

        if sync {
            syncSnapshot()
        }
    }

    /// 为已通过默认阻断校验的自动配置启动新代次：开启日志流与首轮主机场优先探测。
    private func startAutoRelaySession(plan: AutoRelayPlan) {
        invalidateAutoRelaySession(resetToInactive: true, sync: false)
        activePlan = plan
        autoState = .probing
        selectionVersion = 0
        tunHealthy = true

        let expectedGen = configGeneration
        let expectedNetGen = networkGeneration
        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path

        let streamCancel = CancellableProcessGroup()
        logStreamCancel = streamCancel
        startLogWarningStream(configGen: expectedGen, secret: secret, socket: socket, cancelGroup: streamCancel)

        guard currentHasPhysicalIPv4() else {
            // 无物理 IPv4 时保持离线挂起且不扫池，静待 SCDynamicStore 在线事件恢复。
            networkConfirmedOnCurrentGen = false
            linkState = .offline
            syncSnapshot()
            return
        }

        // 初始启动与热重载已确认物理网络在线，按规格直接进入就绪链路态，避免回滚探测误显切网或抑制不可用告警。
        networkConfirmedOnCurrentGen = true
        linkState = .ready
        syncSnapshot()

        launchPoolSearch(
            plan: plan,
            configGen: expectedGen,
            netGen: expectedNetGen,
            currentCandidate: nil,
            preFailedInternalName: nil
        )
    }

    /// 为已就绪的手动配置写入内存状态，不启动周期保活定时器或日志流。
    /// - Parameter config: 已生效的受限内核配置。
    private func activateManualSession(config: [String: Any]) {
        invalidateAutoRelaySession(resetToInactive: true, sync: false)
        let groups = config["proxy-groups"] as? [[String: Any]]
        let proxies = groups?.first?["proxies"] as? [String]
        manualRelayName = proxies?.first
        tunHealthy = true
        networkConfirmedOnCurrentGen = true
        linkState = .ready
        syncSnapshot()
    }

    /// 通过原生 `getaddrinfo` 校验本机 fake-ip DNS 是否返回 `198.18.0.0/16`。
    /// - Parameter timeout: 等待系统解析返回的超时秒数。
    /// - Returns: 至少返回 1 个 IPv4 且全部落入 `198.18.0.0/16` 时为 true。
    func checkLocalFakeIPDNS(timeout: TimeInterval = 1.5) -> Bool {
        var randomBytes = [UInt8](repeating: 0, count: 8)
        arc4random_buf(&randomBytes, randomBytes.count)
        let hex = randomBytes.map { String(format: "%02x", $0) }.joined()
        let host = "se-\(hex).google.com"
        let done = DispatchSemaphore(value: 0)

        final class ResultBox {
            var matched = false
        }
        let box = ResultBox()

        DispatchQueue.global(qos: .utility).async {
            defer { done.signal() }

            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_STREAM

            var res: UnsafeMutablePointer<addrinfo>?
            let code = host.withCString { cHost in
                "443".withCString { cPort in
                    getaddrinfo(cHost, cPort, &hints, &res)
                }
            }
            guard code == 0, let first = res else {
                return
            }
            defer { freeaddrinfo(first) }

            var count = 0
            var cursor: UnsafeMutablePointer<addrinfo>? = first
            while let current = cursor {
                defer { cursor = current.pointee.ai_next }
                guard current.pointee.ai_family == AF_INET,
                      let sockaddr = current.pointee.ai_addr else {
                    return
                }

                let sin = sockaddr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let ip = UInt32(bigEndian: sin.sin_addr.s_addr)
                let firstOctet = (ip >> 24) & 0xFF
                let secondOctet = (ip >> 16) & 0xFF
                guard firstOctet == 198, secondOctet == 18 else {
                    return
                }

                count += 1
            }

            // 仅在 signal 前写入，超时返回的调用方不会读取该对象。
            box.matched = count > 0
        }

        guard done.wait(timeout: .now() + timeout) == .success else {
            return false
        }

        return box.matched
    }

    /// 在 TUN/DNS 掉接管时原地重载 `runtime/active.json` 自愈，不递增 `configGeneration`（仅在 `queue` 内调用）。
    /// - Parameter plan: 自动模式的拓扑计划；手动模式传 nil。
    /// - Returns: 重载、就绪等待及外层阻断校验均成功时为 true。
    private func reloadActiveConfigForTunHeal(plan: AutoRelayPlan?) -> Bool {
        guard child > 0, active != nil else {
            return false
        }

        let activePath = runtime.appendingPathComponent("active.json").path
        guard trustedRootPath(activePath, directory: false) else {
            return false
        }

        // 先取消旧探测，防止重载切换期间残留 curl 并发写入代理组。
        activeSearchCancel?.cancelAll()
        activeSearchCancel = nil
        searchInProgress = false
        singleRecheckInProgress = false
        if manualReselectStatus == .running {
            manualReselectStatus = .cancelled
            manualReselectIncomplete = false
        }

        do {
            _ = try api("/configs?force=true", body: ["path": activePath])
            try waitReady()
            gateways.verified = false
            gateways.checkAt = .infinity

            if let plan {
                try ensureDefaultRejectBlocked(plan: plan)
                // 原地重载会把外层重置为 REJECT，同步清掉旧选择避免保活误测已断开的节点。
                if selectedCandidate != nil {
                    selectionVersion += 1
                    selectedCandidate = nil
                    activeDelayMs = nil
                }
                needsControlSync = false
            }
            return true
        } catch {
            if plan != nil {
                needsControlSync = true
            }
            return false
        }
    }

    /// 在后台清理旧连接前复核服务仍在运行且配置与网络代次未推进，避免误断新代次或已停服连接。
    /// - Parameters:
    ///   - configGenerationID: 发起清理时的配置代次标识。
    ///   - networkGeneration: 发起清理时的物理网络代次。
    /// - Returns: 服务仍运行且代次完全一致时为 true。
    private func canCloseConnections(configGenerationID: String, networkGeneration: Int) -> Bool {
        snapshotLock.lock()
        defer { snapshotLock.unlock() }
        return snapshot.running
            && snapshot.configGenerationID == configGenerationID
            && snapshot.networkGeneration == networkGeneration
    }

    /// 在物理网络变化或唤醒后作废旧探测，离线时静默挂起，在线时清理死连接并校验 TUN/DNS 后恢复。
    /// - Parameter snapshot: 已通过防抖确认的物理网络快照。
    private func handleEnvironmentChange(snapshot: PhysicalNetworkSnapshot) {
        networkGeneration += 1
        guard child > 0 else {
            syncSnapshot()
            return
        }

        // 旧网络的核对结果不能用于新网络；无论离线或在线，均等 TUN/DNS 健康复查通过后再触发网关复查。
        gateways.verified = false
        gateways.checkAt = .infinity

        let wasOffline = linkState == .offline
        let isAuto = activePlan != nil

        networkConfirmedOnCurrentGen = false
        cancelAllProbesAndTimers()
        logWarningCooldownUntil = 0
        manualProbeCooldownUntil = 0
        resetUnavailableBackoffState()

        if isAuto {
            // 保留内核当前选择，但旧网络下的延迟和健康状态不能用于新一轮出口验证；记录待完成主池优先搜索。
            pendingPrimarySearch = true
            activeDelayMs = nil
        }

        let closeCredentials = (snapshot.hasPhysicalIPv4 || !wasOffline)
            ? active.map {
                (secret: $0["secret"] as? String ?? "", socket: runtime.appendingPathComponent("controller.sock").path)
            }
            : nil

        // 无可用物理 IPv4 时不切 unavailable、不启动探测，静待在线事件恢复。
        if !snapshot.hasPhysicalIPv4 {
            let expectedConfigGenID = "\(serviceInstanceID)-\(configGeneration)"
            let expectedNetGen = networkGeneration

            linkState = .offline
            syncSnapshot()

            if let closeCredentials {
                // 先提交离线快照并广播，再在后台按代次复核后断开旧连接，避免 curl 阻塞串行队列。
                DispatchQueue.global(qos: .utility).async { [weak self] in
                    guard let self,
                          self.canCloseConnections(configGenerationID: expectedConfigGenID, networkGeneration: expectedNetGen) else {
                        return
                    }
                    self.closeConnections(secret: closeCredentials.secret, socket: closeCredentials.socket)
                }
            }

            return
        }

        tunHealAttempts = 0
        tunBackoffStep = 0
        manualBackoffStep = 0
        unknownRetryStep = 0
        linkState = .recovering
        if isAuto {
            autoState = .probing
        }
        syncSnapshot()

        // 在后台线程清理旧连接并检测路由与 fake-ip DNS，避免阻塞 XPC 串行队列。
        dispatchTunHealthCheck(
            allowAutoReload: true,
            configGen: configGeneration,
            netGen: networkGeneration,
            closeCredentials: closeCredentials
        )
    }

    /// 主动重置本网络代次的重载上限与退避档位，发起 TUN/DNS 复查并在健康后转入步骤 4 探活。
    private func startTunRecoveryCheck() {
        guard child > 0 else {
            return
        }

        // 递增网络代次并标为非健康，作废冲突前回调并促使客户端在恢复后重新静默核验出口。
        networkGeneration += 1
        gateways.verified = false
        gateways.checkAt = .infinity
        tunHealthy = false
        cancelAllProbesAndTimers()
        networkConfirmedOnCurrentGen = false
        if activePlan != nil {
            pendingPrimarySearch = true
            activeDelayMs = nil
        }

        // 无物理 IPv4 时直接回落离线挂起，避免无网期触发重载或探测。
        guard currentHasPhysicalIPv4() else {
            linkState = .offline
            syncSnapshot()
            return
        }

        tunHealAttempts = 0
        tunBackoffStep = 0
        manualBackoffStep = 0
        unknownRetryStep = 0
        linkState = .recovering
        if activePlan != nil {
            autoState = .probing
        }
        syncSnapshot()

        dispatchTunHealthCheck(
            allowAutoReload: true,
            configGen: configGeneration,
            netGen: networkGeneration
        )
    }

    /// 递增本地检测代次，在后台队列可选清理旧连接并采集默认路由与 fake-ip DNS 结果。
    /// - Parameters:
    ///   - configGen: 发起检查时的配置代次。
    ///   - netGen: 发起检查时的物理网络代次。
    ///   - closeCredentials: 可选的已捕获控制凭证；传入时先按代次核验再断开旧连接。
    ///   - completion: 回到串行队列处理检测结果的回调。
    private func runTunHealthProbe(
        configGen: Int,
        netGen: Int,
        closeCredentials: (secret: String, socket: String)? = nil,
        completion: @escaping (NetworkService, String, Bool, Int) -> Void
    ) {
        // 递增检测代次，丢弃同网络代次内已取消或被新复查覆盖的旧结果。
        tunCheckGeneration += 1
        let checkGen = tunCheckGeneration
        let expectedConfigGenID = "\(serviceInstanceID)-\(configGen)"

        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            if let closeCredentials {
                // 延迟到达的旧代次清理直接放弃，防止误断新网络下的连接。
                guard self.canCloseConnections(
                    configGenerationID: expectedConfigGenID,
                    networkGeneration: netGen
                ) else {
                    return
                }
                self.closeConnections(secret: closeCredentials.secret, socket: closeCredentials.socket)
            }

            let routeIface = self.routeInterface()
            // 仅默认路由已指向 utun78 时才探测 fake-ip，避免经物理网卡或其他 VPN 发起无意义解析。
            let dnsOk = routeIface == "utun78" ? self.checkLocalFakeIPDNS() : false

            self.queue.async { [weak self] in
                guard let self else { return }
                completion(self, routeIface, dnsOk, checkGen)
            }
        }
    }

    /// 在后台工具队列执行可选旧连接清理与路由/fake-ip DNS 检测，结果回到串行队列处理。
    /// - Parameters:
    ///   - allowAutoReload: 检测到掉接管时是否允许原地重载一次。
    ///   - configGen: 发起检查时的配置代次。
    ///   - netGen: 发起检查时的物理网络代次。
    ///   - closeCredentials: 可选的已捕获控制凭证；传入时先清理旧连接。
    private func dispatchTunHealthCheck(
        allowAutoReload: Bool,
        configGen: Int,
        netGen: Int,
        closeCredentials: (secret: String, socket: String)? = nil
    ) {
        runTunHealthProbe(configGen: configGen, netGen: netGen, closeCredentials: closeCredentials) {
            service, routeIface, dnsOk, checkGen in
            service.handleTunHealthCheckResult(
                routeIface: routeIface,
                dnsOk: dnsOk,
                allowAutoReload: allowAutoReload,
                configGen: configGen,
                netGen: netGen,
                checkGen: checkGen
            )
        }
    }

    /// 处理一次后台路由与本机 fake-ip DNS 检测结果（仅在 `queue` 内调用）。
    /// - Parameters:
    ///   - routeIface: `routeInterface()` 返回的默认路由出口网卡名。
    ///   - dnsOk: `checkLocalFakeIPDNS()` 返回的 fake-ip 校验结果。
    ///   - allowAutoReload: 是否允许在 `tunHealAttempts < 1` 时重载 `active.json` 自愈。
    ///   - configGen: 发起检查时的配置代次。
    ///   - netGen: 发起检查时的物理网络代次。
    ///   - checkGen: 发起检查时的本地检测代次。
    private func handleTunHealthCheckResult(
        routeIface: String,
        dnsOk: Bool,
        allowAutoReload: Bool,
        configGen: Int,
        netGen: Int,
        checkGen: Int
    ) {
        guard child > 0,
              configGeneration == configGen,
              networkGeneration == netGen,
              tunCheckGeneration == checkGen,
              currentHasPhysicalIPv4() else {
            return
        }

        // 情况 A：其他 VPN 接管默认路由，进入冲突态且不抢占路由或探测。
        if isConflictingUtunInterface(routeIface) {
            cancelAllProbesAndTimers()
            tunHealthy = false
            linkState = .tunConflict
            syncSnapshot()
            return
        }

        // 情况 C：路由与本机 fake-ip DNS 均正常，立刻触发网关复查并转入步骤 4 探活。
        if routeIface == "utun78" && dnsOk {
            tunHealthy = true
            linkState = .recovering
            if activePlan != nil {
                autoState = .probing
            }
            cancelTunBackoffTimer()
            syncSnapshot()

            if !gateways.addresses.isEmpty {
                gateways.checkAt = 0
                checkVPNGatewaysIfDue()
            }

            launchStep4Probe(configGen: configGen, netGen: netGen)
            return
        }

        // 情况 B：本代次首次掉接管且允许重载时原地重载一次，再异步复核路由与 fake-ip DNS。
        if allowAutoReload && tunHealAttempts < 1 && active != nil {
            tunHealAttempts += 1
            let healed = reloadActiveConfigForTunHeal(plan: activePlan)
            guard child > 0,
                  configGeneration == configGen,
                  networkGeneration == netGen,
                  currentHasPhysicalIPv4() else {
                return
            }

            if healed {
                dispatchTunHealthCheck(
                    allowAutoReload: false,
                    configGen: configGen,
                    netGen: netGen
                )
                return
            }
        }

        enterTunWaitingState(configGen: configGen, netGen: netGen)
    }

    /// TUN/DNS 自愈失败或达上限后进入等待态，并安排纯本地低频复查。
    private func enterTunWaitingState(configGen: Int, netGen: Int) {
        tunHealthy = false
        linkState = .waiting
        if activePlan != nil {
            autoState = .unknown
        }
        syncSnapshot()
        scheduleTunHealthBackoff(configGen: configGen, netGen: netGen)
    }

    /// 安排 TUN/DNS 本地低频复查（5s → 10s → 20s → 40s → 60s ±20%），不重复自动重载。
    private func scheduleTunHealthBackoff(configGen: Int, netGen: Int) {
        cancelTunBackoffTimer()
        let index = min(tunBackoffStep, Self.tunBackoffSchedule.count - 1)
        let delay = Self.tunBackoffSchedule[index] * Double.random(in: 0.8...1.2)
        tunBackoffStep = min(tunBackoffStep + 1, Self.tunBackoffSchedule.count - 1)

        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + delay)
        timer.setEventHandler { [weak self] in
            self?.runTunHealthBackoffTick(configGen: configGen, netGen: netGen)
        }
        timer.resume()
        tunBackoffTimer = timer
    }

    private func cancelTunBackoffTimer() {
        tunBackoffTimer?.cancel()
        tunBackoffTimer = nil
    }

    /// 执行一轮纯本地路由与 fake-ip DNS 复查，恢复后转入步骤 4 探活。
    private func runTunHealthBackoffTick(configGen: Int, netGen: Int) {
        cancelTunBackoffTimer()
        guard child > 0,
              configGeneration == configGen,
              networkGeneration == netGen,
              linkState == .waiting,
              !tunHealthy,
              currentHasPhysicalIPv4() else {
            return
        }

        dispatchTunHealthCheck(
            allowAutoReload: false,
            configGen: configGen,
            netGen: netGen
        )
    }

    /// 在 TUN/DNS 健康后启动本网络代次的底层探活（自动模式走主池优先搜索，手动模式单点探活）。
    private func launchStep4Probe(configGen: Int, netGen: Int) {
        guard child > 0,
              configGeneration == configGen,
              networkGeneration == netGen,
              linkState != .tunConflict,
              currentHasPhysicalIPv4() else {
            return
        }

        if let plan = activePlan {
            guard syncSelectionIfNeeded(plan: plan) else {
                return
            }

            launchPoolSearch(
                plan: plan,
                configGen: configGen,
                netGen: netGen,
                currentCandidate: selectedCandidate,
                preFailedInternalName: nil
            )
            return
        }

        guard let relayName = manualRelayName else {
            return
        }

        triggerManualRelayProbe(
            relayName: relayName,
            configGen: configGen,
            netGen: netGen,
            respectCooldown: false
        )
    }

    /// 对手动模式指定节点发起单次探活；成功即停表，失败时仅在未确认代次切入 waiting 并指数退避。
    private func triggerManualRelayProbe(
        relayName: String,
        configGen: Int,
        netGen: Int,
        respectCooldown: Bool
    ) {
        guard child > 0,
              activePlan == nil,
              manualRelayName == relayName,
              configGeneration == configGen,
              networkGeneration == netGen,
              linkState != .tunConflict,
              !singleRecheckInProgress else {
            return
        }

        if respectCooldown && ProcessInfo.processInfo.systemUptime < manualProbeCooldownUntil {
            return
        }

        guard currentHasPhysicalIPv4() else {
            return
        }

        cancelManualBackoffTimer()
        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path
        let probeCancel = CancellableProcessGroup()
        activeSearchCancel = probeCancel
        singleRecheckInProgress = true

        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            let outcome = self.probeAutoCandidate(
                relayName,
                secret: secret,
                socket: socket,
                groups: [probeCancel]
            )

            self.queue.async { [weak self] in
                guard let self,
                      self.child > 0,
                      self.activePlan == nil,
                      self.manualRelayName == relayName,
                      self.configGeneration == configGen,
                      self.networkGeneration == netGen,
                      self.activeSearchCancel === probeCancel else {
                    return
                }

                self.singleRecheckInProgress = false
                self.activeSearchCancel = nil

                guard self.linkState != .tunConflict,
                      self.linkState != .offline,
                      self.currentHasPhysicalIPv4() else {
                    return
                }

                if respectCooldown {
                    self.manualProbeCooldownUntil = ProcessInfo.processInfo.systemUptime + Self.logWarningCooldown
                }

                if case .ok = outcome {
                    if !self.tunHealthy {
                        self.verifyTunHealthBeforeManualReady(configGen: configGen, netGen: netGen)
                        return
                    }

                    self.networkConfirmedOnCurrentGen = true
                    self.linkState = .ready
                    self.manualBackoffStep = 0
                    self.cancelManualBackoffTimer()
                    self.syncSnapshot()
                    return
                }

                if !self.networkConfirmedOnCurrentGen {
                    self.linkState = .waiting
                    self.syncSnapshot()
                    self.scheduleManualBackoff(configGen: configGen, netGen: netGen)
                }
            }
        }
    }

    /// 手动单节点探活通过但 TUN/DNS 尚未标绿时，先做一次本地路由与 fake-ip 复核。
    private func verifyTunHealthBeforeManualReady(configGen: Int, netGen: Int) {
        runTunHealthProbe(configGen: configGen, netGen: netGen) { service, routeIface, dnsOk, checkGen in
            guard service.child > 0,
                  service.activePlan == nil,
                  service.manualRelayName != nil,
                  service.configGeneration == configGen,
                  service.networkGeneration == netGen,
                  service.tunCheckGeneration == checkGen,
                  service.linkState != .tunConflict,
                  service.linkState != .offline,
                  service.currentHasPhysicalIPv4() else {
                return
            }

            if service.isConflictingUtunInterface(routeIface) {
                service.cancelAllProbesAndTimers()
                service.tunHealthy = false
                service.linkState = .tunConflict
                service.syncSnapshot()
                return
            }

            if routeIface == "utun78" && dnsOk {
                service.tunHealthy = true
                service.networkConfirmedOnCurrentGen = true
                service.linkState = .ready
                service.manualBackoffStep = 0
                service.cancelManualBackoffTimer()
                service.syncSnapshot()
                return
            }

            service.enterTunWaitingState(configGen: configGen, netGen: netGen)
        }
    }

    /// 安排手动模式单节点指数退避复测（2s → 5s → 10s → 20s → 40s → 60s ±20%）。
    private func scheduleManualBackoff(configGen: Int, netGen: Int) {
        cancelManualBackoffTimer()
        let index = min(manualBackoffStep, Self.manualBackoffSchedule.count - 1)
        let delay = Self.manualBackoffSchedule[index] * Double.random(in: 0.8...1.2)
        manualBackoffStep = min(manualBackoffStep + 1, Self.manualBackoffSchedule.count - 1)

        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + delay)
        timer.setEventHandler { [weak self] in
            self?.runManualBackoffTick(configGen: configGen, netGen: netGen)
        }
        timer.resume()
        manualBackoffTimer = timer
    }

    private func cancelManualBackoffTimer() {
        manualBackoffTimer?.cancel()
        manualBackoffTimer = nil
    }

    /// 执行一轮手动模式单节点退避复测；无物理 IPv4 或冲突态时直接中止。
    private func runManualBackoffTick(configGen: Int, netGen: Int) {
        cancelManualBackoffTimer()
        guard child > 0,
              activePlan == nil,
              configGeneration == configGen,
              networkGeneration == netGen,
              linkState != .offline,
              linkState != .tunConflict,
              let relayName = manualRelayName,
              !singleRecheckInProgress,
              currentHasPhysicalIPv4() else {
            return
        }

        triggerManualRelayProbe(
            relayName: relayName,
            configGen: configGen,
            netGen: netGen,
            respectCooldown: false
        )
    }

    /// 处理手动重检，支持退出 TUN 冲突、重载异常 TUN、手动单节点复测与自动模式重选。
    private func handleManualRecheck() {
        guard child > 0 else {
            return
        }

        if linkState == .tunConflict {
            guard !isConflictingUtunInterface(routeInterface()) else {
                return
            }

            startTunRecoveryCheck()
            return
        }

        if linkState == .waiting && !tunHealthy {
            startTunRecoveryCheck()
            return
        }

        if linkState == .offline || linkState == .recovering {
            return
        }

        guard let plan = activePlan else {
            guard currentHasPhysicalIPv4(), let relayName = manualRelayName else {
                return
            }

            if linkState == .waiting {
                cancelManualBackoffTimer()
                manualBackoffStep = 0
                triggerManualRelayProbe(
                    relayName: relayName,
                    configGen: configGeneration,
                    netGen: networkGeneration,
                    respectCooldown: false
                )
                return
            }

            if linkState == .ready {
                triggerManualRelayProbe(
                    relayName: relayName,
                    configGen: configGeneration,
                    netGen: networkGeneration,
                    respectCooldown: true
                )
            }
            return
        }

        // 不可用期小批退避探测在途时先取消该批，转入下方统一全池重探路径。
        if autoState == .unavailable && searchInProgress {
            activeSearchCancel?.cancelAll()
            activeSearchCancel = nil
            searchInProgress = false
        }

        guard autoState != .probing, !searchInProgress, syncSelectionIfNeeded(plan: plan) else {
            return
        }

        if let current = selectedCandidate, !pendingPrimarySearch {
            triggerActiveNodeRecheck(candidate: current, respectCooldown: true)
            return
        }

        // 手动重探立即执行，若结果仍无法确认，沿用当前网络代次的退避进度。
        resetUnavailableBackoffState()
        autoState = .probing
        activeDelayMs = nil
        syncSnapshot()

        launchPoolSearch(
            plan: plan,
            configGen: configGeneration,
            netGen: networkGeneration,
            currentCandidate: selectedCandidate,
            preFailedInternalName: nil
        )
    }

    /// 受理用户手动点击「重新检测」触发的最低延迟寻优：按主机场优先 16 并发全量搜索并在 ≤ 20 ms 时早停。
    private func handleManualFastestReselect() {
        guard child > 0,
              let plan = activePlan,
              currentHasPhysicalIPv4(),
              linkState == .ready,
              tunHealthy else {
            return
        }

        // 同代次手动寻优已在途时直接复用当前序号，避免并发重复扫池。
        if manualReselectStatus == .running && searchInProgress {
            return
        }

        // 抢占在途普通探测、单点复测与退避任务；主动点击不受 15 秒日志告警冷却限制。
        activeSearchCancel?.cancelAll()
        activeSearchCancel = nil
        cancelKeepaliveTimer()
        cancelBackoffTimer()
        searchInProgress = false
        singleRecheckInProgress = false

        // 控制写入结果待同步时先核实内核当前选择，回读失败则保留现状不中断连接。
        if needsControlSync && !syncSelectionIfNeeded(plan: plan) {
            manualReselectSeq += 1
            manualReselectStatus = .fallbackKept
            manualReselectIncomplete = false
            syncSnapshot()
            return
        }

        let previousCandidate = selectedCandidate
        let previousState = autoState
        let previousDelayMs = activeDelayMs
        let hadHealthyPrevious = previousCandidate != nil && (previousState == .ready || previousState == .degraded)

        // 已有健康节点时保留当前转发与界面展示，仅在原本无可用节点时进入 probing。
        if !hadHealthyPrevious {
            resetUnavailableBackoffState()
            autoState = .probing
            activeDelayMs = nil
        }

        manualReselectSeq += 1
        let seq = manualReselectSeq
        manualReselectStatus = .running
        manualReselectIncomplete = false
        syncSnapshot()

        launchManualFastestSearch(
            plan: plan,
            configGen: configGeneration,
            netGen: networkGeneration,
            reselectSeq: seq,
            previousCandidate: previousCandidate,
            previousState: previousState,
            previousDelayMs: previousDelayMs,
            hadHealthyPrevious: hadHealthyPrevious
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
            if !networkConfirmedOnCurrentGen {
                linkState = .waiting
            }
            syncSnapshot()
            scheduleUnknownRetry(configGen: configGeneration, netGen: networkGeneration)
            return false
        }
    }

    /// 安排 `keepaliveTimer` 触发单点保活或 `unknown` 状态退避复测。
    /// - Parameters:
    ///   - configGen: 定时器绑定的配置代次。
    ///   - netGen: 定时器绑定的物理网络代次。
    ///   - delay: 距下次触发的秒数，默认使用 60 秒稳态保活间隔。
    private func scheduleKeepaliveTimer(configGen: Int, netGen: Int, delay: TimeInterval = keepaliveInterval) {
        cancelKeepaliveTimer()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + delay)
        timer.setEventHandler { [weak self] in
            self?.runKeepaliveTick(configGen: configGen, netGen: netGen)
        }
        timer.resume()
        keepaliveTimer = timer
    }

    /// 安排 `unknown` 状态的短退避复测（5s → 15s → 30s → 60s），避免偶发控制口超时让界面停在待确认 60 秒。
    /// - Parameters:
    ///   - configGen: 定时器绑定的配置代次。
    ///   - netGen: 定时器绑定的物理网络代次。
    private func scheduleUnknownRetry(configGen: Int, netGen: Int) {
        let index = min(unknownRetryStep, Self.unknownRetrySchedule.count - 1)
        let delay = Self.unknownRetrySchedule[index]
        unknownRetryStep = min(unknownRetryStep + 1, Self.unknownRetrySchedule.count - 1)
        scheduleKeepaliveTimer(configGen: configGen, netGen: netGen, delay: delay)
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
        guard child > 0,
              configGeneration == configGen,
              networkGeneration == netGen,
              linkState != .offline,
              linkState != .tunConflict,
              let plan = activePlan else {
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
                preFailedInternalName: nil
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
                      self.activePlan == plan,
                      self.activeSearchCancel === probeCancel else {
                    return
                }

                self.singleRecheckInProgress = false
                self.activeSearchCancel = nil

                guard self.linkState != .tunConflict,
                      self.linkState != .offline,
                      self.selectedCandidate == candidate else {
                    return
                }

                switch outcome {
                case .ok(let delay):
                    // 只要当前节点在 1...5000 ms 内可用即保留，仅刷新延迟和状态，不递增 selection_version。
                    self.activeDelayMs = delay
                    self.autoState = delay <= autoDelayThresholdMilliseconds ? .ready : .degraded
                    self.unknownRetryStep = 0
                    if respectCooldown {
                        self.logWarningCooldownUntil = ProcessInfo.processInfo.systemUptime + Self.logWarningCooldown
                    }
                    self.syncSnapshot()
                    self.scheduleKeepaliveTimer(configGen: expectedGen, netGen: expectedNetGen)

                case .failed:
                    // 当前节点返回 503/504 只触发重选。整池仍可能是 unknown，此时不能把退避重置到 5 秒。
                    self.autoState = .probing
                    self.activeDelayMs = nil
                    self.syncSnapshot()

                    self.launchPoolSearch(
                        plan: plan,
                        configGen: expectedGen,
                        netGen: expectedNetGen,
                        currentCandidate: candidate,
                        preFailedInternalName: candidate.internalName
                    )

                case .unknown:
                    // 控制异常或本机 curl 超时不直接切 REJECT，保留当前线路并按短退避继续单点复测。
                    self.autoState = .unknown
                    if respectCooldown {
                        self.logWarningCooldownUntil = ProcessInfo.processInfo.systemUptime + Self.logWarningCooldown
                    }
                    self.syncSnapshot()
                    self.scheduleUnknownRetry(configGen: expectedGen, netGen: expectedNetGen)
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
              linkState != .offline,
              linkState != .tunConflict,
              autoState == .unavailable,
              !searchInProgress,
              let plan = activePlan else {
            return
        }

        // 物理无网时中止退避探测且不重排下一轮，静待 SCDynamicStore 在线回调恢复。
        guard currentHasPhysicalIPv4() else {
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
                      self.autoState == .unavailable,
                      self.activeSearchCancel === probeCancel else {
                    return
                }

                self.searchInProgress = false
                self.activeSearchCancel = nil

                // 批次探测期间若物理网络离线，丢弃本轮结果且不重排退避，避免污染失败集合。
                guard self.currentHasPhysicalIPv4() else {
                    return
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

    /// 按主机场优先顺序依次搜索主池与（仅主池全明确失败时的）备用池。
    /// - Parameters:
    ///   - plan: 当前配置代次的自动选点拓扑。
    ///   - currentCandidate: 当前已确认的活动候选。
    ///   - preFailedInternalName: 本轮开始前已明确判死的节点内部名。
    ///   - secret: 内核控制令牌。
    ///   - socket: 内核私有 Unix 套接字路径。
    ///   - searchCancel: 本轮整次搜索的取消组。
    ///   - policy: 并发度、早停阈值、切换门槛与并列规则。
    ///   - deadline: 可选的单调时钟硬截止时间（`systemUptime`）。
    /// - Returns: 主备两级搜索的汇总结果。
    private func searchPrimaryThenBackup(
        plan: AutoRelayPlan,
        currentCandidate: AutoRelayCandidate?,
        preFailedInternalName: String?,
        secret: String,
        socket: String,
        searchCancel: CancellableProcessGroup,
        policy: PoolSearchPolicy = .standard,
        deadline: TimeInterval? = nil
    ) -> TwoPoolSearchOutcome {
        var result = TwoPoolSearchOutcome()
        let primaryFocus = (currentCandidate?.isBackup == false && currentCandidate?.internalName != preFailedInternalName)
            ? currentCandidate
            : nil
        let primaryOutcome = searchPool(
            plan.primaryCandidates,
            preferredFirst: primaryFocus,
            preFailedInternalName: preFailedInternalName,
            secret: secret,
            socket: socket,
            searchCancel: searchCancel,
            policy: policy,
            deadline: deadline
        )

        switch primaryOutcome {
        case .acceptable(let candidate, let delay):
            result.winner = (candidate, delay)
            return result
        case .bestSlow(let candidate, let delay, let incomplete):
            result.winner = (candidate, delay)
            result.incomplete = incomplete
            return result
        case .incompleteUnknown(let failed):
            result.endedUnknown = true
            result.preferredExplicitlyFailed = failed
            return result
        case .allFailed:
            // 主池全部候选明确返回 503/504 后，才按同策略搜索备用池。
            if primaryFocus != nil {
                result.preferredExplicitlyFailed = true
            }
        }

        let backupFocus = (currentCandidate?.isBackup == true && currentCandidate?.internalName != preFailedInternalName)
            ? currentCandidate
            : nil
        let backupOutcome = searchPool(
            plan.backupCandidates,
            preferredFirst: backupFocus,
            preFailedInternalName: preFailedInternalName,
            secret: secret,
            socket: socket,
            searchCancel: searchCancel,
            policy: policy,
            deadline: deadline
        )

        switch backupOutcome {
        case .acceptable(let candidate, let delay):
            result.winner = (candidate, delay)
        case .bestSlow(let candidate, let delay, let incomplete):
            result.winner = (candidate, delay)
            result.incomplete = incomplete
        case .allFailed:
            result.allCandidatesFailed = true
        case .incompleteUnknown(let failed):
            result.endedUnknown = true
            if backupFocus != nil {
                result.preferredExplicitlyFailed = failed
            }
        }

        return result
    }

    /// 启动一次主机场优先的异步按需搜索，在确认目标前不改动内核当前选择。
    private func launchPoolSearch(
        plan: AutoRelayPlan,
        configGen: Int,
        netGen: Int,
        currentCandidate: AutoRelayCandidate?,
        preFailedInternalName: String?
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

            let outcome = self.searchPrimaryThenBackup(
                plan: plan,
                currentCandidate: currentCandidate,
                preFailedInternalName: preFailedInternalName,
                secret: secret,
                socket: socket,
                searchCancel: searchCancel
            )

            self.queue.async {
                guard self.child > 0,
                      self.configGeneration == configGen,
                      self.networkGeneration == netGen,
                      self.activePlan == plan,
                      self.activeSearchCancel === searchCancel else {
                    return
                }

                self.searchInProgress = false
                self.activeSearchCancel = nil

                guard self.linkState != .tunConflict, self.linkState != .offline else {
                    return
                }

                if let winner = outcome.winner {
                    self.applySelectedCandidate(
                        winner.candidate,
                        delayMs: winner.delayMs,
                        plan: plan,
                        configGen: configGen,
                        netGen: netGen
                    )
                    return
                }

                if outcome.allCandidatesFailed {
                    // 搜索返回全败后若已离线，放弃切换 REJECT，避免把无网误记为节点全失效。
                    guard self.currentHasPhysicalIPv4() else {
                        return
                    }

                    self.applyRejectBlock(plan: plan, configGen: configGen, netGen: netGen)
                    return
                }

                if outcome.endedUnknown {
                    // 暴露 unknown 供首次启动回滚，同时按短退避重探，防止非等待回滚永久停在 REJECT。
                    self.autoState = .unknown
                    if !self.networkConfirmedOnCurrentGen && self.currentHasPhysicalIPv4() {
                        self.linkState = .waiting
                    }
                    self.syncSnapshot()
                    self.scheduleUnknownRetry(configGen: configGen, netGen: netGen)
                }
            }
        }
    }

    /// 启动一次用户手动触发的主机场优先最低延迟寻优，异常或硬预算耗尽时保留原可用节点不中断连接。
    /// - Parameters:
    ///   - plan: 当前配置代次的自动选点拓扑。
    ///   - configGen: 当前配置代次编号。
    ///   - netGen: 当前物理网络代次编号。
    ///   - reselectSeq: 本轮手动寻优的递增序号。
    ///   - previousCandidate: 启动寻优前已确认的活动候选。
    ///   - previousState: 启动寻优前的自动选点状态。
    ///   - previousDelayMs: 启动寻优前的活动节点延迟。
    ///   - hadHealthyPrevious: 启动前是否已持有 `ready` 或 `degraded` 健康节点。
    private func launchManualFastestSearch(
        plan: AutoRelayPlan,
        configGen: Int,
        netGen: Int,
        reselectSeq: Int,
        previousCandidate: AutoRelayCandidate?,
        previousState: AutoRelayState,
        previousDelayMs: Int?,
        hadHealthyPrevious: Bool
    ) {
        let searchCancel = CancellableProcessGroup()
        activeSearchCancel = searchCancel
        searchInProgress = true

        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path
        let policy = PoolSearchPolicy.manualFastest
        let deadline = policy.hardBudgetSeconds.map { ProcessInfo.processInfo.systemUptime + $0 }

        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }

            let outcome = self.searchPrimaryThenBackup(
                plan: plan,
                currentCandidate: previousCandidate,
                preFailedInternalName: nil,
                secret: secret,
                socket: socket,
                searchCancel: searchCancel,
                policy: policy,
                deadline: deadline
            )

            self.queue.async {
                guard self.child > 0,
                      self.configGeneration == configGen,
                      self.networkGeneration == netGen,
                      self.activePlan == plan,
                      self.manualReselectSeq == reselectSeq,
                      self.activeSearchCancel === searchCancel else {
                    return
                }

                self.searchInProgress = false
                self.activeSearchCancel = nil

                guard self.linkState != .tunConflict, self.linkState != .offline else {
                    if self.manualReselectStatus == .running {
                        self.manualReselectStatus = .cancelled
                        self.manualReselectIncomplete = false
                        self.syncSnapshot()
                    }
                    return
                }

                if let winner = outcome.winner {
                    // 在 applySelectedCandidate 的同一次 syncSnapshot 前写入终态，避免读快照出现中间态。
                    self.applySelectedCandidate(
                        winner.candidate,
                        delayMs: winner.delayMs,
                        plan: plan,
                        configGen: configGen,
                        netGen: netGen,
                        preserveHealthyOnPreflightFailure: hadHealthyPrevious
                    ) { applyOutcome in
                        switch applyOutcome {
                        case .switched:
                            self.manualReselectStatus = .switched
                            self.manualReselectIncomplete = outcome.incomplete
                        case .kept:
                            self.manualReselectStatus = .kept
                            self.manualReselectIncomplete = outcome.incomplete
                        case .writeFailedPreserved, .writeFailedUnknown:
                            self.manualReselectStatus = .fallbackKept
                            self.manualReselectIncomplete = false
                        }
                    }
                    if self.manualReselectStatus == .running {
                        self.manualReselectStatus = .cancelled
                        self.manualReselectIncomplete = false
                        self.syncSnapshot()
                    }
                    return
                }

                if outcome.allCandidatesFailed {
                    let blocked = self.applyRejectBlock(plan: plan, configGen: configGen, netGen: netGen) { didBlock in
                        self.manualReselectStatus = didBlock ? .unavailable : .fallbackKept
                        self.manualReselectIncomplete = false
                    }
                    // 防抖窗口内物理 IPv4 刚掉线会使前置门控跳过回调，需取消本轮并恢复保活/短退避定时器避免卡在 running 或孤立 probing。
                    if !blocked && self.manualReselectStatus == .running {
                        if self.autoState == .probing {
                            self.autoState = .unknown
                            self.scheduleUnknownRetry(configGen: configGen, netGen: netGen)
                        } else if hadHealthyPrevious {
                            self.scheduleKeepaliveTimer(configGen: configGen, netGen: netGen)
                        }
                        self.manualReselectStatus = .cancelled
                        self.manualReselectIncomplete = false
                        self.syncSnapshot()
                    }
                    return
                }

                if outcome.endedUnknown {
                    // 寻优期间无可靠可用结果时绝不切 REJECT；原节点健康且未明确失败时完整保留原线路。
                    if hadHealthyPrevious && !outcome.preferredExplicitlyFailed, let previousCandidate {
                        self.selectedCandidate = previousCandidate
                        self.autoState = previousState
                        self.activeDelayMs = previousDelayMs
                        self.manualReselectStatus = .fallbackKept
                        self.manualReselectIncomplete = false
                        self.syncSnapshot()
                        self.scheduleKeepaliveTimer(configGen: configGen, netGen: netGen)
                        return
                    }

                    self.autoState = .unknown
                    if !self.networkConfirmedOnCurrentGen && self.currentHasPhysicalIPv4() {
                        self.linkState = .waiting
                    }
                    self.manualReselectStatus = .fallbackKept
                    self.manualReselectIncomplete = false
                    self.syncSnapshot()
                    self.scheduleUnknownRetry(configGen: configGen, netGen: netGen)
                }
            }
        }
    }

    /// 比较新候选是否优于当前已记录候选：延迟更低优先，并列时按策略优先保留当前节点或取顺序更前者。
    /// - Parameters:
    ///   - candidate: 新测出延迟的候选节点。
    ///   - delay: 新候选本次探测延迟（毫秒）。
    ///   - currentBest: 已记录的最优候选及延迟。
    ///   - preferredFirst: 属于本池的当前活动节点。
    ///   - preferCurrentOnTie: 同延迟时是否优先保留 `preferredFirst`。
    /// - Returns: 新候选更优时为 true。
    private func isBetterAutoCandidate(
        _ candidate: AutoRelayCandidate,
        delay: Int,
        than currentBest: (candidate: AutoRelayCandidate, delayMs: Int)?,
        preferredFirst: AutoRelayCandidate?,
        preferCurrentOnTie: Bool
    ) -> Bool {
        guard let currentBest else {
            return true
        }

        if delay != currentBest.delayMs {
            return delay < currentBest.delayMs
        }

        if preferCurrentOnTie, let preferredFirst {
            if candidate == preferredFirst {
                return true
            }

            if currentBest.candidate == preferredFirst {
                return false
            }
        }

        return candidate.order < currentBest.candidate.order
    }

    /// 按给定策略并发探测单池候选，支持常规按需早停与手动 16 并发 20 ms 早停及硬预算收口。
    /// - Parameters:
    ///   - candidates: 本池待测候选列表（按订阅顺序）。
    ///   - preferredFirst: 属于本池且未判死的当前活动节点，排在探测首位。
    ///   - preFailedInternalName: 本轮开始前已明确判死的节点内部名。
    ///   - secret: 内核控制令牌。
    ///   - socket: 内核私有 Unix 套接字路径。
    ///   - searchCancel: 本轮整次搜索的取消组。
    ///   - policy: 并发度、早停阈值、切换门槛与并列规则。
    ///   - deadline: 可选的单调时钟硬截止时间（`systemUptime`）。
    /// - Returns: 本池搜索收敛结果。
    private func searchPool(
        _ candidates: [AutoRelayCandidate],
        preferredFirst: AutoRelayCandidate?,
        preFailedInternalName: String?,
        secret: String,
        socket: String,
        searchCancel: CancellableProcessGroup,
        policy: PoolSearchPolicy = .standard,
        deadline: TimeInterval? = nil
    ) -> PoolSearchResult {
        if candidates.isEmpty {
            return .allFailed
        }

        // 当前活动节点属于本池且未判死时排在首位，便于第一时间拿到其实时延迟基准。
        var ordered: [AutoRelayCandidate] = []
        if let preferredFirst, candidates.contains(preferredFirst) {
            ordered.append(preferredFirst)
        }
        for candidate in candidates {
            if candidate.internalName == preFailedInternalName || candidate == preferredFirst {
                continue
            }
            ordered.append(candidate)
        }

        if ordered.isEmpty {
            return .allFailed
        }

        var index = 0
        var batchNumber = 0
        var nextBatchSize = policy.initialBatchSize
        var bestSlow: (candidate: AutoRelayCandidate, delayMs: Int)?
        var preferredDelayMs: Int?
        var preferredExplicitlyFailed = false
        var sawUnknown = false
        var deadlineReached = false

        while index < ordered.count {
            if searchCancel.isCancelled || !currentHasPhysicalIPv4() {
                return .incompleteUnknown(preferredExplicitlyFailed: preferredExplicitlyFailed)
            }

            if let deadline, ProcessInfo.processInfo.systemUptime >= deadline {
                deadlineReached = true
                break
            }

            let size = min(nextBatchSize, ordered.count - index)
            let batch = Array(ordered[index..<(index + size)])
            index += size
            batchNumber += 1

            let batchCancel = CancellableProcessGroup()
            var deadlineTimer: DispatchSourceTimer?
            if let deadline {
                let remaining = deadline - ProcessInfo.processInfo.systemUptime
                if remaining <= 0 {
                    deadlineReached = true
                    break
                }

                // 使用独立定时器队列在硬预算到期时取消本批 curl，早停后取消可立即释放闭包引用。
                let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
                timer.schedule(deadline: .now() + remaining)
                timer.setEventHandler { batchCancel.cancelAll() }
                timer.resume()
                deadlineTimer = timer
            }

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
                    if case .ok(let delay) = outcome, delay <= policy.earlyStopDelayMs {
                        batchCancel.cancelAll()
                    }
                }
            }
            group.wait()
            deadlineTimer?.cancel()

            if searchCancel.isCancelled || !currentHasPhysicalIPv4() {
                return .incompleteUnknown(preferredExplicitlyFailed: preferredExplicitlyFailed)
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

                    if delay <= policy.earlyStopDelayMs {
                        if isBetterAutoCandidate(
                            candidate,
                            delay: delay,
                            than: bestAcceptable,
                            preferredFirst: preferredFirst,
                            preferCurrentOnTie: policy.preferCurrentOnTie
                        ) {
                            bestAcceptable = (candidate, delay)
                        }
                        continue
                    }

                    if isBetterAutoCandidate(
                        candidate,
                        delay: delay,
                        than: bestSlow,
                        preferredFirst: preferredFirst,
                        preferCurrentOnTie: policy.preferCurrentOnTie
                    ) {
                        bestSlow = (candidate, delay)
                    }

                case .failed:
                    if candidate == preferredFirst {
                        preferredExplicitlyFailed = true
                    }

                case .unknown:
                    batchAllExplicitFailed = false
                    sawUnknown = true
                }
            }

            if let acceptable = bestAcceptable {
                return .acceptable(candidate: acceptable.candidate, delayMs: acceptable.delayMs)
            }

            if let deadline, ProcessInfo.processInfo.systemUptime >= deadline {
                deadlineReached = true
                break
            }

            if policy.adaptiveBatchSizing {
                // 常规模式首轮从 1 升至 4；4/16 批次全明确失败（503/504）升至 16，否则保持或回落 4 并发。
                nextBatchSize = (batchNumber > 1 && batchAllExplicitFailed) ? 16 : 4
            }
        }

        if let slow = bestSlow {
            let incomplete = sawUnknown || deadlineReached
            // 仅在配置了同池切换门槛时避免小幅抖动频繁换线；手动寻优门槛为 0，只要更低即切。
            if policy.samePoolSwitchMarginMs > 0,
               let current = preferredFirst,
               let currentDelay = preferredDelayMs,
               current != slow.candidate {
                if (currentDelay - slow.delayMs) < policy.samePoolSwitchMarginMs {
                    return .bestSlow(candidate: current, delayMs: currentDelay, incomplete: incomplete)
                }
            }

            return .bestSlow(candidate: slow.candidate, delayMs: slow.delayMs, incomplete: incomplete)
        }

        // 硬预算提前终止时存在未测候选，不能按全明确失败处理，须走 unknown 保留原节点。
        if sawUnknown || deadlineReached {
            return .incompleteUnknown(preferredExplicitlyFailed: preferredExplicitlyFailed)
        }

        return .allFailed
    }

    /// 遵循先内层后外层及回读确认顺序切换目标节点，确认成功后更新摘要并启动 60 秒保活。
    /// - Parameters:
    ///   - target: 本轮选中的目标候选节点。
    ///   - delayMs: 目标节点本次探测延迟（毫秒）。
    ///   - plan: 当前配置代次的自动选点拓扑。
    ///   - configGen: 当前配置代次编号。
    ///   - netGen: 当前物理网络代次编号。
    ///   - preserveHealthyOnPreflightFailure: 为真且在首次内核写入前即读失败时，保留原健康状态不置 `unknown`。
    ///   - onBeforeSync: 可选回调，在写入最终快照前同步更新调用方关联状态。
    /// - Returns: 本次应用是实际切换、保持原节点还是写入异常。
    @discardableResult
    private func applySelectedCandidate(
        _ target: AutoRelayCandidate,
        delayMs: Int,
        plan: AutoRelayPlan,
        configGen: Int,
        netGen: Int,
        preserveHealthyOnPreflightFailure: Bool = false,
        onBeforeSync: ((CandidateApplyOutcome) -> Void)? = nil
    ) -> CandidateApplyOutcome {
        guard child > 0,
              configGeneration == configGen,
              networkGeneration == netGen,
              linkState != .tunConflict,
              activePlan == plan else {
            return .writeFailedPreserved
        }

        let secret = controllerSecret
        let socket = runtime.appendingPathComponent("controller.sock").path
        var didMutateCore = false

        do {
            let before = try fetchCoreProxies(secret: secret, socket: socket)
            try validateCoreTopology(proxies: before, plan: plan)

            let outerBefore = before[plan.outerGroupName]?["now"] as? String ?? ""
            let innerBefore = before[outerBefore]?["now"] as? String ?? ""
            let targetInnerBefore = before[target.groupName]?["now"] as? String ?? ""

            if outerBefore == target.groupName {
                // 同子组换节点只改该子组，已选中时省略写入。
                if targetInnerBefore != target.internalName {
                    didMutateCore = true
                    try putCoreProxySelection(group: target.groupName, target: target.internalName, plan: plan, secret: secret, socket: socket)
                }
            } else {
                // 跨子组或从 REJECT 恢复时先预选目标子组并回读确认，再切外层。
                if targetInnerBefore != target.internalName {
                    didMutateCore = true
                    try putCoreProxySelection(group: target.groupName, target: target.internalName, plan: plan, secret: secret, socket: socket)
                    let mid = try fetchCoreProxies(secret: secret, socket: socket)
                    try validateCoreTopology(proxies: mid, plan: plan)
                    guard mid[target.groupName]?["now"] as? String == target.internalName else {
                        throw NetworkFailure.message("目标子组切换回读不一致。")
                    }
                }

                didMutateCore = true
                try putCoreProxySelection(group: plan.outerGroupName, target: target.groupName, plan: plan, secret: secret, socket: socket)
            }

            // 仅在发过 PUT 后再回读核验；未改内核时直接沿用前置已校验快照。
            let after = didMutateCore ? try fetchCoreProxies(secret: secret, socket: socket) : before
            if didMutateCore {
                try validateCoreTopology(proxies: after, plan: plan)
            }

            guard after[plan.outerGroupName]?["now"] as? String == target.groupName,
                  after[target.groupName]?["now"] as? String == target.internalName else {
                throw NetworkFailure.message("中转切换回读未匹配目标链路。")
            }

            let pathChanged = (outerBefore != target.groupName) || (innerBefore != target.internalName)
            if pathChanged {
                selectionVersion += 1
            }

            let outcome: CandidateApplyOutcome = pathChanged ? .switched : .kept
            selectedCandidate = target
            activeDelayMs = delayMs
            autoState = delayMs <= autoDelayThresholdMilliseconds ? .ready : .degraded
            networkConfirmedOnCurrentGen = true
            linkState = .ready
            tunHealthy = true
            pendingPrimarySearch = false
            needsControlSync = false
            unknownRetryStep = 0
            resetUnavailableBackoffState()
            onBeforeSync?(outcome)
            syncSnapshot()
            scheduleKeepaliveTimer(configGen: configGen, netGen: netGen)
            return outcome
        } catch {
            // 尚未发出任何 PUT 且调用方要求保留原健康节点时，直接维持当前节点与保活计时。
            if !didMutateCore,
               preserveHealthyOnPreflightFailure,
               selectedCandidate != nil,
               (autoState == .ready || autoState == .degraded) {
                onBeforeSync?(.writeFailedPreserved)
                syncSnapshot()
                scheduleKeepaliveTimer(configGen: configGen, netGen: netGen)
                return .writeFailedPreserved
            }

            // 写入超时可能已在内核生效，标记待同步并暴露 unknown，下一轮按短退避先读取真实状态。
            autoState = .unknown
            if !networkConfirmedOnCurrentGen {
                linkState = .waiting
            }
            needsControlSync = true
            onBeforeSync?(.writeFailedUnknown)
            syncSnapshot()
            scheduleUnknownRetry(configGen: configGen, netGen: netGen)
            return .writeFailedUnknown
        }
    }

    /// 全部候选明确失败后将外层切至 REJECT 并回读确认，然后进入退避恢复周期。
    /// - Parameters:
    ///   - plan: 当前配置代次的自动选点拓扑。
    ///   - configGen: 当前配置代次编号。
    ///   - netGen: 当前物理网络代次编号。
    ///   - onBeforeSync: 可选回调，在写入最终快照前同步更新调用方关联状态。
    /// - Returns: 已成功切换并回读确认 REJECT 时为 true，写入或回读异常时为 false。
    @discardableResult
    private func applyRejectBlock(
        plan: AutoRelayPlan,
        configGen: Int,
        netGen: Int,
        onBeforeSync: ((Bool) -> Void)? = nil
    ) -> Bool {
        guard child > 0,
              configGeneration == configGen,
              networkGeneration == netGen,
              linkState != .tunConflict,
              activePlan == plan,
              currentHasPhysicalIPv4() else {
            return false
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
            // 仅在当前网络代次尚未确认通网时保持等待态，同网稳态故障保留 ready 以触发既有告警。
            if !networkConfirmedOnCurrentGen {
                linkState = .waiting
            }
            pendingPrimarySearch = false
            needsControlSync = false
            unknownRetryStep = 0
            resetUnavailableBackoffState()
            cancelKeepaliveTimer()
            onBeforeSync?(true)
            syncSnapshot()
            scheduleUnavailableBackoff(configGen: configGen, netGen: netGen)
            return true
        } catch {
            // 阻断写入失败绝不声称 unavailable，暴露 unknown 待下一轮短退避复核。
            autoState = .unknown
            if !networkConfirmedOnCurrentGen {
                linkState = .waiting
            }
            needsControlSync = true
            onBeforeSync?(false)
            syncSnapshot()
            scheduleUnknownRetry(configGen: configGen, netGen: netGen)
            return false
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
                // 外层和内层循环均显式排干自动释放池，避免 GCD 常驻循环持续累积 Foundation 临时对象。
                let shouldContinue = autoreleasepool { () -> Bool in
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
                        return self.sleepCancellable(seconds: 2.0, cancelGroup: cancelGroup)
                    }

                    // 分块读取流式日志并限制单行缓冲上限，防止异常长行导致内存持续增长。
                    let reader = outputPipe.fileHandleForReading
                    var buffer = Data()
                    var droppingOversizedLine = false

                    while !cancelGroup.isCancelled {
                        let hasMore = autoreleasepool { () -> Bool in
                            let chunk = reader.availableData
                            if chunk.isEmpty {
                                return false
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

                            return true
                        }

                        if !hasMore {
                            break
                        }
                    }

                    if task.isRunning {
                        kill(task.processIdentifier, SIGKILL)
                    }
                    task.waitUntilExit()
                    cancelGroup.unregister(task)

                    return self.sleepCancellable(seconds: 2.0, cancelGroup: cancelGroup)
                }

                if !shouldContinue {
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
                  self.linkState == .ready,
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

    /// 仅读取系统为指定目的地选择的出口，不发送业务报文。
    /// - Parameter target: 已校验的网关 IPv4、默认路由或既有 TUN 探活地址。
    /// - Returns: 路由接口名，查询失败或不可达时返回空字符串。
    func routeInterface(_ target: String = "1.1.1.1") -> String {
        let text = String(data: (try? command("/sbin/route", ["-n", "get", target], timeout: 2)) ?? Data(), encoding: .utf8) ?? ""
        guard !text.contains("REJECT"), !text.contains("BLACKHOLE") else { return "" }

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
        closeConnections(
            secret: active?["secret"] as? String ?? "",
            socket: runtime.appendingPathComponent("controller.sock").path
        )
    }

    /// 使用已捕获的控制凭证与套接字路径断开全部连接，供后台线程无竞态调用。
    /// - Parameters:
    ///   - secret: 控制器认证令牌。
    ///   - socket: 控制器 Unix 套接字路径。
    private func closeConnections(secret: String, socket: String) {
        let authHeader = Data("Authorization: Bearer \(secret)\n".utf8)
        _ = try? command(
            "/usr/bin/curl",
            ["-fsS", "--max-time", "3", "--unix-socket", socket,
             "--header", "@-", "-X", "DELETE", "http://localhost/connections"],
            input: authHeader,
            timeout: 4
        )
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

    /// 恢复特权服务持有的精确运行快照，禁止从客户端传入 hosts 或再次查询物理 DNS。
    /// - Parameter generation: 事务开始前的服务实例与配置代次。
    /// - Throws: 目标已过期或内核恢复失败时保留后端的待恢复记录。
    private func restoreRuntime(_ generation: String) throws {
        if currentAutoRelaySnapshot().configGenerationID == generation { return }
        guard let saved = gatewayRollback, saved.generation == generation else {
            throw NetworkFailure.message("网关运行快照已失效，未覆盖当前连接。")
        }

        try apply(saved.config, plan: saved.plan, gateways: saved.gateways, restoring: true)
    }

    /// 在发布新线路代次之前一并切换网关状态，恢复的快照在后台重新核对。
    /// - Parameters:
    ///   - config: 内核刚加载的配置。
    ///   - plan: 自动模式的选点计划，手动模式为空。
    ///   - session: 与运行配置对应的网关会话。
    ///   - restoring: 是否正在恢复先前运行的快照。
    ///   - rolledBackPrivateIPs: 被回滚配置此前发布过的私网 IP，供恢复后首次复核避开 10 秒旧缓存。
    /// - Throws: 自动选点默认阻断状态检查失败时中止激活。
    private func activateRuntime(_ config: [String: Any], plan: AutoRelayPlan?,
                                 session: VPNGatewaySession, restoring: Bool,
                                 rolledBackPrivateIPs: Set<String> = []) throws {
        gateways = session
        gateways.verified = !restoring && !session.addresses.isEmpty
        if restoring {
            gateways.checkAt = 0
            gateways.waitForReloadCache = !session.addresses.isEmpty
            gateways.stalePrivateIPs = rolledBackPrivateIPs
        } else {
            gateways.waitForReloadCache = false
            gateways.stalePrivateIPs.removeAll()
            if !session.addresses.isEmpty {
                // 非恢复路径已通过 verifyGatewayPaths；若原会话存在非变更类复查告警，立即安排后台复核物理 DNS。
                if !session.pending && !session.warning.isEmpty {
                    gateways.checkAt = 0
                }

                gateways.warning = session.pending ? "网关 IP 已变化，请更新网关地址或重新连接。" : ""
            }
        }

        guard let plan else {
            activateManualSession(config: config)
            return
        }

        try ensureDefaultRejectBlocked(plan: plan)
        startAutoRelaySession(plan: plan)
    }

    /// 应用内核配置并在原连接上保留一份可用的网关快照。
    /// - Parameters:
    ///   - config: 已校验并合并网关路由的受限配置。
    ///   - plan: 自动选点计划，手动模式为空。
    ///   - next: 与候选配置配对的网关会话。
    ///   - restoring: 恢复原配置时先还原绑定，DNS 和路由交给后台复核。
    /// - Throws: 候选校验、应用或路径核对失败时抛出错误。
    private func apply(_ config: [String: Any], plan: AutoRelayPlan?, gateways next: VPNGatewaySession,
                       restoring: Bool = false) throws {
        let candidate = try writeConfig(config, name: "candidate.json")
        _ = try command(core, ["-t", "-d", runtime.path, "-f", candidate.path])

        let oldGateways = gateways
        let previousPrivateIPs = privateIPs(in: oldGateways)
        var backup: GatewayRollback?
        if child > 0 {
            let previous = active
            let previousPlan = activePlan
            if let previous, !oldGateways.addresses.isEmpty || !next.addresses.isEmpty {
                backup = GatewayRollback(generation: currentAutoRelaySnapshot().configGenerationID,
                                         config: previous, plan: previousPlan, gateways: oldGateways)
            }

            // 重载前先作废旧代次并清理在途自动任务，避免旧写入与重载交错。
            activePlan = nil
            invalidateAutoRelaySession(resetToInactive: false)

            do {
                _ = try api("/configs?force=true", body: ["path": candidate.path])
                active = config
                try waitReady()
                if !restoring {
                    try verifyGatewayPaths(next, afterReload: true, previousPrivateIPs: previousPrivateIPs)
                }

                _ = try writeConfig(config, name: "active.json")
                if shouldCloseConnections(previous: previous, next: config) { closeConnections() }

                try activateRuntime(
                    config, plan: plan, session: next, restoring: restoring,
                    rolledBackPrivateIPs: restoring ? previousPrivateIPs : []
                )
            } catch {
                if let previous {
                    do {
                        let rollback = try writeConfig(previous, name: "rollback.json")
                        _ = try api("/configs?force=true", body: ["path": rollback.path])
                        active = previous
                        activePlan = nil
                        try waitReady()
                        _ = try writeConfig(previous, name: "active.json")
                        try activateRuntime(
                            previous, plan: previousPlan, session: oldGateways, restoring: true,
                            rolledBackPrivateIPs: privateIPs(in: next)
                        )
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
            invalidateAutoRelaySession(resetToInactive: true, sync: false)
            let path = try writeConfig(config, name: "active.json")
            try spawnCore(path); active = config

            do {
                try waitReady()
                try verifyGatewayPaths(next, afterReload: true)

                try activateRuntime(config, plan: plan, session: next, restoring: false)
            } catch {
                try? stop()
                throw error
            }
        }

        // 只在应用成功后替换快照。后端验证失败时仍能恢复此前的真实地址和路由。
        gatewayRollback = backup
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
    /// 停止内核并释放仅对本次连接有效的网关地址和回滚快照。
    func stop() throws {
        activePlan = nil
        invalidateAutoRelaySession(resetToInactive: true, sync: false)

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
        gateways = VPNGatewaySession()
        gatewayRollback = nil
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
