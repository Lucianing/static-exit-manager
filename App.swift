import SwiftUI
import Security
import UniformTypeIdentifiers
import Darwin

// 忽略管道断裂信号，避免取消在途 Python 子进程时写 stdin 触发 SIGPIPE 直接终止应用。
signal(SIGPIPE, SIG_IGN)

private func writeJSON(_ value: [String: Any]) {
    if let data = try? JSONSerialization.data(withJSONObject: value) {
        FileHandle.standardOutput.write(data)
    }
}

if CommandLine.arguments.contains("--keychain") {
    do {
        let input = FileHandle.standardInput.readDataToEndOfFile()
        guard let request = try JSONSerialization.jsonObject(with: input) as? [String: String],
              let id = request["id"], !id.isEmpty else {
            throw CocoaError(.coderInvalidValue)
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "StaticExitManager",
            kSecAttrAccount as String: id
        ]
        var result: [String: Any]
        switch request["action"] {
        case "delete":
            let status = SecItemDelete(query as CFDictionary)
            result = ["ok": status == errSecSuccess || status == errSecItemNotFound]
        case "set":
            let value = Data((request["password"] ?? "").utf8)
            var status = SecItemUpdate(query as CFDictionary, [kSecValueData: value] as CFDictionary)
            if status == errSecItemNotFound {
                var item = query
                item[kSecValueData as String] = value
                status = SecItemAdd(item as CFDictionary, nil)
            }
            result = ["ok": status == errSecSuccess]
        case "get":
            var item = query
            item[kSecReturnData as String] = true
            item[kSecMatchLimit as String] = kSecMatchLimitOne
            var value: CFTypeRef?
            let status = SecItemCopyMatching(item as CFDictionary, &value)
            result = ["ok": status == errSecSuccess,
                      "password": (value as? Data).flatMap { String(data: $0, encoding: .utf8) } ?? ""]
        default:
            result = ["ok": false, "error": "未知钥匙串操作。"]
        }
        writeJSON(result)
    } catch {
        writeJSON(["ok": false, "error": "钥匙串请求格式无效。"])
    }
    exit(0)
}

if CommandLine.arguments.contains("--service") {
    do {
        let data = FileHandle.standardInput.readDataToEndOfFile()
        guard let request = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw CocoaError(.coderInvalidValue)
        }
        writeJSON(serviceRequest(request))
    } catch {
        writeJSON(["ok": false, "error": "网络服务请求格式无效。"])
    }
    exit(0)
}

if CommandLine.arguments.contains("--service-status") {
    writeJSON(serviceRequest(["op": "status"]))
    exit(0)
}

struct ExitProfile: Identifiable, Decodable {
    var id: String
    var `protocol`: String
    var name: String
    var server: String
    var port: Int
    var username: String
    var expected: String
    var expired: String
    var address: String { "\(server):\(port)" }
    var expiryLabel: String { expired.isEmpty ? "未填写" : String(expired.prefix(10)) }
}

struct Subscription: Identifiable, Decodable {
    var uid: String
    var name: String
    var current: Bool?
    var updated_at: String?
    var usage: SubscriptionUsage?
    var id: String { uid }
}

struct SubscriptionUsage: Decodable {
    var used_bytes: Int64?
    var total_bytes: Int64?
    var expires_at: Int64?
    var status: String
    var source: String?
    var fetched_at: String?
    var reason: String?

    static func bytesLabel(_ bytes: Int64?) -> String {
        guard let bytes, bytes >= 0 else { return "未提供" }
        if bytes == 0 { return "0 B" }
        let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"]
        var value = Double(bytes), index = 0
        while value >= 1024 && index < units.count - 1 { value /= 1024; index += 1 }
        return String(format: index == 0 ? "%.0f %@" : "%.2f %@", value, units[index])
    }
    var usedLabel: String { Self.bytesLabel(used_bytes) }
    var totalLabel: String { Self.bytesLabel(total_bytes) }
    var expiryLabel: String {
        guard let expires_at, expires_at > 0 else { return "未提供期限" }
        let date = Date(timeIntervalSince1970: Double(expires_at))
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd"
        let suffix = date < Date() ? (status == "stale" ? " · 待核实" : " · 已到期") : ""
        return formatter.string(from: date) + suffix
    }
    var fullExpiryLabel: String {
        guard let expires_at, expires_at > 0 else { return "服务商未提供期限" }
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm zzz"
        return formatter.string(from: Date(timeIntervalSince1970: Double(expires_at)))
    }
    var fraction: Double? {
        guard let used_bytes, let total_bytes, total_bytes > 0 else { return nil }
        return min(max(Double(used_bytes) / Double(total_bytes), 0), 1)
    }
    var snapshotLabel: String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let date = fetched_at.flatMap { formatter.date(from: $0) ?? ISO8601DateFormatter().date(from: $0) }
        let time = date.map { $0.formatted(date: .abbreviated, time: .shortened) }
        if status == "stale" { return "历史数据" + (time.map { " · \($0)" } ?? "") }
        if let time { return "更新于 \(time)" }
        return "尚无用量数据"
    }
}

/// 线程安全保存待终止的单个后台子进程引用，供 `withTaskCancellationHandler` 即时发出 `SIGTERM`。
final class CancellableProcessBox: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var process: Process?

    /// 主线程投递进度前读取取消标记，子进程退出后管道内仍可能留有事件。
    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }

        return cancelled
    }

    /// 在持锁状态下核对取消标记并启动子进程，避免启动前取消窗口导致漏发 `SIGTERM`。
    /// - Parameter process: 待启动的子进程实例。
    /// - Returns: 未被取消且已启动时为 true；启动前已被取消返回 false。
    func start(_ process: Process) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if cancelled {
            return false
        }

        try process.run()
        self.process = process
        return true
    }

    /// 清除已完成子进程引用。
    func clear() {
        lock.lock()
        process = nil
        lock.unlock()
    }

    /// 标记取消并在子进程仍在运行时发送 `SIGTERM`。
    func cancel() {
        lock.lock()
        cancelled = true
        let running = process
        lock.unlock()

        if let running, running.isRunning {
            running.terminate()
        }
    }
}

/// 启动应用内置 Python 执行后端操作并返回 JSON 结果。
/// - Parameters:
///   - request: 传给 `backend.py` 的请求字典。
///   - terminateOnCancel: 任务取消时是否向该纯 Python 子进程发送 `SIGTERM`（仅用于不派生子内核的操作）。
/// - Returns: 后端返回的 JSON 字典，失败时包含 `ok: false` 与 `error`。
private func backendReply(_ request: [String: Any], terminateOnCancel: Bool = false) async -> [String: Any] {
    guard let data = try? JSONSerialization.data(withJSONObject: request),
          let executable = Bundle.main.executableURL?.path,
          let resources = Bundle.main.resourceURL else {
        return ["ok": false, "error": "无法读取应用后台，请重新安装完整应用。"]
    }

    let backend = resources.appendingPathComponent("backend.py").path
    // 使用应用内置的独立 Python；-I 隔离本机环境变量和用户包，-B 不在应用包内写缓存以免破坏签名。
    let python = resources.appendingPathComponent("python/bin/python3")
    let processBox = terminateOnCancel ? CancellableProcessBox() : nil

    let response = await withTaskCancellationHandler {
        await Task.detached { () -> Data in
            let task = Process()
            task.executableURL = python
            task.arguments = ["-I", "-B", backend, executable]
            let input = Pipe(), output = Pipe()
            task.standardInput = input
            task.standardOutput = output
            task.standardError = FileHandle.nullDevice

            defer { processBox?.clear() }

            var started = false
            do {
                _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
                if let processBox {
                    guard try processBox.start(task) else {
                        return Data("{\"ok\":false,\"error\":\"操作已取消。\"}".utf8)
                    }
                } else {
                    try task.run()
                }
                started = true

                // 使用抛错写入 API，避免子进程被 SIGTERM 提前关闭读端时触发不可捕获的 ObjC 异常。
                try input.fileHandleForWriting.write(contentsOf: data)
                try? input.fileHandleForWriting.close()
                let value = output.fileHandleForReading.readDataToEndOfFile()
                task.waitUntilExit()
                return value
            } catch {
                try? input.fileHandleForWriting.close()
                if started {
                    if task.isRunning {
                        task.terminate()
                    }
                    task.waitUntilExit()
                }
                return Data("{\"ok\":false,\"error\":\"无法启动应用内置的 Python，请重新安装完整应用。\"}".utf8)
            }
        }.value
    } onCancel: {
        processBox?.cancel()
    }

    return (try? JSONSerialization.jsonObject(with: response)) as? [String: Any]
        ?? ["ok": false, "error": "后台响应异常，请刷新后重试。"]
}

struct UpdateInfo: Decodable {
    let latest: String
    let notes: String
    let url: String
    let sha256: String
    let size: Int64?
    let page: String
}

/// 手动检查更新的结果：已是最新或检查失败时弹窗告知，并可前往 GitHub 发布页。
struct UpdateCheckResult: Identifiable {
    let id = UUID()
    let title: String
    let detail: String
}

enum UpdatePhase {
    case idle, available, connecting, downloading, cancelling, verifying, ready, failed
    case preparing, stopping, installing

    var canCancel: Bool { self == .connecting || self == .downloading }
    var transferring: Bool { canCancel || self == .cancelling || self == .verifying }
    var installingUpdate: Bool { self == .preparing || self == .stopping || self == .installing }
}

enum UpdateFailure {
    case interrupted
    case download(String)
    case verification(String)
    case installation(String, UpdateInstallError)

    var reason: String {
        switch self {
        case .interrupted: return "上次退出时更新尚未下载或校验完成。重新下载会先检查发布信息，再从头下载。"
        case .download(let text), .verification(let text): return text
        case .installation(_, let error): return error.localizedDescription
        }
    }
}

enum UpdateSource {
    static let releasesPage = URL(string: "https://github.com/Lucianing/static-exit-manager/releases")!
    static var currentVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    }
}

struct NodeDelay: Decodable {
    let status: String
    let delay_ms: Int?
    let tested_at: String

    // 后台每 10 分钟刷新，只展示最近一次结果，不再标记过期。
    var label: String {
        status == "ok" ? "\(delay_ms ?? 0) ms" : (status == "timeout" ? "超时" : "失败")
    }
    var testedTime: String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        guard let date = formatter.date(from: tested_at) ?? ISO8601DateFormatter().date(from: tested_at) else { return "未知" }
        return date.formatted(date: .omitted, time: .standard)
    }
}

struct ExitLocation: Decodable {
    let ip: String
    let status: String
    let country: String
    let country_code: String
    let region: String
    let city: String
    let source: String
    let fetched_at: String

    var label: String {
        guard ["ok", "stale"].contains(status) else { return "地点暂不可用" }
        let localizedCountry = Locale(identifier: "zh_Hans_CN").localizedString(forRegionCode: country_code)
        let parts = [country_code.isEmpty ? country : (localizedCountry ?? country), region, city]
        var unique: [String] = []
        for part in parts where !part.isEmpty && !unique.contains(part) { unique.append(part) }
        return unique.isEmpty ? "地点暂不可用" : unique.joined(separator: " · ")
    }

    var help: String {
        let provider = source.isEmpty ? "ipinfo.io / ipwho.is" : source
        var value = "IP 归属地由 \(provider) 提供，以 ipinfo.io 的机房定位为准，可能与实际位置略有偏差。只查询实测出口 IP，不发送代理账号或密码。"
        if status == "stale" { value += " 当前为历史缓存，暂未能更新。" }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: fetched_at) ?? ISO8601DateFormatter().date(from: fetched_at) {
            value += " 查询于 " + date.formatted(date: .abbreviated, time: .shortened) + "。"
        }
        return value
    }
}

/// 记录某次出口 IP 实测对应的服务配置代次、物理网络代次及仅中转选点版本。
struct VerifiedExitKey: Equatable {
    let configGen: String
    let netGen: Int
    let selectionVersion: Int?
}

/// 内置 Chrome 语言选项定义，与后端 CHROME_LOCALE_SPECS 白名单保持一致。
struct ChromeLocaleOption: Identifiable {
    static let autoMode = "auto"
    static let chromeBundleID = "com.google.Chrome"

    static let all: [ChromeLocaleOption] = [
        ChromeLocaleOption(code: "en-US", label: "English (US)"),
        ChromeLocaleOption(code: "en-GB", label: "English (UK)"),
        ChromeLocaleOption(code: "ja-JP", label: "日本語"),
        ChromeLocaleOption(code: "ko-KR", label: "한국어"),
        ChromeLocaleOption(code: "zh-TW", label: "繁體中文 (台灣)"),
        ChromeLocaleOption(code: "zh-HK", label: "繁體中文 (香港)"),
        ChromeLocaleOption(code: "zh-CN", label: "简体中文"),
        ChromeLocaleOption(code: "de-DE", label: "Deutsch"),
        ChromeLocaleOption(code: "fr-FR", label: "Français"),
        ChromeLocaleOption(code: "es-ES", label: "Español"),
        ChromeLocaleOption(code: "es-419", label: "Español (Latinoamérica)"),
        ChromeLocaleOption(code: "pt-BR", label: "Português (Brasil)"),
        ChromeLocaleOption(code: "pt-PT", label: "Português (Portugal)"),
        ChromeLocaleOption(code: "it-IT", label: "Italiano"),
        ChromeLocaleOption(code: "nl-NL", label: "Nederlands"),
        ChromeLocaleOption(code: "ru-RU", label: "Русский"),
        ChromeLocaleOption(code: "th-TH", label: "ไทย"),
        ChromeLocaleOption(code: "vi-VN", label: "Tiếng Việt"),
        ChromeLocaleOption(code: "id-ID", label: "Bahasa Indonesia"),
        ChromeLocaleOption(code: "tr-TR", label: "Türkçe")
    ]

    let code: String
    let label: String
    var id: String { code }

    /// 按语言代码查询人类可读的展示名，可选附加括号语言码。
    /// - Parameters:
    ///   - code: 语言代码（如 `ja-JP`）。
    ///   - includeCode: 是否在名称后附带 `(<code)`。
    /// - Returns: 本地化或内置语言展示名；空代码返回空串。
    static func displayLabel(for code: String, includeCode: Bool = false) -> String {
        guard !code.isEmpty else { return "" }

        if let matched = all.first(where: { $0.code.caseInsensitiveCompare(code) == .orderedSame }) {
            return includeCode ? "\(matched.label) (\(matched.code))" : matched.label
        }

        let localized = Locale(identifier: "zh_Hans_CN").localizedString(forIdentifier: code) ?? code
        if includeCode && localized != code {
            return "\(localized) (\(code))"
        }

        return localized
    }

    /// 检查当前是否存在尚未退出的 Google Chrome 应用实例。
    static var isChromeRunningLive: Bool {
        NSRunningApplication
            .runningApplications(withBundleIdentifier: chromeBundleID)
            .contains { !$0.isTerminated }
    }

    /// 将两位 ISO 国家代码转换为简体中文国家或地区名称。
    /// - Parameter countryCode: 两位大写国家代码。
    /// - Returns: 中文国家/地区名；为空时返回空串。
    static func localizedRegionName(for countryCode: String) -> String {
        guard !countryCode.isEmpty else { return "" }

        return Locale(identifier: "zh_Hans_CN").localizedString(forRegionCode: countryCode) ?? countryCode
    }
}

@MainActor final class Model: ObservableObject {
    static let autoRelayValue = "自动选择"
    static let autoRelayDisplayTitle = "自动选择（最快节点）"

    @Published var profiles: [ExitProfile] = []
    @Published var selected: String?
    @Published var subscriptions: [Subscription] = []
    @Published var subscriptionUID = ""
    @Published var subscription = "尚未选择订阅"
    @Published var nodes: [String] = []
    @Published var nodeDelays: [String: NodeDelay] = [:]
    @Published var testingLatencies = false
    @Published var latencyProgress = ""
    @Published var usageMessage = ""
    @Published var testingNodeNames: Set<String> = []
    private var latencyTask: Task<Void, Never>?
    private var latencySchedule: Task<Void, Never>?
    private var latencyKickoff: Task<Void, Never>?
    private var lastBackgroundLatency: Date?
    @Published var relay = ""
    @Published var activeRelay = ""
    @Published var autoRelay = false
    @Published var autoRelayState = "inactive"
    @Published var activeAutoRelayName = ""
    @Published var activeSubscriptionUID = ""
    @Published var activeSubscriptionName = ""
    @Published var activeFallback = false
    @Published var activeRelayDelayMs: Int?
    @Published var activeAutoSubscriptions: [String: String] = [:]
    @Published var autoGeneration = ""
    private var networkGeneration = 0
    var configGeneration = ""
    @Published var linkState = "inactive"
    @Published var tunHealthy = false
    @Published var supportsNetworkRecovery = false
    @Published var silentVerifying = false
    @Published var silentVerifyScheduled = false
    @Published var silentVerifyExhausted = false
    @Published var selectionVersion = 0
    @Published var relayChangedNotice = ""
    @Published var autoUnavailableBanner = ""
    @Published var sceneActive = true
    /// 当前保存（连接中即正在使用）的静态 IP；用于区分用户改选与刷新回填。
    private var activeProfileID = ""
    private var operationVersion = 0
    private var autoStatusPollTask: Task<Void, Never>?
    private var autoStatusPollInFlightOpVersion: Int?
    private var pendingLinkStatusSync = false
    private var verifiedKey: VerifiedExitKey?
    private var inFlightVerifyKey: VerifiedExitKey?
    private var lastKnownExitLocation: ExitLocation?
    private var silentVerifyTask: Task<Void, Never>?
    private var silentVerifyRetryTask: Task<Void, Never>?
    private var silentVerifyFailCount = 0
    private var silentVerifyLockWaitCount = 0
    private var verifyEpoch = 0
    private var darwinDebounceTask: Task<Void, Never>?
    private var darwinObserverRegistered = false
    private var chromeFlushTask: Task<Void, Never>?
    private var chromeStatusRefreshTask: Task<Void, Never>?
    private var browserLanguageVersion = 0
    private var chromeWorkspaceObservers: [NSObjectProtocol] = []
    private var unavailableNoticeKey = ""
    @Published var configuredServer = ""
    @Published var updateCheckResult: UpdateCheckResult?
    @Published var updatePhase: UpdatePhase = .idle
    @Published var updateVisible = false
    @Published var updateNotice = ""
    @Published var updateToast = ""
    @Published private(set) var restoringUpdate = true
    @Published private(set) var updateBlockReason = ""
    @Published var serviceUpdateWarning: UpdatePackage?
    /// 更新目录被占用或交接待核对时禁止更新，过期文件清理告警仅用于提示。
    var updateBanner: String {
        updateBlockReason.isEmpty && updatePhase == .idle ? updateNotice : updateBlockReason
    }

    let updateProgress = UpdateProgress()
    var updateInfo: UpdateInfo?
    var updatePackage: UpdatePackage?
    var updateFailure: UpdateFailure?
    var updateID: UUID?
    var updateTask: Task<Void, Never>?
    var updateHandedOff = false
    fileprivate var quitting = false
    // 关窗、后台下载及退出收尾期间都由同一个管理器持锁，正常退出由系统释放。
    private var updateStoreLock: FileHandle?
    private var restoreTask: Task<Void, Never>?
    private(set) var interruptedPackage: UpdatePackage?
    private var retryingInterrupted = false
    private var updateToastTask: Task<Void, Never>?
    private var startupUpdateMessage = ""
    // 仅在有手动请求等待结果时禁用检查入口，启动自动检查期间仍允许用户加入。
    @Published private(set) var checkingUpdate = false
    @Published private(set) var latestReleaseConfirmed = false
    @Published private(set) var registeringService = false
    @Published var configuredPort = 0
    @Published var exitIP = ""
    @Published var verifiedAt: Date?
    @Published var exitLocation: ExitLocation?
    @Published var loadingExitLocation = false
    private var locationTask: Task<Void, Never>?
    private var locationRequestID = UUID()
    private var deferredCheckTask: Task<Void, Never>?
    private var prewarmTask: Task<Void, Never>?
    private var updateCheckTask: Task<Void, Never>?
    private var updateCheckID: UUID?
    @Published var checking = false
    @Published var busy = false
    @Published var activity = ""
    @Published var message = ""
    // 标记当前 message 是否来自链路恢复或 serviceError，供静默核验成功时仅清理过期链路报错。
    private var messageIsLinkError = false
    @Published var error = false
    @Published var tun = false
    @Published var running = false
    @Published var stateKnown = false
    @Published var serviceError = ""
    @Published var recoveryNeeded = false
    @Published var migrated = false
    /// 国内也走静态 IP：仅在使用静态 IP 时生效，公网 UDP 全部拒绝。
    @Published var globalStatic = false
    @Published var syncTimezone = false
    /// 直连白名单：命中的域名与 IP 不经静态 IP 和中转节点，三种模式下都生效。
    @Published var directWhitelist: [String] = []
    /// 全部静态出口共用，仅对原本走静态 IP 的新连接生效。
    @Published var relayOnlyTargets: [String] = []
    /// 内置默认绕过 TUN 的私网基线，始终生效。
    @Published var routeExcludeBuiltin: [String] = [
        "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"
    ]
    /// 用户自定义的绕过 TUN 公网网段（已按最小前缀 /8 折叠）。
    @Published var routeExcludeCustom: [String] = []
    @Published var routeExcludeGateways: [String] = []
    @Published var vpnGatewayAddresses: [String: [String]] = [:]
    @Published var vpnGatewayRetained: [String: [String]] = [:]
    @Published var vpnGatewayPrivateCIDRs: [String] = []
    @Published var vpnGatewayVerified = false
    @Published var vpnGatewayPending = false
    @Published var vpnGatewayWarning = ""
    @Published var supportsVPNGateway = false
    @Published var routeExcludeLimit = 32
    @Published var routeExcludePath = ""
    @Published var routeExcludeError = ""
    /// 仅供本次保存回调读取，未生效的草稿错误不写入磁盘配置摘要或连接状态。
    private(set) var ruleSaveError: String?
    @Published var routeExcludePending = false
    @Published var supportsRouteExclude = false
    @Published var browserLanguage = false
    @Published var browserLanguageMode = ChromeLocaleOption.autoMode
    @Published var browserLanguageTarget = ""
    @Published var browserLanguageApplied = ""
    @Published var browserLanguagePending = ""
    @Published var browserLanguageLive = ""
    @Published var browserLanguageDrifted = false
    @Published var browserLanguageFallback = false
    @Published var browserLanguageCountryCode = ""
    @Published var chromeInstalled = true
    @Published var chromeRunning = false
    /// 网络服务当前套用的出口时区；空表示系统时区未被修改。
    @Published var appliedTimezone = ""
    /// 启动时即捕获当前可执行文件 inode，后续用于检测磁盘应用包是否被覆盖替换。
    @Published var appBundleReplaced = isRunningReplacedAppBundle()
    @Published var serviceStatus = serviceRegistrationStatus()
    @Published var hasOldService = hasInstalledServiceArtifacts()
    @Published var hasBackup = false

    var selectedProfile: ExitProfile? { profiles.first { $0.id == selected } }
    var selectedSubscription: Subscription? { subscriptions.first { $0.uid == subscriptionUID } }
    var serviceReady: Bool { !appBundleReplaced && serviceStatus == "enabled" }
    var serviceVersionMismatch: Bool { !appBundleReplaced && !serviceReady && hasOldService }
    var isDraftAutoRelay: Bool { relay == Self.autoRelayValue }
    var isRunningAutoRelay: Bool { running && autoRelay }
    var autoRelayHealthy: Bool { ["ready", "degraded"].contains(autoRelayState) }
    var isRelayOnlyActive: Bool { configuredServer.isEmpty }
    /// 手动测速是否允许（不绑定 `sceneActive`，避免用户手测期间切换窗口被误判丢弃结果）。
    var manualLatencyAllowed: Bool {
        if isRunningAutoRelay { return false }
        if !running { return !isDraftAutoRelay }
        return !supportsNetworkRecovery || linkState == "ready"
    }

    /// 后台定时测速与自动补测门控：仅在前台且允许手动测速时运行。
    private var backgroundLatencyAllowed: Bool {
        sceneActive && manualLatencyAllowed
    }
    private var shouldSyncLinkStatus: Bool {
        serviceReady && running && stateKnown && !recoveryNeeded && (autoRelay || supportsNetworkRecovery)
    }

    /// 覆盖目标订阅、选择值、静态出口、主/备订阅缓存及绕过 TUN 网段变化，变更时刷新预热。
    var prewarmKey: String {
        let versions = subscriptions.map { "\($0.uid):\($0.updated_at ?? "")" }.joined(separator: ",")
        let excludes = (routeExcludeCustom + routeExcludeGateways).joined(separator: ",")

        return "\(subscriptionUID)\n\(selected ?? "")\n\(relay)\n\(versions)\n\(excludes)"
    }

    var shouldOfferStop: Bool { running || (serviceReady && (!stateKnown || recoveryNeeded)) }
    var hasVerifiedCurrentExit: Bool {
        guard serviceReady, stateKnown else { return false }

        if supportsNetworkRecovery
            && (linkState != "ready" || !tunHealthy || silentVerifying || silentVerifyScheduled || silentVerifyExhausted) {
            return false
        }

        return !exitIP.isEmpty && (!isRunningAutoRelay || autoRelayHealthy)
    }

    var connectionVerified: Bool {
        running && tun && hasVerifiedCurrentExit && verifiedAt != nil && !error
    }

    init() {
        registerDarwinObserver()
        registerChromeWorkspaceObservers()
    }

    deinit {
        if darwinObserverRegistered {
            CFNotificationCenterRemoveObserver(
                CFNotificationCenterGetDarwinNotifyCenter(),
                Unmanaged.passUnretained(self).toOpaque(),
                nil,
                nil
            )
        }
        let workspaceCenter = NSWorkspace.shared.notificationCenter
        for token in chromeWorkspaceObservers {
            workspaceCenter.removeObserver(token)
        }
        darwinDebounceTask?.cancel()
        chromeFlushTask?.cancel()
        chromeStatusRefreshTask?.cancel()
        autoStatusPollTask?.cancel()
        silentVerifyTask?.cancel()
        silentVerifyRetryTask?.cancel()
        latencySchedule?.cancel()
        latencyKickoff?.cancel()
    }

    /// 监听 Google Chrome 进程的启动与退出：退出满 700ms 且未自重启时静默把待生效语言写入磁盘。
    private func registerChromeWorkspaceObservers() {
        guard chromeWorkspaceObservers.isEmpty else { return }

        let center = NSWorkspace.shared.notificationCenter
        let launchToken = center.addObserver(
            forName: NSWorkspace.didLaunchApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  app.bundleIdentifier == ChromeLocaleOption.chromeBundleID else {
                return
            }

            Task { @MainActor [weak self] in
                self?.handleChromeDidLaunch()
            }
        }

        let terminateToken = center.addObserver(
            forName: NSWorkspace.didTerminateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  app.bundleIdentifier == ChromeLocaleOption.chromeBundleID else {
                return
            }

            Task { @MainActor [weak self] in
                self?.handleChromeDidTerminate()
            }
        }

        chromeWorkspaceObservers = [launchToken, terminateToken]
    }

    /// Chrome 重新拉起（如自动更新瞬时自重启）时立即取消待落盘任务，避免与启动读盘产生竞态。
    private func handleChromeDidLaunch() {
        chromeFlushTask?.cancel()
        chromeFlushTask = nil
        if !chromeRunning {
            chromeRunning = true
        }
    }

    /// Chrome 退出后启动 700ms 防自重启静默窗口，到期确认仍离线后再通知后端原子落盘。
    private func handleChromeDidTerminate() {
        if chromeRunning {
            chromeRunning = false
        }
        scheduleChromeLanguageFlush()
    }

    /// 调度 700ms 静默等待后的后台待生效 Chrome 语言落盘任务。
    private func scheduleChromeLanguageFlush() {
        guard !browserLanguagePending.isEmpty else { return }

        chromeFlushTask?.cancel()
        let capturedVersion = browserLanguageVersion
        chromeFlushTask = Task { [weak self] in
            defer {
                if !Task.isCancelled {
                    self?.chromeFlushTask = nil
                }
            }

            try? await Task.sleep(nanoseconds: 700_000_000)
            guard !Task.isCancelled, let self, self.browserLanguageVersion == capturedVersion,
                  !self.chromeRunning, !self.browserLanguagePending.isEmpty else {
                return
            }

            let reply = await backendReply(["op": "flush_browser_language"])
            guard !Task.isCancelled, self.browserLanguageVersion == capturedVersion else { return }

            if reply["ok"] as? Bool == true, reply["flushed"] as? Bool == true {
                self.apply(reply, forOp: "flush_browser_language")
            }
        }
    }

    /// 窗口回到前台且空闲时只读刷新一次 Chrome 语言同步态，反映用户在 Chrome 内或系统设置中的外部变更。
    private func refreshChromeLanguageStateIfIdle() {
        guard !busy, !checking else { return }

        chromeStatusRefreshTask?.cancel()
        let capturedVersion = operationVersion
        chromeStatusRefreshTask = Task { [weak self] in
            defer {
                if !Task.isCancelled {
                    self?.chromeStatusRefreshTask = nil
                }
            }

            guard let self else { return }
            let reply = await backendReply(["op": "status"])
            guard !Task.isCancelled, !self.busy, self.operationVersion == capturedVersion,
                  reply["ok"] as? Bool == true else { return }

            self.applyBrowserLanguageFields(reply)
        }
    }

    /// 注册系统 Darwin 通知监听，在后台也由特权服务零轮询唤醒状态同步。
    private func registerDarwinObserver() {
        guard !darwinObserverRegistered else { return }

        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let observer = Unmanaged.passUnretained(self).toOpaque()
        let name = CFNotificationName(networkStateChangedNotification as CFString)
        let callback: CFNotificationCallback = { _, observer, _, _, _ in
            guard let observer else { return }
            let model = Unmanaged<Model>.fromOpaque(observer).takeUnretainedValue()
            Task { @MainActor in
                model.handleDarwinStateSignal()
            }
        }

        CFNotificationCenterAddObserver(center, observer, callback, name.rawValue, nil, .deliverImmediately)
        darwinObserverRegistered = true
    }

    /// 对短时间内的多次 Darwin 信号做 150ms 合并防抖，再同步一次服务快照。
    private func handleDarwinStateSignal() {
        darwinDebounceTask?.cancel()
        darwinDebounceTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 150_000_000)
            guard !Task.isCancelled, let self else { return }
            self.darwinDebounceTask = nil
            await self.syncLinkStatusOnce()
        }
    }

    var serviceLabel: String {
        if appBundleReplaced {
            return "应用已更新，请重启界面"
        }

        if serviceReady {
            return "网络服务已启用"
        }

        if serviceVersionMismatch {
            return "需要更新网络服务"
        }

        return "网络服务尚未安装"
    }

    /// 根据实时订阅列表与本代自动池快照解析当前活动来源名称，区分已从列表删除的订阅。
    var resolvedActiveSubscription: (name: String, removed: Bool) {
        guard !activeSubscriptionUID.isEmpty else {
            return ("", false)
        }

        if let live = subscriptions.first(where: { $0.uid == activeSubscriptionUID }) {
            return (live.name, false)
        }

        if let cached = activeAutoSubscriptions[activeSubscriptionUID], !cached.isEmpty {
            return (cached, true)
        }

        if !activeSubscriptionName.isEmpty {
            return (activeSubscriptionName, true)
        }

        return ("未知订阅", true)
    }

    func subscriptionInActiveAutoPool(_ uid: String) -> Bool {
        isRunningAutoRelay && activeAutoSubscriptions[uid] != nil
    }

    /// 切换窗口前后台状态：后台停止所有周期定时器但保留 Darwin 监听，回前台立即同步并按门控恢复定时器。
    /// - Parameter active: 窗口是否处于活跃状态。
    func setSceneActive(_ active: Bool) {
        sceneActive = active
        if active {
            refreshServiceStatus()
            reconcileAutoStatusPolling()
            if shouldSyncLinkStatus && !busy {
                Task { await self.syncLinkStatusOnce() }
            }
            refreshChromeLanguageStateIfIdle()
            startLatencySchedule()
            // 距上次后台测速超过 10 分钟（或尚未测过）且满足门控时，回前台按需补测 1 轮。
            if backgroundLatencyAllowed && (lastBackgroundLatency.map { Date().timeIntervalSince($0) >= 600 } ?? true) {
                requestBackgroundLatency()
            }
            return
        }

        stopAutoStatusPolling()
        stopLatencySchedule()
    }

    /// 同步应用与服务的签名匹配状态，失去控制时撤销旧出口的实测标记。
    /// - Parameter reportedStatus: 磁盘上的客户端回报的注册状态，未查询时仅检查当前进程。
    func refreshServiceStatus(reportedStatus: String? = nil) {
        appBundleReplaced = isRunningReplacedAppBundle()
        serviceStatus = appBundleReplaced || reportedStatus == "notRegistered" ? "notRegistered" : serviceRegistrationStatus()
        hasOldService = hasInstalledServiceArtifacts()

        // 首次安装前仍可离线管理。旧服务可能还在转发流量，失去同步后不能继续显示已验证。
        if !serviceReady && (appBundleReplaced || hasOldService || running) {
            markStateUnknown(serviceLabel)
        }
    }

    /// 退出当前旧界面进程并重新打开磁盘上的新版应用，不停止后台网络服务与当前连接。
    func relaunchApp() {
        guard !busy else {
            return
        }

        if scheduleAppRelaunch() {
            NSApplication.shared.terminate(nil)
            return
        }

        error = true
        setMessage("未找到磁盘上的应用文件，请退出后从「应用程序」重新打开。")
    }

    /// 安装网络服务前中止在途测速、补检和预热等后台任务。
    private func cancelBackgroundTasksForServiceInstall() {
        let hadLatency = latencyTask != nil
        let hadDeferred = deferredCheckTask != nil
        stopManualLatencyTasks()
        deferredCheckTask?.cancel()
        deferredCheckTask = nil
        prewarmTask?.cancel()
        prewarmTask = nil
        locationTask?.cancel()
        locationTask = nil
        loadingExitLocation = false

        // 通过协作取消标记通知已启动的测速/补检进程自行收尾，避免强杀遗留临时内核。
        let standaloneDir = userStandaloneDataURL()
        guard FileManager.default.fileExists(atPath: standaloneDir.path) else {
            return
        }

        if hadLatency {
            FileManager.default.createFile(atPath: standaloneDir.appendingPathComponent("node-delays.cancel").path, contents: nil)
        }

        if hadDeferred {
            FileManager.default.createFile(atPath: standaloneDir.appendingPathComponent("deferred-checks.cancel").path, contents: nil)
        }
    }

    /// 统一写入底部状态文案，并同步记录其是否源自链路恢复错误。
    /// - Parameters:
    ///   - text: 展示给用户的状态消息。
    ///   - isLinkError: 为 true 时表示源自 `serviceError` 或链路未就绪时的 `verify` 报错。
    func setMessage(_ text: String, isLinkError: Bool = false) {
        message = text
        messageIsLinkError = isLinkError
    }

    /// 安装或更新网络服务，授权前等待更新检查退出，避免清理缓存后又被旧进程写回。
    /// - Parameter approvedPackage: 用户确认可在服务安装成功后清除的更新包标识。
    func registerService(approvedPackage: UUID? = nil) {
        guard !busy, !quitting, !updatePhase.installingUpdate else {
            return
        }

        // 另一份管理器可能仍在写检查缓存或更新包，这里不能启动会清理共享目录的服务安装。
        guard updateBlockReason.isEmpty else {
            error = true
            setMessage(updateBlockReason)
            return
        }

        // 服务安装将清理运行态，不能和写入文件、取消收尾或离线复核并发。
        if restoringUpdate || updatePhase.transferring {
            error = true
            if updatePhase.canCancel {
                setMessage("正在下载应用更新，请先取消下载或等待下载完成。")
                return
            }

            setMessage(updatePhase == .cancelling ? "请等待取消下载完成。" : "正在校验应用更新，请等待校验完成。")
            return
        }

        if let package = updatePackage, package.id != approvedPackage {
            serviceUpdateWarning = package
            return
        }

        refreshServiceStatus()
        // 旧进程对应磁盘应用已被替换时禁止直接安装，避免把服务锁定到新包签名而当前窗口继续失步。
        if appBundleReplaced {
            error = true
            setMessage("磁盘上的应用已更新，请先点击上方「重启应用」，再更新网络服务。")
            return
        }

        serviceUpdateWarning = nil
        registeringService = true
        busy = true
        cancelBackgroundTasksForServiceInstall()
        activity = serviceVersionMismatch
            ? "请在系统弹窗中输入管理员密码，更新网络服务并清理旧运行态…"
            : "请在系统弹窗中输入管理员密码，安装网络服务…"
        error = false

        Task {
            await cancelUpdateCheck()

            // 管理员授权弹窗会等待用户输入，放到后台避免界面卡住。
            let result = await Task.detached { registerNetworkService() }.value
            let succeeded = result["ok"] as? Bool == true
            let message = result[succeeded ? "message" : "error"] as? String ?? "网络服务安装结果未知，请刷新。"
            let cleanupWarning = await reconcileServiceUpdate(succeeded: succeeded)
            let installMessage = message + cleanupWarning

            registeringService = false
            busy = false
            refreshServiceStatus()
            error = !succeeded
            setMessage(installMessage)
            if succeeded {
                load(verify: false, preservedMessage: installMessage)
            }
        }
    }

    /// 在解除服务安装互斥前处理已确认的本地包，授权失败时按实际文件重新判断能否安装。
    /// - Parameter succeeded: 网络服务是否已安装成功。
    /// - Returns: 需要追加在服务安装结果后的更新文件清理告警。
    private func reconcileServiceUpdate(succeeded: Bool) async -> String {
        guard let package = updatePackage else {
            return ""
        }
        guard succeeded else {
            await verifyStoredUpdate(package)
            return ""
        }

        let warning = invalidateUpdatePackage(package)
        updatePhase = .idle
        updateFailure = nil
        updateInfo = nil
        updateNotice = ""
        updateVisible = false

        return warning
    }

    /// 读取本机配置与服务运行状态；可选在确认已连接后追加实测。
    /// - Parameters:
    ///   - verify: 刷新后是否自动实测当前出口。
    ///   - preservedMessage: 成功后需保留在界面的提示（例如服务安装或清理摘要）。
    func load(verify: Bool = true, preservedMessage: String? = nil) {
        // 主动刷新或重新打开时才追加实测；自动模式仅在 ready/degraded 时触发，避免在 probing/unavailable 盲打 REJECT。
        refreshServiceStatus()
        call(["op": "status"], preservedMessage: preservedMessage) { ok in
            if ok && verify && self.serviceReady && self.running && self.stateKnown && !self.recoveryNeeded {
                if self.supportsNetworkRecovery {
                    self.reconcileSilentVerification()
                } else if !self.isRunningAutoRelay || self.autoRelayHealthy {
                    self.call(["op": "verify"])
                }
            }
            if ok {
                self.prewarm()
                self.startLatencySchedule()
                if self.backgroundLatencyAllowed {
                    self.requestBackgroundLatency()
                }
            }
        }
    }

    func nodeDelayLabel(_ name: String) -> String {
        if testingNodeNames.contains(name) { return "测速中…" }
        return nodeDelays[name]?.label ?? "未测"
    }

    /// 已连接时选中另一个中转节点即切换过去，无需再点「应用所选出口」；后端事务验证出口，失败自动恢复原节点。
    /// 未连接时只记住选择，切到自动模式取消在途手测，切到手动节点时按需触发后台补测。
    func chooseRelay(_ name: String) {
        if !running {
            if name == Self.autoRelayValue {
                stopManualLatencyTasks()
                stopLatencySchedule()
                return
            }

            startLatencySchedule()
            if nodes.contains(where: { nodeDelays[$0] == nil }) {
                requestBackgroundLatency()
            }
            return
        }

        guard stateKnown, !recoveryNeeded, !busy, name != activeRelay else { return }
        call(["op": "switch", "id": selected ?? "", "relay": name])
    }

    /// 已连接时在静态 IP 列表中改选另一条，即沿用当前中转切换到该静态出口；取消选择则改为仅用中转节点出口。
    /// 失败自动恢复原出口。未连接时只改变选择，仍由用户点「开始连接」。
    func chooseProfile(_ id: String?) {
        let target = id ?? ""
        guard running, stateKnown, !recoveryNeeded, !busy, target != activeProfileID,
              target.isEmpty || profiles.contains(where: { $0.id == target }) else { return }
        let currentRelay = activeRelay.isEmpty ? relay : activeRelay
        guard !currentRelay.isEmpty else { return }
        call(["op": "switch", "id": target, "relay": currentRelay])
    }

    /// 已连接时立即按当前出口重新应用并验证，失败自动恢复；未连接时只记住设置。
    func setGlobalStatic(_ enabled: Bool) {
        guard enabled != globalStatic, stateKnown, !recoveryNeeded, !busy else { return }
        let profileID = running ? activeProfileID : (selected ?? "")
        let currentRelay = running && !activeRelay.isEmpty ? activeRelay : relay
        call(["op": "set_global_static", "enabled": enabled, "id": profileID, "relay": currentRelay])
    }

    /// 已连接时立即按当前出口重新应用并验证，失败自动恢复原白名单；未连接时只保存。
    func setWhitelist(_ entries: [String], completion: @escaping (Bool) -> Void) {
        guard stateKnown, !recoveryNeeded, !busy else { completion(false); return }
        let profileID = running ? activeProfileID : (selected ?? "")
        let currentRelay = running && !activeRelay.isEmpty ? activeRelay : relay
        call(["op": "set_whitelist", "entries": entries, "id": profileID, "relay": currentRelay], completion: completion)
    }

    /// 保存全局仅中转名单，由后端按实际运行模式决定是否重载。
    /// - Parameters:
    ///   - text: 编辑器中的多行原文。
    ///   - completion: 保存或应用成功时回传 true。
    func setRelayOnlyTargets(_ text: String, completion: @escaping (Bool) -> Void) {
        ruleSaveError = nil
        guard stateKnown, !recoveryNeeded, !busy else {
            ruleSaveError = "请先确认网络服务状态并完成当前操作。"
            completion(false)
            return
        }

        // 提交前限制 IPC 输入大小，原文交给后端统一拆行并定位错误。
        guard text.utf8.count <= 64 * 1024 else {
            ruleSaveError = "仅走中转名单不能超过 64 KiB。"
            completion(false)
            return
        }

        call(["op": "set_relay_only_targets", "text": text], completion: completion)
    }

    /// 读取绕过 TUN 配置文件最新原文与校验状态，不占用前台操作锁。
    /// - Parameters:
    ///   - ensureFile: 为真且文件尚不存在时创建带默认注释模板的配置文件。
    ///   - completion: 在主线程回调后端返回的原始响应字典。
    func getRouteExclude(ensureFile: Bool = false, completion: @escaping ([String: Any]) -> Void) {
        let isRunning = running
        Task {
            let result = await backendReply(["op": "get_route_exclude", "ensure_file": ensureFile, "running": isRunning])
            if result["ok"] as? Bool == true {
                if let builtin = result["builtin"] as? [String], routeExcludeBuiltin != builtin { routeExcludeBuiltin = builtin }
                if let custom = result["custom_cidrs"] as? [String], routeExcludeCustom != custom { routeExcludeCustom = custom }
                if let hosts = result["gateways"] as? [String], routeExcludeGateways != hosts { routeExcludeGateways = hosts }
                if let limit = result["limit"] as? Int, routeExcludeLimit != limit { routeExcludeLimit = limit }
                if let path = result["path"] as? String, routeExcludePath != path { routeExcludePath = path }
                if let err = result["error"] as? String, routeExcludeError != err { routeExcludeError = err }
                if let pending = result["pending"] as? Bool {
                    // get_route_exclude 不触发 XPC，挂起返回后按当前 running 与服务已同步的 100.64 放行网段合并判断。
                    let hosts = result["gateways"] as? [String] ?? routeExcludeGateways
                    let diskPrivateCIDRs = result["gateway_private_cidrs"] as? [String] ?? []
                    let hasError = !(result["error"] as? String ?? "").isEmpty
                    let pendingPrivate = !hasError && !hosts.isEmpty && diskPrivateCIDRs != vpnGatewayPrivateCIDRs
                    let mergedPending = running && (pending || pendingPrivate)
                    if routeExcludePending != mergedPending { routeExcludePending = mergedPending }
                }
            }

            completion(result)
        }
    }

    /// 保存绕过 TUN 网段配置文件；已连接且有效网段变化或主动刷新网关时热重载并验证，失败自动回滚。
    /// - Parameters:
    ///   - text: 用户编辑的配置文件原文（保留 # 注释）。
    ///   - revision: 读取原文时返回的版本，供后端检查并发修改。
    ///   - refreshGateways: 是否显式强制从物理网卡重新解析当前网关域名。
    ///   - completion: 返回本次保存是否成功。
    func setRouteExclude(_ text: String, revision: String, refreshGateways: Bool = false, completion: @escaping (Bool) -> Void) {
        ruleSaveError = nil
        guard !recoveryNeeded, !busy else {
            ruleSaveError = "当前有未完成的操作，请稍后再保存。"
            completion(false)
            return
        }

        let profileID = running ? activeProfileID : (selected ?? "")
        let currentRelay = running && !activeRelay.isEmpty ? activeRelay : relay
        call(["op": "set_route_exclude", "text": text, "revision": revision,
              "refresh_gateways": refreshGateways, "id": profileID, "relay": currentRelay], completion: completion)
    }

    /// 更新 Chrome 语言接管开关与模式；默认不退出运行中的 Chrome，仅在用户确认立即重开时传 `restartNow: true`。
    /// - Parameters:
    ///   - enabled: 是否启用 Chrome 语言接管。
    ///   - mode: `"auto"`（跟随出口IP）或内置固定语言码；为空时沿用当前模式。
    ///   - restartNow: 是否立即正常退出并恢复会话重开 Chrome。
    ///   - failOnStaleLock: 非重启立即同步时若无 Chrome 进程但存在残留锁，是否显式提示锁未释放。
    func setBrowserLanguage(
        enabled: Bool,
        mode: String? = nil,
        restartNow: Bool = false,
        failOnStaleLock: Bool = false
    ) {
        guard !busy else { return }

        let targetMode = mode ?? browserLanguageMode
        var request: [String: Any] = [
            "op": "set_browser_language",
            "enabled": enabled,
            "mode": targetMode
        ]
        if restartNow {
            request["restart_now"] = true
        }
        if failOnStaleLock {
            request["fail_on_stale_lock"] = true
        }
        call(request)
    }

    func setSyncTimezone(_ enabled: Bool) {
        guard enabled != syncTimezone, stateKnown, !recoveryNeeded, !busy else { return }
        call(["op": "set_sync_timezone", "enabled": enabled, "ip": exitIP])
    }

    /// 显示自动选点或手动节点的测速说明。
    /// - Parameter name: 节点名或自动选点标识。
    /// - Returns: 节点选择器的悬停提示。
    func nodeDelayHelp(_ name: String) -> String {
        if name == Self.autoRelayValue {
            return "主机场优先，单次探测超时 5 秒，延迟不高于 100 ms 时立即采用；手动点击「重新检测」时按主机场优先重测并切至延迟最低节点（不高于 20 ms 提前停止）。主机场全部确认失效后按顺序查找备用节点。稳定期每 60 秒只检查当前节点，遇到拨号告警时复测。全部失效后阻断代理并按退避策略恢复。切换节点时默认静态出口不变，仅走中转的连接可能使用新的机场 IP。"
        }

        guard let delay = nodeDelays[name] else { return "尚未测速；应用打开期间每 10 分钟自动测速。" }
        return "测试时间 " + delay.testedTime + "；应用打开期间每 10 分钟自动测速。"
    }

    func cancelLatencyTest() {
        latencyTask?.cancel()
        latencyTask = nil
        testingNodeNames = []
        latencyProgress = ""
        testingLatencies = false
        setMessage("已取消测速，保留已测结果。")
    }

    private func stopManualLatencyTasks() {
        latencyTask?.cancel()
        latencyTask = nil
        latencyKickoff?.cancel()
        latencyKickoff = nil
        testingNodeNames = []
        latencyProgress = ""
        testingLatencies = false
    }

    /// 一次请求测完所选节点（后端并发 16、单节点 5 秒）。后台测速静默进行，旧结果保留到新结果到达；
    /// 运行自动模式或离线草稿为自动时禁止启动，避免与自动池探测并发。
    func testNodeLatencies(onlySelected: Bool = false, background: Bool = false) {
        guard background ? backgroundLatencyAllowed : manualLatencyAllowed else { return }
        // 手动点击时恰有后台测速在跑：直接展示它的进度，不重复发起。
        if testingLatencies && !background && latencyProgress.isEmpty { latencyProgress = "正在测速…"; return }
        guard !busy, !testingLatencies, stateKnown, !recoveryNeeded, !subscriptionUID.isEmpty else { return }
        let uid = subscriptionUID
        let draftRelay = relay
        let capturedOpVersion = operationVersion
        var names = onlySelected ? nodes.filter { $0 == draftRelay } : nodes
        // 当前中转排在最前，结果最先可用。
        if let index = names.firstIndex(of: draftRelay) { names.insert(names.remove(at: index), at: 0) }
        guard !names.isEmpty else { return }
        testingLatencies = true
        if background {
            lastBackgroundLatency = Date()
        } else {
            testingNodeNames = Set(names)
            latencyProgress = onlySelected ? "正在测当前节点…" : "正在测全部 \(names.count) 个节点…"
            setMessage("")
        }
        latencyTask = Task {
            let result = await backendReply(["op": "node_delays", "subscription_uid": uid, "names": names])
            guard !Task.isCancelled else { return }
            testingNodeNames = []
            latencyProgress = ""
            testingLatencies = false
            latencyTask = nil
            // 回填前复核订阅、当前模式及操作版本，防止在途测速覆盖自动模式或切换后的状态。
            guard uid == subscriptionUID, manualLatencyAllowed, operationVersion == capturedOpVersion else { return }
            if result["ok"] as? Bool == true, result["subscription_uid"] as? String == uid,
               let values: [String: NodeDelay] = decode(result["node_delays"]) {
                nodeDelays.merge(values) { _, new in new }
                if !background { setMessage("测速完成。") }
            } else if !background {
                setMessage(result["error"] as? String ?? "节点延迟检测失败，请刷新后重试。")
            }
        }
    }

    /// 仅在前台且满足手动测速门控时运行 10 分钟定时测速，避免后台或恢复阶段占用 CPU 与带宽。
    private func startLatencySchedule() {
        guard backgroundLatencyAllowed else {
            stopLatencySchedule()
            return
        }

        guard latencySchedule == nil else { return }

        latencySchedule = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 600 * 1_000_000_000)
                guard !Task.isCancelled, let self else { return }
                if self.backgroundLatencyAllowed {
                    self.testNodeLatencies(background: true)
                }
            }
        }
    }

    /// 停止手动测速周期定时器与延迟补测任务，不中止用户已点击发起的单次测速。
    private func stopLatencySchedule() {
        latencySchedule?.cancel()
        latencySchedule = nil
        latencyKickoff?.cancel()
        latencyKickoff = nil
    }

    /// 打开应用、换订阅、连接成功或出现未测节点时补测一轮；后台或自动模式运行中暂停补测。
    private func requestBackgroundLatency() {
        guard backgroundLatencyAllowed else { return }
        if let last = lastBackgroundLatency, Date().timeIntervalSince(last) < 60 { return }
        latencyKickoff?.cancel()
        latencyKickoff = Task {
            for _ in 0..<40 {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                if Task.isCancelled || !backgroundLatencyAllowed { return }
                if !busy && !testingLatencies && stateKnown {
                    testNodeLatencies(background: true)
                    return
                }
            }
        }
    }

    /// 首次显示主窗口时独占更新目录，依次核对安装回执、离线恢复本地包并按原节流规则检查发布。
    func restoreUpdateOnce() async {
        guard restoringUpdate, restoreTask == nil, !quitting else {
            return
        }

        // 由管理器持有恢复任务，窗口关闭或视图重建都不能中断并重做本地复核。
        restoreTask = Task {
            defer {
                // 脚本还在替换或回执属于另一位置时，让目标应用能接手核对，当前副本不再操作更新目录。
                if !updateBlockReason.isEmpty {
                    updateStoreLock = nil
                }

                restoringUpdate = false
                restoreTask = nil
            }

            guard !quitting else {
                return
            }

            let result: InstallResult?
            do {
                // 加锁前不能把另一个进程的活动下载当作上次退出留下的半包。
                updateStoreLock = try UpdateStore.acquireLock()
                result = try UpdateInstaller.consumeResult(bundle: Bundle.main.bundleURL, version: UpdateSource.currentVersion)
            } catch {
                updateBlockReason = error.localizedDescription
                return
            }

            // 交接尚未结束或属于其他安装位置时，不接管其 DMG 和元数据。
            if let result, !result.consumed {
                let current = result.installed ? "" : "当前版本 v\(result.actualVersion)。"
                updateBlockReason = result.summary + current + (result.cleanupWarning ?? "")
                return
            }

            if UpdateInstaller.hasHandoff {
                updateBlockReason = "另一次更新尚未核对，请稍后重新打开原位置的应用。"
                return
            }

            await restoreStoredUpdate()
            if let result {
                presentInstallResult(result)
            }
        }
        await restoreTask?.value

        guard !quitting, updateBlockReason.isEmpty else {
            checkingUpdate = false
            return
        }

        checkForUpdates(manual: checkingUpdate)
    }

    /// 按上次任务的持久状态判断是否可以离线复核，不把残留文件当成完整包。
    private func restoreStoredUpdate() async {
        do {
            guard let record = try UpdateStore.load() else {
                return
            }

            let package = record.package
            guard UpdateInstaller.isNewer(package.version, than: UpdateSource.currentVersion) else {
                // 已升级后只需清理旧文件，记录受锁不能把真实的安装结果变成校验失败。
                updateNotice = invalidateUpdatePackage(package)
                return
            }

            // 包改名成功但就绪记录尚未写入就退出时，也必须从零下载。
            guard record.ready else {
                try UpdateStore.discard(package.id, keepingRecord: true)
                interruptedPackage = package
                updateFailure = .interrupted
                updatePhase = .failed
                return
            }

            updateProgress.reset(total: package.size, received: package.size ?? 0)
            updatePhase = .verifying
            await verifyStoredUpdate(package)
        } catch {
            updateFailure = .verification(error.localizedDescription)
            updatePhase = .failed
        }
    }

    /// 重开或服务安装失败后离线复核完整包，复核期间退出保留原始文件。
    /// - Parameter package: 上次通过传输校验的任务。
    private func verifyStoredUpdate(_ package: UpdatePackage) async {
        do {
            try await UpdateStore.verify(package)
            updatePackage = package
            if updatePhase == .verifying {
                updatePhase = .ready
            }
        } catch {
            guard !quitting else {
                return
            }

            updateNotice = invalidateUpdatePackage(package)
            updateInfo = nil
            updateFailure = .verification(error.localizedDescription)
            updatePhase = .failed
        }
    }

    /// 先撤销安装入口，文件受锁时仍向用户报告清理情况。
    /// - Parameter package: 已确认不可继续安装的更新包。
    /// - Returns: 清理失败的提示，成功时为空。
    private func invalidateUpdatePackage(_ package: UpdatePackage) -> String {
        updatePackage = nil
        serviceUpdateWarning = nil

        do {
            try UpdateStore.discard(package.id)
            return ""
        } catch {
            return error.localizedDescription
        }
    }

    /// 以当前运行包和脚本回执为准呈现更新结果：成功时仅作轻量提示，失败时展开恢复弹窗。
    /// - Parameter result: 已在本次启动消费的交接结果。
    private func presentInstallResult(_ result: InstallResult) {
        if let warning = result.cleanupWarning, !warning.isEmpty, !updateNotice.contains(warning) {
            updateNotice += (updateNotice.isEmpty ? "" : " ") + warning
        }

        // consumeResult 已核实当前运行包即为目标新版主程序，open_failed 同样代表新版已正常打开运行。
        if result.installed {
            showUpdateToast("已更新至 v\(result.actualVersion)")
            if busy {
                startupUpdateMessage = result.summary
                return
            }

            if message.isEmpty && serviceError.isEmpty && !recoveryNeeded {
                setMessage(result.summary)
            }
            return
        }

        updateVisible = true

        // 旧版重开时只有通过本地复核才提供重试安装，回滚失败则保留备份位置供人工处理。
        var reason = result.summary
        if let backup = result.backupURL {
            reason += " 旧版副本位于 \(backup.path)。"
        }
        let action: UpdateInstallError
        if result.status == .rollbackFailed || result.status == .differentBundle {
            action = .manualInstall(reason + " 请核对应用位置，必要时从发布页手动安装。")
        } else if updatePackage != nil {
            action = .retry(reason)
        } else {
            let invalid = updateFailure?.reason ?? ""
            action = .redownload(reason + invalid + " 请重新检查更新。")
        }

        updateFailure = .installation("上次更新未完成", action)
        updatePhase = .failed
    }

    /// 启动检查和手动检查共享一次发布查询，普通前台操作不会阻止检查。
    /// - Parameter manual: 用户主动触发时为 true，需要绕过自动节流并显示结果。
    func checkForUpdates(manual: Bool) {
        guard !registeringService, !updatePhase.installingUpdate, !quitting, updateBlockReason.isEmpty else {
            return
        }

        // 复核期间只登记用户意图。发布查询必须在恢复结束后发起，防止覆盖本地结果。
        if restoringUpdate {
            if manual {
                checkingUpdate = true
            }
            return
        }

        // 设置菜单可主动刷新已有发布；传输期间只能返回当前任务。重建窗口不重复弹出。
        if updatePhase.transferring {
            if manual {
                showUpdate()
            }
            return
        }

        // 已经联网时只登记手动请求，由同一任务展示一次结果。
        if manual && !checkingUpdate {
            clearUpdateToast()
            checkingUpdate = true
        }

        guard updateCheckTask == nil else {
            return
        }

        let id = UUID()
        let reveal = updatePhase == .idle
        updateCheckID = id
        updateCheckTask = Task {
            var reply = await backendReply(["op": "check_update", "force": manual], terminateOnCancel: true)
            guard updateCheckID == id, !registeringService, !quitting else {
                return
            }

            // 自动检查被节流时还没有联网，补发一次手动请求即可。
            if !manual && checkingUpdate && reply["skipped"] as? Bool == true {
                reply = await backendReply(["op": "check_update", "force": true], terminateOnCancel: true)
                guard updateCheckID == id, !registeringService, !quitting else {
                    return
                }
            }

            let hasManualRequest = checkingUpdate
            updateCheckID = nil
            updateCheckTask = nil
            checkingUpdate = false
            if !updatePhase.transferring && !updatePhase.installingUpdate {
                presentUpdateCheck(reply, manual: hasManualRequest, reveal: reveal)
            }
        }
    }

    /// 撤销当前检查并等待内置 Python 退出，迟到的结果不再更新界面。
    func cancelUpdateCheck() async {
        guard let task = updateCheckTask else {
            return
        }

        // 先撤销归属，再让 backendReply 终止进程并读完管道。
        updateCheckID = nil
        updateCheckTask = nil
        checkingUpdate = false
        retryingInterrupted = false
        task.cancel()
        await task.value
    }

    /// 展示可下载的新版，只有手动检查才反馈已是最新或失败原因。
    /// - Parameters:
    ///   - reply: 后端检查发布返回的 JSON 字典。
    ///   - manual: 本次检查是否包含手动请求。
    ///   - reveal: 检查开始时没有本地结果，允许自动展开新版详情。
    private func presentUpdateCheck(_ reply: [String: Any], manual: Bool, reveal: Bool) {
        let retry = retryingInterrupted
        retryingInterrupted = false
        let success = reply["ok"] as? Bool == true
        let available = reply["available"] as? Bool

        // 节流跳过也会返回 available=false，但没有 latest。安装回执同样不能证明当前版本最新。
        let latest = success && available == false ? reply["latest"] as? String : nil
        latestReleaseConfirmed = latest != nil && updatePackage == nil

        if success, available == true, let info: UpdateInfo = decode(reply) {
            reconcileRelease(info, manual: manual, reveal: reveal, retry: retry)
            return
        }

        if let latest {
            clearWithdrawnRelease()
            guard manual else {
                return
            }

            let current = reply["current"] as? String ?? UpdateSource.currentVersion
            updateCheckResult = UpdateCheckResult(title: "已是最新版本",
                detail: "当前版本 v\(current)，GitHub 上的最新发布为 v\(latest)。")
            return
        }

        if manual {
            updateCheckResult = UpdateCheckResult(title: "检查更新失败",
                detail: reply["error"] as? String ?? "GitHub 发布数据格式无效，请前往发布页查看。")
        }
    }

    /// 正式发布被撤回时撤销下载和重试入口，保留已校验的本地包与待查看的安装结论。
    private func clearWithdrawnRelease() {
        guard updatePackage == nil else {
            return
        }

        updateInfo = nil
        if let interruptedPackage {
            updateNotice += invalidateUpdatePackage(interruptedPackage)
            self.interruptedPackage = nil
        }

        guard updatePhase == .available || updatePhase == .failed else {
            return
        }
        if case .installation(let title, let action) = updateFailure {
            if case .redownload(let reason) = action {
                updateFailure = .installation(title, .manualInstall(reason + " 当前暂无可下载的新版。"))
            }
            return
        }

        updateFailure = nil
        updatePhase = .idle
        hideUpdate()
    }

    /// 将有效发布与本地包对照，失效时撤销旧包，不用启动检查覆盖刚核对的安装结果。
    /// - Parameters:
    ///   - info: 本次查询获得的完整发布凭据。
    ///   - manual: 用户是否等待检查结果。
    ///   - reveal: 启动时是否没有其他待展示的结果。
    ///   - retry: 本次查询是否来自中断后的明确重新下载操作。
    private func reconcileRelease(_ info: UpdateInfo, manual: Bool, reveal: Bool, retry: Bool) {
        // idle 态可能持有上次更新遗留的文件清理告警，自动检查发现新版时一并保留。
        var notice = updatePhase == .idle ? updateNotice : ""
        if let package = updatePackage {
            let replaced = package.version == info.latest && package.sha256 != info.sha256
            guard replaced || UpdateInstaller.isNewer(info.latest, than: package.version) else {
                if manual {
                    updateCheckResult = UpdateCheckResult(title: "发现新版本 v\(info.latest)",
                        detail: "已下载 v\(package.version)，可从右上角点击「重启使用新版本」完成更新。")
                }
                return
            }

            notice = replaced ? "发布方已更换同版本的更新包，请重新下载。" : "已发现更高版本，旧更新包已失效。"
            notice += invalidateUpdatePackage(package)
        }

        // 恢复中断只接受用户这一次重试授权。版本或摘要变化后必须先展示新的发布信息。
        if let interruptedPackage, manual {
            if retry && interruptedPackage.version == info.latest && interruptedPackage.sha256 == info.sha256 {
                startUpdate(info)
                return
            }

            notice += invalidateUpdatePackage(interruptedPackage)
            self.interruptedPackage = nil
        }

        // 启动时加入的手动检查也可能晚于失败回执返回。先保留失败详情，再从详情进入新发布。
        if case .installation(let title, let action) = updateFailure, !manual || updateVisible {
            if case .retry(let reason) = action {
                updateFailure = .installation(title, .redownload(reason))
            }
            updateInfo = info
            updateNotice += notice
            if manual {
                updateCheckResult = UpdateCheckResult(title: "发现新版本 v\(info.latest)",
                    detail: "请先查看本次更新结果，再从更新入口查看新版详情。")
            }
            return
        }

        // 启动检查不能把中断或校验失败变成一次新的下载邀请。
        guard manual || updatePhase != .failed else {
            return
        }

        updateInfo = info
        updateFailure = nil
        updateNotice = notice
        updatePhase = .available
        if manual || reveal {
            showUpdate()
        }
    }

    /// 工具栏优先返回现有任务；没有待办时才发起一次手动检查。
    func showUpdate() {
        if updatePhase == .idle {
            checkForUpdates(manual: true)
            return
        }

        updateVisible = true
    }

    /// 收起详情不取消传输，同时保留主界面 idle 态的清理告警与失败详情提示。
    func hideUpdate() {
        guard !updatePhase.installingUpdate else {
            return
        }

        updateVisible = false
        if updatePhase != .failed && updatePhase != .idle {
            updateNotice = ""
        }
    }

    /// 启动本次发布独占的传输。下载与网络配置操作不共用 busy。
    /// - Parameter info: 同一次发布检查取得的版本、地址、大小和摘要。
    func startUpdate(_ info: UpdateInfo) {
        guard !quitting, !restoringUpdate, updateBlockReason.isEmpty else {
            return
        }
        guard !registeringService else {
            updateNotice = "正在安装网络服务，请稍后再下载。"
            return
        }
        guard !updatePhase.transferring, !updatePhase.installingUpdate, updatePackage == nil else {
            return
        }

        // 先切换到等待响应，不能让子进程启动或首块读取决定反馈时机。
        let id = UUID()
        updateID = id
        updateInfo = info
        updateFailure = nil
        updateNotice = ""
        clearUpdateToast()
        updateProgress.reset(total: info.size)
        updatePhase = .connecting
        updateVisible = true

        // 用户可能刚点下载就退出，创建子进程前必须已有可恢复的目标记录。
        let target = UpdatePackage(id: id, version: info.latest, sha256: info.sha256, size: info.size)
        do {
            try UpdateStore.save(target, ready: false)
            interruptedPackage = nil
        } catch {
            updateID = nil
            updateFailure = .download(error.localizedDescription)
            updatePhase = .failed
            return
        }

        updateTask = Task {
            defer {
                if updateID == id {
                    updateID = nil
                    updateTask = nil
                }
            }

            await cancelUpdateCheck()
            do {
                try Task.checkCancellation()
                let package = try await UpdateTransfer.run(info, id: id) { event in
                    guard self.updateID == id, self.updatePhase.canCancel, let bytes = event.received else {
                        return
                    }

                    if event.kind == .verifying {
                        self.updateProgress.reset(total: event.total, received: bytes)
                        self.updatePhase = .verifying
                        return
                    }

                    self.updateProgress.receive(bytes, total: event.total)
                    if self.updatePhase == .connecting {
                        self.updatePhase = .downloading
                    }
                }

                // 进程退出和主线程接收结果之间仍可能点取消，最后一次核对后同步发布。
                guard updateID == id, !quitting, !Task.isCancelled, updatePhase == .verifying else {
                    try UpdateStore.discard(id, keepingRecord: true)
                    throw CancellationError()
                }

                do {
                    try UpdateStore.publish(package)
                } catch {
                    try UpdateStore.discard(id, keepingRecord: true)
                    throw error
                }

                updatePackage = package
                updateProgress.reset(total: package.size, received: package.size ?? 0)
                updatePhase = .ready
            } catch {
                guard updateID == id else {
                    return
                }

                updateProgress.stopSampling()
                // 主动取消后立刻退出仍按取消处理；普通退出保留中断标记，重开时不自动重试。
                guard !quitting || updatePhase == .cancelling else {
                    return
                }

                do {
                    try UpdateStore.clearRecord(id)
                } catch {
                    updateFailure = .download(error.localizedDescription)
                    updatePhase = .failed
                    return
                }

                // run 已清理本次文件后，原错误排队回主线程期间仍可能接受取消。清理本身失败时必须提示。
                if updatePhase == .cancelling, (error as? UpdateTransferError)?.code != "cleanup" {
                    finishCancellation()
                    return
                }

                let reason = error.localizedDescription
                updateFailure = updatePhase == .verifying ? .verification(reason) : .download(reason)
                updatePhase = .failed
            }
        }
    }

    /// 取消仅在等待响应或接收字节时生效，进程和管道收尾前不开放重试。
    func cancelDownload() {
        guard !quitting, updatePhase.canCancel else {
            return
        }

        updatePhase = .cancelling
        updateProgress.stopSampling()
        updateTask?.cancel()
    }

    /// 展示 4 秒自动消失的底部更新提示浮层，后一次提示覆盖前一次计时。
    /// - Parameter text: 展示给用户的简短完成或取消提示。
    private func showUpdateToast(_ text: String) {
        updateToastTask?.cancel()
        updateToast = text

        updateToastTask = Task {
            try? await Task.sleep(for: .seconds(4))
            if !Task.isCancelled {
                updateToast = ""
            }
        }
    }

    /// 立即收起底部更新提示浮层并取消其自动隐藏计时。
    private func clearUpdateToast() {
        updateToastTask?.cancel()
        updateToastTask = nil
        if !updateToast.isEmpty {
            updateToast = ""
        }
    }

    /// 在临时包清理成功后显示独立的取消反馈，不覆盖网络操作结果。
    private func finishCancellation() {
        updateVisible = false
        updatePhase = .idle
        updateInfo = nil
        showUpdateToast("已取消下载")
    }

    /// 安装可重试时先回到确认页；失效包重新下载，离线恢复时先取最新发布凭据。
    func retryUpdate() {
        guard !quitting, !registeringService, !restoringUpdate, !checkingUpdate else {
            return
        }

        if case .installation(_, .retry) = updateFailure, updatePackage != nil {
            updateFailure = nil
            updateNotice = ""
            updatePhase = .ready
            return
        }

        if interruptedPackage != nil {
            retryingInterrupted = true
            hideUpdate()
            checkForUpdates(manual: true)
            return
        }

        if let info = updateInfo {
            if case .installation = updateFailure {
                updateFailure = nil
                updatePhase = .available
                return
            }

            startUpdate(info)
            return
        }

        hideUpdate()
        checkForUpdates(manual: true)
    }

    /// 仅接受当前就绪窗口的显式授权，前台操作结束后不会自动重试。
    func confirmInstall() {
        guard !quitting, !restoringUpdate, updateBlockReason.isEmpty,
              updateVisible, updatePhase == .ready, let package = updatePackage else {
            return
        }
        guard !registeringService, !busy else {
            updateNotice = registeringService ? "正在安装网络服务，请稍后再重启更新。" : "当前操作尚未完成，请稍后再重启"
            return
        }

        // 进入互斥区并让旧的状态查询失效，不能再调用带 busy 守卫的 call。
        busy = true
        activity = "正在重启并更新应用…"
        operationVersion += 1
        stopAutoStatusPolling()
        cancelSilentVerification()
        updateNotice = ""
        updatePhase = .preparing

        Task {
            await cancelUpdateCheck()
            var staged: PreparedUpdate?
            do {
                guard !recoveryNeeded else {
                    throw UpdateInstallError.retry("请先在主界面处理「上次配置操作尚未恢复完成」，再重试安装。")
                }

                // 挂载和验签可能耗时，停连前重新核对正在运行的应用身份。
                let prepared = try await UpdateInstaller.prepare(package, target: Bundle.main.bundleURL)
                staged = prepared
                guard !isRunningReplacedAppBundle() else {
                    throw UpdateInstallError.manualInstall("当前应用已被替换，请重新打开应用或从发布页手动安装。")
                }

                updatePhase = .stopping
                let stopped = await backendReply(["op": "stop_for_update"])
                guard stopped["ok"] as? Bool == true, stopped["state_known"] as? Bool == true,
                      stopped["running"] as? Bool == false else {
                    throw UpdateInstallError.retry(stopped["error"] as? String ?? "无法确认连接已停止，请刷新后重试安装。")
                }

                // 收到脚本确认前仍由本进程负责撤销记录和暂存，失败时与停连失败共用清理路径。
                apply(stopped, forOp: "stop_for_update")
                updatePhase = .installing
                try await Task.detached(priority: .userInitiated) {
                    try UpdateInstaller.handoff(prepared)
                }.value

                updateHandedOff = true
                NSApplication.shared.terminate(nil)
            } catch {
                let failure = error as? UpdateInstallError ?? .retry("安装更新失败，请重试安装。")
                await finishInstallFailure(failure, staged: staged)
            }
        }
    }

    /// 释放未交接的副本，按实际连接状态恢复主界面和原有后台检查。
    /// - Parameters:
    ///   - failure: 安装错误及可采取的下一步。
    ///   - staged: 预检成功但脚本尚未接收的交接记录和副本，预检失败时为空。
    private func finishInstallFailure(_ failure: UpdateInstallError, staged: PreparedUpdate?) async {
        let title: String
        switch updatePhase {
        case .stopping: title = "未能确认连接已停止"
        case .installing: title = "连接已停止，启动安装失败"
        default: title = "安装预检未通过"
        }

        // 清理副本可能需要删除较多文件。有效的 DMG 保留，避免临时失败后重复下载。
        do {
            if let staged {
                try await Task.detached { try UpdateInstaller.discard(staged) }.value
            }
            if case .redownload = failure, let package = updatePackage {
                updatePackage = nil
                updateInfo = nil
                try UpdateStore.discard(package.id)
            }
        } catch {
            updateNotice = error.localizedDescription
        }

        let status = await backendReply(["op": "status"])
        if status["ok"] as? Bool == true {
            apply(status, forOp: "status")
        } else {
            markStateUnknown(status["error"] as? String)
        }

        updateFailure = .installation(title, failure)
        updatePhase = .failed
        busy = false
        reconcileAutoStatusPolling()
        reconcileSilentVerification()
        flushPendingLinkStatusSync()
    }

    /// 退出决定只等待正在使用更新文件或检查缓存的任务，不等待已交接的替换脚本。
    fileprivate var hasUpdateWork: Bool {
        updateTask != nil || updateCheckTask != nil || restoreTask != nil
    }

    /// 彻底退出时结束在途检查、下载或首次校验，等待子进程及其文件清理完成。
    func finishUpdateForQuit() async {
        guard !updateHandedOff, !updatePhase.installingUpdate, !registeringService else {
            return
        }

        // 复核只读已就绪的文件。首次校验仍由下载任务持有，取消后按该 ID 清理半包。
        quitting = true
        updateTask?.cancel()
        await cancelUpdateCheck()
        await updateTask?.value
        await restoreTask?.value
    }

    /// 执行前台操作，按当前连接状态接收结果。
    /// - Parameters:
    ///   - request: 后端操作及参数。
    ///   - preservedMessage: 成功后保留的既有提示（用于失败回滚后的自动补测，避免覆盖失败原因）。
    ///   - completion: 接收本次操作是否成功的回调。
    func call(_ request: [String: Any], preservedMessage: String? = nil, completion: ((Bool) -> Void)? = nil) {
        guard !busy else { completion?(false); return }

        let op = request["op"] as? String ?? ""
        operationVersion += 1
        stopAutoStatusPolling()
        chromeStatusRefreshTask?.cancel()
        chromeStatusRefreshTask = nil
        if op == "set_browser_language" {
            browserLanguageVersion += 1
            chromeFlushTask?.cancel()
            chromeFlushTask = nil
        }
        // 仅中转名单由后端在确需重载时取消在途检测，界面按回包代次更新。
        let cancelsSilentVerify = [
            "start", "switch", "stop", "restore", "select_subscription",
            "update_subscription", "set_global_static", "set_whitelist", "set_route_exclude", "verify"
        ].contains(op)
        if cancelsSilentVerify {
            cancelSilentVerification()
        }

        busy = true
        checking = op == "verify"

        // 规则草稿可能在应用前就被拒绝，先保留已有的链路和补检错误。
        let savingTargets = op == "set_relay_only_targets"
        let savingRules = op == "set_route_exclude" || savingTargets
        let wasRunning = running
        if !savingRules {
            error = false
        }

        let restartingChrome = op == "set_browser_language" && request["restart_now"] as? Bool == true && chromeRunning
        let labels = [
            "status": "正在读取本机配置…", "select_subscription": "正在切换订阅…",
            "switch": running ? "正在验证并切换出口…" : "正在保存出口选择…",
            "set_global_static": running ? "正在切换国内流量出口并验证…" : "正在保存设置…",
            "set_sync_timezone": running ? "正在设置系统时区…" : "正在保存设置…",
            "set_whitelist": running ? "正在更新直连白名单并验证…" : "正在保存直连白名单…",
            "set_relay_only_targets": "正在保存仅走中转名单…",
            "set_route_exclude": running ? "正在更新网关与网段并验证…" : "正在保存网关与网段…",
            "set_browser_language": restartingChrome ? "正在退出并重开 Chrome 以应用语言…" : "正在更新 Chrome 语言设置…",
            "verify": "正在验证出口、系统 DNS 与网页连接…", "import_current": "正在载入当前静态 IP…",
            "import": "正在导入静态 IP…", "save": "正在保存…", "restore": "正在恢复配置…",
            "delete": "正在删除记录…", "start": "正在启动网络连接并验证出口…",
            "stop": "正在停止网络连接…", "migrate": "正在迁移本机订阅和静态 IP…",
            "add_subscription": "正在下载订阅…", "import_subscription": "正在导入订阅…",
            "update_subscription": "正在更新订阅…", "delete_subscription": "正在删除订阅…"
        ]
        let reselectFastest = op == "verify" && request["reselect_fastest"] as? Bool == true && isRunningAutoRelay
        activity = reselectFastest ? "正在筛选延迟最低节点并验证出口…" : (labels[op] ?? "正在处理…")
        let clearsExit = ["verify", "start", "stop", "switch", "select_subscription", "restore"].contains(op) || (["set_global_static", "set_whitelist"].contains(op) && running)
        if clearsExit {
            clearExitVerification()
            relayChangedNotice = ""
        }

        Task {
            let beganAt = ProcessInfo.processInfo.systemUptime
            let result = await backendReply(request)
            // 首次启动 status 返回时一次性消费更新成功文案，避免失败或后续手动刷新串用。
            let startupSummary = op == "status" ? startupUpdateMessage : ""
            if op == "status" {
                startupUpdateMessage = ""
            }
            checking = false

            let succeeded = result["ok"] as? Bool == true
            if succeeded {
                apply(result, forOp: op)
            }

            // 检测前已清空出口。若版本不合而丢弃了结果，不能继续显示后台的成功提示。
            let staleExit = succeeded && op == "verify" && isRunningAutoRelay && exitIP.isEmpty
            guard succeeded, !staleExit else {
                let originalError = staleExit ? "线路已变化，请重新检测出口。" : (result["error"] as? String ?? "操作失败。")

                // 失败可能发生在内核已启动之后。重新取实际状态，不以操作前的布尔值判断连接。
                if op != "status" {
                    activity = "正在确认失败后的连接状态…"
                    let refreshed = await backendReply(["op": "status"])
                    if refreshed["ok"] as? Bool == true { apply(refreshed, forOp: "status") }
                    else { markStateUnknown(refreshed["error"] as? String) }
                } else {
                    markStateUnknown(originalError)
                }
                if ["start", "switch", "select_subscription", "update_subscription", "restore"].contains(op)
                    && originalError.contains("均无可用中转节点") {
                    autoUnavailableBanner = originalError
                }
                refreshServiceStatus()
                let isLinkVerifyError = op == "verify"
                    && ((!serviceError.isEmpty && originalError == serviceError)
                        || (supportsNetworkRecovery && running && (!tunHealthy || linkState != "ready"))
                        || originalError.contains("当前无可用物理网络")
                        || originalError.contains("网络切换中，正在自动恢复")
                        || originalError.contains("当前网络暂不可通")
                        || originalError.contains("整机 TUN 路由未生效"))

                // 原本离线且服务可达，或回读后仍是已验证的同一条线路时，只在编辑器提示保存错误；失联或回滚换代仍走全局错误处理。
                let keepOfflineError = !wasRunning && !running && stateKnown
                let keepRunningError = (connectionVerified || (savingTargets && error && running && tun && hasVerifiedCurrentExit))
                    && serviceError.isEmpty
                if savingRules && !recoveryNeeded && (keepOfflineError || keepRunningError) {
                    ruleSaveError = originalError
                } else {
                    setMessage(originalError, isLinkError: isLinkVerifyError)
                    error = true
                }

                busy = false
                reconcileAutoStatusPolling()
                completion?(false)
                if op != "verify" {
                    reconcileSilentVerification()
                }
                reverifyIfCleared(clearsExit && op != "verify", preservedFailure: originalError)
                // verify 失败时仅拉齐积压的链路快照，不立即触发只查 TUN 的静默核验以免覆盖代理端口或网页报错。
                flushPendingLinkStatusSync(allowSilentVerify: op != "verify")
                return
            }

            // 仅当规则重载且因并发切网未带回实测 IP 时，才清空旧出口交由补验接管。
            let rulesReloadedWithoutIP = savingRules
                && result["reloaded"] as? Bool == true
                && (result["ip"] as? String ?? "").isEmpty
            if rulesReloadedWithoutIP && !exitIP.isEmpty {
                clearExitVerification(preserveLocationCache: true)
            }

            // 仅保存或换序没有重新核验出口，不能用保存成功覆盖代理端口检测失败的提示。
            let keepExitWarning = savingTargets && running && error && result["reloaded"] as? Bool != true
            if !keepExitWarning {
                if savingRules {
                    error = false
                }

                let backendMessage = result["message"] as? String ?? ""
                let fallbackMessage = backendMessage.isEmpty && serviceError.isEmpty && !recoveryNeeded
                    ? startupSummary : backendMessage
                setMessage(preservedMessage ?? fallbackMessage)
            }

            if op == "start" {
                let elapsed = ProcessInfo.processInfo.systemUptime - beganAt
                message += String(format: " 本次连接用时 %.1f 秒。", elapsed)
                if backgroundLatencyAllowed { requestBackgroundLatency() }
            }
            if !serviceError.isEmpty { error = true; if message.isEmpty { setMessage(serviceError, isLinkError: true) } }
            if recoveryNeeded { error = true; if message.isEmpty { setMessage("上次配置操作未完成，请停止连接后恢复管理。") } }
            busy = false
            reconcileAutoStatusPolling()
            if op != "verify" {
                reconcileSilentVerification()
            }
            completion?(true)
            reverifyIfCleared((clearsExit || rulesReloadedWithoutIP) && op != "verify")
            flushPendingLinkStatusSync()
        }
    }

    /// 操作前清空了出口检测，但结果没有带回新出口且仍在连接时重新实测；自动模式仅在 ready/degraded 时触发，
    /// 禁止在内部回滚后的 probing/unavailable/unknown 期间盲打 REJECT 并覆盖真实报错。
    /// - Parameters:
    ///   - cleared: 本次操作前是否清空了出口验证状态。
    ///   - preservedFailure: 失败回滚后补测时需保留的原失败提示。
    private func reverifyIfCleared(_ cleared: Bool, preservedFailure: String? = nil) {
        let canAutoVerify = !isRunningAutoRelay || autoRelayHealthy
        guard cleared, running, stateKnown, !recoveryNeeded, canAutoVerify, exitIP.isEmpty else { return }
        if supportsNetworkRecovery {
            reconcileSilentVerification()
            return
        }
        call(["op": "verify"], preservedMessage: preservedFailure)
    }

    /// 停止状态同步并撤销当前出口核验，保留最后一次运行标记供用户尝试断开。
    /// - Parameter reason: 服务失联或签名不匹配时的提示，缺省使用通用提示。
    private func markStateUnknown(_ reason: String?) {
        stateKnown = false
        stopAutoStatusPolling()
        pendingLinkStatusSync = false

        cancelSilentVerification(resetRetry: true)
        verifiedKey = nil
        clearExitVerification()
        serviceError = reason ?? "无法确认网络服务状态，请刷新或尝试停止连接。"
    }

    /// 清理当前出口实测结果；切网重测时可保留 `lastKnownExitLocation` 供相同静态 IP 复用。
    /// - Parameter preserveLocationCache: 为 true 时保留最近一次成功的归属地缓存。
    private func clearExitVerification(preserveLocationCache: Bool = false) {
        exitIP = ""
        verifiedAt = nil
        locationRequestID = UUID()
        locationTask?.cancel()
        locationTask = nil
        deferredCheckTask?.cancel()
        deferredCheckTask = nil
        exitLocation = nil
        loadingExitLocation = false
        if !preserveLocationCache {
            lastKnownExitLocation = nil
        }
    }

    /// 在连接事务提交后后台补测代理端口出口与网页连通性；失败仅提示，线路失效时按服务能力收口。
    /// - Parameter ip: 连接事务已验证的公网出口 IP。
    private func runDeferredChecks(for ip: String) {
        deferredCheckTask?.cancel()
        let requestID = locationRequestID

        // TUN 出口与 DNS 接管已在连接事务中验证；代理端口与网页连通性在后台补测，失败只提示、不回滚。
        deferredCheckTask = Task {
            let result = await backendReply(["op": "deferred_checks"])
            guard !Task.isCancelled, locationRequestID == requestID, exitIP == ip,
                  running, stateKnown, verifiedAt != nil else {
                return
            }

            deferredCheckTask = nil
            guard let check = result["deferred_checks"] as? [String: Any],
                  let status = check["status"] as? String, status != "ok" else {
                return
            }

            if status == "stale" {
                if supportsNetworkRecovery {
                    // 补检期间中转或网络发生切换，清掉旧实测并主动拉齐快照以触发静默重检。
                    clearExitVerification(preserveLocationCache: true)
                    cancelSilentVerification(resetRetry: true)
                    await syncLinkStatusOnce()
                    return
                }

                clearExitVerification()
                relayChangedNotice = check["message"] as? String ?? "线路已变化，请重新检测出口"
                return
            }

            guard check["ip"] as? String == ip else {
                return
            }

            let detail = check["message"] as? String ?? ""
            if status == "failure" {
                error = true
            }
            message += (message.isEmpty ? "" : " ") + "连接后检测：" + (detail.isEmpty ? "未完成。" : detail)
        }
    }

    /// 更新自动选点状态并维护一次性非模态不可用提示；切网未通网期间抑制弹窗，同网稳态照常提醒。
    /// - Parameter nextState: 服务返回的 `auto_relay_state`。
    private func updateAutoRelayState(_ nextState: String) {
        let suppressBanner = supportsNetworkRecovery && linkState != "ready"
        if nextState == "unavailable" {
            if !suppressBanner {
                let key = "\(autoGeneration)-\(selectionVersion)"
                if autoRelayState != "unavailable" && unavailableNoticeKey != key {
                    autoUnavailableBanner = "暂无可用中转，代理连接可能受阻，正在等待恢复。"
                    unavailableNoticeKey = key
                }
            }
            if autoRelayState != nextState { autoRelayState = nextState }
            return
        }

        if ["ready", "degraded", "inactive"].contains(nextState) {
            if !autoUnavailableBanner.isEmpty { autoUnavailableBanner = "" }
            unavailableNoticeKey = ""
        }

        if autoRelayState != nextState { autoRelayState = nextState }
    }

    /// 前台安全网轮询：支持 `network_recovery_v1` 时覆盖自动+手动模式并放宽到 15 秒，旧服务维持 5 秒。
    private func reconcileAutoStatusPolling() {
        guard sceneActive, shouldSyncLinkStatus, !busy else {
            stopAutoStatusPolling()
            return
        }

        guard autoStatusPollTask == nil else {
            return
        }

        let intervalSeconds: UInt64 = supportsNetworkRecovery ? 15 : 5
        autoStatusPollTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: intervalSeconds * 1_000_000_000)
                if Task.isCancelled { return }
                await self?.syncLinkStatusOnce()
            }
        }
    }

    private func stopAutoStatusPolling() {
        autoStatusPollTask?.cancel()
        autoStatusPollTask = nil
    }

    /// 比较服务摘要与当前出口所属的配置和网络，仅中转时还要核对节点版本。
    /// - Parameter result: 完整状态、心跳或出口验证回复。
    /// - Returns: 回复属于当前出口时为 true。
    private func matchesAutoExit(_ result: [String: Any]) -> Bool {
        result["auto_generation"] as? String == autoGeneration
            && result["network_generation"] as? Int == networkGeneration
            && (!isRelayOnlyActive || result["selection_version"] as? Int == selectionVersion)
    }

    /// 判断局部 verify 回复是否属于当前配置代次且版本未倒退，避免 5 秒心跳滞后导致有效验证被拒收。
    /// - Parameter result: 后端 verify 返回的字段。
    /// - Returns: 代次匹配且网络/选点版本不旧于本地缓存时为 true。
    private func acceptsVerifyAutoResult(_ result: [String: Any]) -> Bool {
        guard let generation = result["auto_generation"] as? String,
              !generation.isEmpty,
              generation == autoGeneration,
              let network = result["network_generation"] as? Int,
              let selection = result["selection_version"] as? Int else {
            return false
        }

        if network < networkGeneration {
            return false
        }

        return network > networkGeneration || selection >= selectionVersion
    }

    /// 同步自动选点版本，在覆盖旧版本前清除失效的出口和在途补检。
    /// - Parameter result: 服务心跳或后端全量状态，局部回复不更新版本。
    private func updateAutoVersion(_ result: [String: Any]) {
        guard autoRelay else { return }

        guard let generation = result["auto_generation"] as? String,
              let network = result["network_generation"] as? Int,
              let selection = result["selection_version"] as? Int else {
            return
        }

        // 窗口失活期间会暂停心跳，回到前台的全量状态可能是换网后的首个通知。
        if !autoGeneration.isEmpty && !matchesAutoExit(result) {
            clearExitVerification(preserveLocationCache: supportsNetworkRecovery)
            cancelSilentVerification(resetRetry: true)
            if !supportsNetworkRecovery {
                relayChangedNotice = "线路已变化，请重新检测出口"
            }
        }

        if autoGeneration != generation { autoGeneration = generation }
        networkGeneration = network
        if selectionVersion != selection { selectionVersion = selection }
    }

    /// 消费 `busy` 或在途同步期间积压的链路快照补拉请求，避免错过后台 Darwin 唤醒。
    /// - Parameter allowSilentVerify: 本次补拉完成后是否允许立即触发后台静默出口核验。
    private func flushPendingLinkStatusSync(allowSilentVerify: Bool = true) {
        guard pendingLinkStatusSync, shouldSyncLinkStatus, !busy else {
            return
        }

        pendingLinkStatusSync = false
        Task { [weak self] in
            await self?.syncLinkStatusOnce(allowSilentVerify: allowSilentVerify)
        }
    }

    /// 更新全量状态和后台摘要共用的服务能力与网关信息，局部回复缺失字段时保持原值。
    /// - Parameter result: 后端状态或服务只读摘要。
    private func updateNetworkSupport(_ result: [String: Any]) {
        if let caps = result["capabilities"] as? [String] {
            let recovery = caps.contains(networkRecoveryCapability)
            let routes = caps.contains(tunRouteExcludeCapability)
            let gateways = caps.contains(vpnGatewayCapability)
            if supportsNetworkRecovery != recovery { supportsNetworkRecovery = recovery }
            if supportsRouteExclude != routes { supportsRouteExclude = routes }
            if supportsVPNGateway != gateways { supportsVPNGateway = gateways }
        }

        // 旧地址只保留路由。DNS 发布的地址与系统路径核对结果分别来自当前服务代次。
        if let ips = result["vpn_gateway_addresses"] as? [String: [String]], vpnGatewayAddresses != ips {
            vpnGatewayAddresses = ips
        }

        if let old = result["vpn_gateway_retained"] as? [String: [String]], vpnGatewayRetained != old {
            vpnGatewayRetained = old
        }

        if let privateCIDRs = result["vpn_gateway_private_cidrs"] as? [String], vpnGatewayPrivateCIDRs != privateCIDRs {
            vpnGatewayPrivateCIDRs = privateCIDRs
        }

        if let verified = result["vpn_gateway_verified"] as? Bool, vpnGatewayVerified != verified {
            vpnGatewayVerified = verified
        }

        if let pending = result["vpn_gateway_pending"] as? Bool, vpnGatewayPending != pending {
            vpnGatewayPending = pending
        }

        if let warning = result["vpn_gateway_warning"] as? String, vpnGatewayWarning != warning {
            vpnGatewayWarning = warning
        }
    }

    /// 在后台读取一次 XPC 摘要（不门控 `sceneActive`，供 Darwin 唤醒在后台完成静默核验）。
    /// - Parameter allowSilentVerify: 状态拉齐后是否立即评估并启动后台静默核验。
    /// - Returns: 本次实际发起 XPC 查询但服务返回失败时为 false；其余情况（成功或已记为待补拉）为 true。
    @discardableResult
    private func syncLinkStatusOnce(allowSilentVerify: Bool = true) async -> Bool {
        guard shouldSyncLinkStatus else {
            return true
        }

        if busy {
            // 前台操作期间到达的 Darwin 信号或补检 stale 记为待补拉，避免 busy 结束后丢唤醒。
            pendingLinkStatusSync = true
            return true
        }

        let capturedOpVersion = operationVersion
        // 后台无周期定时器；在途请求期间到达的 Darwin 信号记为待补拉，避免丢唤醒。
        if autoStatusPollInFlightOpVersion == capturedOpVersion {
            pendingLinkStatusSync = true
            return true
        }

        // 磁盘应用包已被原地替换时立刻停止进程内直连，避免旧进程心跳反复失败伪装成中转待确认。
        if isRunningReplacedAppBundle() {
            refreshServiceStatus()
            return false
        }

        let capturedAutoGen = autoGeneration
        let capturedConfigGen = configGeneration
        autoStatusPollInFlightOpVersion = capturedOpVersion
        defer {
            if autoStatusPollInFlightOpVersion == capturedOpVersion {
                autoStatusPollInFlightOpVersion = nil
                if operationVersion == capturedOpVersion {
                    flushPendingLinkStatusSync()
                }
            }
        }

        let reply = await Task.detached(priority: .utility) {
            serviceRequest(["op": "auto_relay_status"])
        }.value

        guard !Task.isCancelled, !busy, operationVersion == capturedOpVersion, shouldSyncLinkStatus else {
            return true
        }

        guard reply["ok"] as? Bool == true else {
            refreshServiceStatus()
            if !serviceReady {
                return false
            }

            // 心跳暂时不可读只标为待确认，不触发重连、验证或重载。
            if autoRelay && autoRelayState != "unknown" {
                autoRelayState = "unknown"
            }
            return false
        }

        updateNetworkSupport(reply)

        let stillRunning = reply["running"] as? Bool ?? false
        let stillAuto = reply["auto_relay"] as? Bool ?? false
        guard stillRunning && (stillAuto == autoRelay) else {
            stopAutoStatusPolling()
            load(verify: false)
            return true
        }

        let incomingConfigGen = reply["config_generation"] as? String ?? ""
        let incomingAutoGen = reply["auto_generation"] as? String ?? ""
        let genChanged = supportsNetworkRecovery
            ? (!capturedConfigGen.isEmpty && !incomingConfigGen.isEmpty && incomingConfigGen != capturedConfigGen)
            : (!capturedAutoGen.isEmpty && !incomingAutoGen.isEmpty && incomingAutoGen != capturedAutoGen)
        if genChanged {
            stopAutoStatusPolling()
            load(verify: false)
            return true
        }

        // 先同步 linkState 与 tun，让随后的 updateAutoRelayState 按最新链路状态决定是否抑制横幅。
        if supportsNetworkRecovery {
            let previousLinkState = linkState
            let nextLinkState = reply["link_state"] as? String ?? linkState
            let nextTunHealthy = reply["tun_healthy"] as? Bool ?? tunHealthy
            let nextServiceError = reply["service_error"] as? String ?? ""

            if !incomingConfigGen.isEmpty && configGeneration != incomingConfigGen {
                configGeneration = incomingConfigGen
            }
            if linkState != nextLinkState { linkState = nextLinkState }
            if tunHealthy != nextTunHealthy { tunHealthy = nextTunHealthy }
            if tun != nextTunHealthy { tun = nextTunHealthy }

            if nextLinkState == "ready" && nextTunHealthy {
                if !serviceError.isEmpty { serviceError = "" }
            } else if nextLinkState == "tun_conflict" {
                if serviceError.isEmpty {
                    serviceError = "内核运行中，但整机 TUN 路由未生效；请停止后检查其他 VPN。"
                }
            } else if previousLinkState == "tun_conflict"
                        && ["recovering", "waiting", "ready"].contains(nextLinkState)
                        && nextServiceError.isEmpty
                        && !serviceError.isEmpty {
                // 冲突态切入恢复/等待/就绪且服务未再回报错误时，清掉遗留冲突提示。
                serviceError = ""
            }

            if !stillAuto, let nextNetGen = reply["network_generation"] as? Int {
                if !capturedConfigGen.isEmpty && nextNetGen != networkGeneration {
                    clearExitVerification(preserveLocationCache: true)
                    cancelSilentVerification(resetRetry: true)
                }
                networkGeneration = nextNetGen
            }
        }

        if stillAuto {
            let incomingState = reply["auto_relay_state"] as? String ?? "unknown"
            let previousState = autoRelayState
            updateAutoVersion(reply)
            updateAutoRelayState(incomingState)

            let exposed = ["ready", "degraded"].contains(incomingState)
            let nextRelayName = exposed ? (reply["active_relay"] as? String ?? "") : ""
            let nextSubUID = exposed ? (reply["active_subscription_uid"] as? String ?? "") : ""
            let nextFallback = exposed ? (reply["active_fallback"] as? Bool ?? false) : false
            let nextDelayMs = exposed ? (reply["active_relay_delay_ms"] as? Int) : nil

            // 按新 UID 直接计算名称并比对赋值，避免每轮先置空触发多余 SwiftUI 重绘。
            let fallbackName = nextSubUID == activeSubscriptionUID ? activeSubscriptionName : ""
            let nextSubName = exposed ? (nextSubUID.isEmpty ? "" : (
                subscriptions.first(where: { $0.uid == nextSubUID })?.name
                ?? activeAutoSubscriptions[nextSubUID].flatMap { $0.isEmpty ? nil : $0 }
                ?? (fallbackName.isEmpty ? "未知订阅" : fallbackName)
            )) : ""

            if activeAutoRelayName != nextRelayName { activeAutoRelayName = nextRelayName }
            if activeSubscriptionUID != nextSubUID { activeSubscriptionUID = nextSubUID }
            if activeFallback != nextFallback { activeFallback = nextFallback }
            if activeRelayDelayMs != nextDelayMs { activeRelayDelayMs = nextDelayMs }
            if activeSubscriptionName != nextSubName { activeSubscriptionName = nextSubName }

            if !exposed && previousState != incomingState && isRelayOnlyActive && !exitIP.isEmpty {
                clearExitVerification(preserveLocationCache: supportsNetworkRecovery)
            }
        }

        if supportsNetworkRecovery {
            if linkState == "ready" {
                startLatencySchedule()
            } else {
                stopLatencySchedule()
            }
            if allowSilentVerify {
                reconcileSilentVerification()
            }
        }

        return true
    }

    /// 计算当前待核验链路对应的版本键；仅自动仅中转模式绑定 `selectionVersion`。
    private func currentTargetVerifyKey() -> VerifiedExitKey {
        VerifiedExitKey(
            configGen: configGeneration,
            netGen: networkGeneration,
            selectionVersion: (autoRelay && isRelayOnlyActive) ? selectionVersion : nil
        )
    }

    /// 取消在途静默核验与退避重试任务，并推进 `verifyEpoch` 使旧回调失效。
    /// - Parameter resetRetry: 为 true 时清零失败封顶与锁等待计数及 `silentVerifyExhausted`。
    private func cancelSilentVerification(resetRetry: Bool = false) {
        verifyEpoch += 1
        silentVerifyTask?.cancel()
        silentVerifyTask = nil
        silentVerifyRetryTask?.cancel()
        silentVerifyRetryTask = nil
        inFlightVerifyKey = nil
        if silentVerifying { silentVerifying = false }
        if silentVerifyScheduled { silentVerifyScheduled = false }

        if resetRetry {
            silentVerifyFailCount = 0
            silentVerifyLockWaitCount = 0
            if silentVerifyExhausted { silentVerifyExhausted = false }
        }
    }

    /// 根据链路状态与已核验代次键决定是否发起一次非阻塞静默出口核验。
    private func reconcileSilentVerification() {
        let ready = serviceReady
            && running
            && stateKnown
            && !recoveryNeeded
            && supportsNetworkRecovery
            && !busy
            && linkState == "ready"
            && tunHealthy
            && !configGeneration.isEmpty
            && (!isRunningAutoRelay || autoRelayHealthy)
        guard ready else {
            let lostSession = !running || !supportsNetworkRecovery
            // 仅 busy 暂停时保留失败计数；链路、TUN 或自动中转离开就绪态后，下次恢复重新获得完整核验机会。
            let linkUnhealthy = linkState != "ready" || !tunHealthy || (isRunningAutoRelay && !autoRelayHealthy)
            cancelSilentVerification(resetRetry: lostSession || linkUnhealthy)
            if lostSession {
                verifiedKey = nil
            }
            return
        }

        let targetKey = currentTargetVerifyKey()
        if (!exitIP.isEmpty && verifiedKey == targetKey)
            || inFlightVerifyKey == targetKey
            || silentVerifyExhausted {
            return
        }

        // 代次变化时取消旧版本的在途或等待重试任务，避免过期结果覆盖新链路。
        if inFlightVerifyKey != nil && inFlightVerifyKey != targetKey {
            cancelSilentVerification(resetRetry: true)
        }

        guard silentVerifyRetryTask == nil else {
            return
        }

        runSilentVerify(for: targetKey)
    }

    /// 启动后台 `silent_verify` 子进程并在返回后校验取消标记、前台锁与代次。
    /// - Parameter targetKey: 本次核验绑定的链路版本键。
    private func runSilentVerify(for targetKey: VerifiedExitKey) {
        let capturedVerifyEpoch = verifyEpoch
        silentVerifyTask?.cancel()
        inFlightVerifyKey = targetKey
        if !silentVerifying { silentVerifying = true }

        silentVerifyTask = Task { [weak self] in
            let reply = await backendReply(["op": "silent_verify"])
            guard let self else { return }

            // 先校验取消标记与核验代次，防止晚退出的旧任务清掉新一轮任务的状态。
            guard !Task.isCancelled, self.verifyEpoch == capturedVerifyEpoch else {
                return
            }

            if self.inFlightVerifyKey == targetKey {
                self.silentVerifyTask = nil
                self.inFlightVerifyKey = nil
                if self.silentVerifying { self.silentVerifying = false }
            }

            guard !self.busy,
                  self.running,
                  self.stateKnown else {
                return
            }

            guard reply["ok"] as? Bool == true,
                  let status = reply["status"] as? String else {
                if reply["ok"] as? Bool != true,
                   let err = reply["error"] as? String,
                   err.contains("正在进行") {
                    self.scheduleSilentVerifyLockRetry()
                    return
                }

                self.silentVerifyLockWaitCount = 0
                self.handleSilentVerifyFailure()
                return
            }

            if status == "cancelled" {
                // 未被本端主动取消时，cancelled 来自非网络操作短暂占用 operation.lock，按锁等待上限重试。
                self.scheduleSilentVerifyLockRetry()
                return
            }

            if status == "not_ready" {
                let reportedLinkState = reply["link_state"] as? String ?? ""
                if !reportedLinkState.isEmpty && reportedLinkState == self.linkState {
                    // 先挂有限次短退避挡住同快照紧循环，再拉齐 XPC 快照以跟进 auto_relay_state 或 tun_healthy 变化。
                    self.scheduleSilentVerifyLockRetry()
                    await self.syncLinkStatusOnce()
                    return
                }

                self.silentVerifyLockWaitCount = 0
                if reportedLinkState.isEmpty {
                    // 后端读取服务快照失败时走退避封顶，避免立即重调形成空转循环。
                    self.handleSilentVerifyFailure()
                    return
                }

                // 后端观测到链路状态变化，主动拉齐最新快照以跟进离线或恢复态。
                await self.syncLinkStatusOnce()
                return
            }

            self.silentVerifyLockWaitCount = 0
            switch status {
            case "ok":
                guard let ip = reply["ip"] as? String, !ip.isEmpty else {
                    self.handleSilentVerifyFailure()
                    return
                }

                self.applySilentVerifySuccess(reply, ip: ip)
            case "stale":
                let synced = await self.syncLinkStatusOnce()
                if !synced && !self.busy {
                    self.handleSilentVerifyFailure()
                }
            case "failed":
                self.handleSilentVerifyFailure()
            default:
                return
            }
        }
    }

    /// 将有效的 `silent_verify` 结果写入展示态，并复用同 IP 的归属地缓存。
    /// - Parameters:
    ///   - reply: 后端返回的 `silent_verify` 成功字典。
    ///   - ip: 实测公网出口 IP。
    private func applySilentVerifySuccess(_ reply: [String: Any], ip: String) {
        let replyConfigGen = reply["config_generation"] as? String ?? configGeneration
        let replyNetGen = reply["network_generation"] as? Int ?? networkGeneration
        let replySelection = reply["selection_version"] as? Int ?? selectionVersion

        let configStale = !configGeneration.isEmpty && !replyConfigGen.isEmpty && replyConfigGen != configGeneration
        if configStale || replyNetGen < networkGeneration {
            Task { [weak self] in
                await self?.syncLinkStatusOnce()
            }
            return
        }

        let previousNetGen = networkGeneration
        if !replyConfigGen.isEmpty && configGeneration != replyConfigGen { configGeneration = replyConfigGen }
        networkGeneration = replyNetGen
        if autoRelay && (replyNetGen > previousNetGen || replySelection >= selectionVersion) {
            if selectionVersion != replySelection { selectionVersion = replySelection }
        }
        if let value = reply["link_state"] as? String, linkState != value { linkState = value }
        if let value = reply["tun_healthy"] as? Bool {
            if tunHealthy != value { tunHealthy = value }
            if tun != value { tun = value }
        }
        if autoRelay {
            if let value = reply["auto_relay_state"] as? String { updateAutoRelayState(value) }
            if let value = reply["active_relay"] as? String, activeAutoRelayName != value { activeAutoRelayName = value }
            if let value = reply["active_subscription_uid"] as? String, activeSubscriptionUID != value { activeSubscriptionUID = value }
            if let value = reply["active_subscription"] as? String, activeSubscriptionName != value { activeSubscriptionName = value }
            if let value = reply["active_fallback"] as? Bool, activeFallback != value { activeFallback = value }
            if reply.keys.contains("active_relay_delay_ms") {
                let nextDelay = reply["active_relay_delay_ms"] as? Int
                if activeRelayDelayMs != nextDelay { activeRelayDelayMs = nextDelay }
            }
        }

        let verifiedSelection: Int? = (autoRelay && isRelayOnlyActive) ? replySelection : nil
        verifiedKey = VerifiedExitKey(configGen: replyConfigGen, netGen: replyNetGen, selectionVersion: verifiedSelection)
        exitIP = ip
        verifiedAt = Date()
        if !relayChangedNotice.isEmpty { relayChangedNotice = "" }
        if !autoUnavailableBanner.isEmpty { autoUnavailableBanner = "" }
        unavailableNoticeKey = ""
        silentVerifyFailCount = 0
        silentVerifyLockWaitCount = 0
        if silentVerifyExhausted { silentVerifyExhausted = false }
        if error { error = false }
        if messageIsLinkError {
            setMessage("")
        }
        if linkState == "ready" && tunHealthy && !serviceError.isEmpty { serviceError = "" }

        applyBrowserLanguageFields(reply)
        resolveExitLocation(for: ip)
    }

    /// 优先复用同 IP 的 `ok` 归属地缓存，否则发起独立查询并清理过期缓存。
    /// - Parameter ip: 已实测的公网出口 IP。
    private func resolveExitLocation(for ip: String) {
        if let cached = lastKnownExitLocation, cached.ip == ip, cached.status == "ok" {
            locationTask?.cancel()
            locationTask = nil
            loadingExitLocation = false
            exitLocation = cached
            return
        }

        if lastKnownExitLocation?.ip != ip {
            lastKnownExitLocation = nil
        }
        loadExitLocation(for: ip)
    }

    /// 后台锁短暂竞争或服务瞬时未就绪时，做有上限的 2 秒重试且不扣减失败次数。
    private func scheduleSilentVerifyLockRetry() {
        guard linkState == "ready", tunHealthy, (!isRunningAutoRelay || autoRelayHealthy) else {
            return
        }

        silentVerifyLockWaitCount += 1
        guard silentVerifyLockWaitCount <= 5 else {
            silentVerifyLockWaitCount = 0
            handleSilentVerifyFailure()
            return
        }

        scheduleSilentVerifyRetry(after: 2)
    }

    /// 链路仍就绪但静默核验失败时，按 15s/30s/60s 退避重试，超过 3 次后封顶为待验证态。
    private func handleSilentVerifyFailure() {
        guard linkState == "ready", tunHealthy, (!isRunningAutoRelay || autoRelayHealthy) else {
            return
        }

        silentVerifyFailCount += 1
        let delays: [UInt64] = [15, 30, 60]
        guard silentVerifyFailCount <= delays.count else {
            silentVerifyExhausted = true
            return
        }

        scheduleSilentVerifyRetry(after: delays[silentVerifyFailCount - 1])
    }

    /// 在当前 `verifyEpoch` 内延迟重新协调静默核验，并在等待窗口内保持恢复态展示。
    /// - Parameter seconds: 延迟等待的秒数。
    private func scheduleSilentVerifyRetry(after seconds: UInt64) {
        let capturedVerifyEpoch = verifyEpoch
        silentVerifyRetryTask?.cancel()
        if !silentVerifyScheduled { silentVerifyScheduled = true }

        silentVerifyRetryTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: seconds * 1_000_000_000)
            guard !Task.isCancelled, let self else {
                return
            }

            self.silentVerifyRetryTask = nil
            if self.silentVerifyScheduled { self.silentVerifyScheduled = false }
            guard self.verifyEpoch == capturedVerifyEpoch else {
                return
            }

            self.reconcileSilentVerification()
        }
    }

    /// 在确认停止或切回手动模式时清理上一条自动线路的摘要和版本。
    /// - Parameters:
    ///   - preserveUnavailableBanner: 为 true 时保留切自动失败后展示的不可用横幅。
    ///   - preserveNetworkGeneration: 为 true 时保留手动模式在新能力下跟踪的 `networkGeneration`。
    private func resetRunningAutoSummary(preserveUnavailableBanner: Bool = false, preserveNetworkGeneration: Bool = false) {
        if autoRelayState != "inactive" { autoRelayState = "inactive" }
        if !activeAutoRelayName.isEmpty { activeAutoRelayName = "" }
        if !activeSubscriptionUID.isEmpty { activeSubscriptionUID = "" }
        if !activeSubscriptionName.isEmpty { activeSubscriptionName = "" }
        if activeFallback { activeFallback = false }
        if activeRelayDelayMs != nil { activeRelayDelayMs = nil }
        if !activeAutoSubscriptions.isEmpty { activeAutoSubscriptions = [:] }

        if !autoGeneration.isEmpty { autoGeneration = "" }
        if !preserveNetworkGeneration {
            networkGeneration = 0
        }
        if selectionVersion != 0 { selectionVersion = 0 }
        if !relayChangedNotice.isEmpty { relayChangedNotice = "" }
        if !preserveUnavailableBanner {
            if !autoUnavailableBanner.isEmpty { autoUnavailableBanner = "" }
            unavailableNoticeKey = ""
        }
    }

    /// 打开应用或改选出口时预先完成内核校验，使首次「开始连接」命中校验缓存；不占用操作锁。
    func prewarm() {
        guard !running, stateKnown, !recoveryNeeded, !relay.isEmpty else { return }
        prewarmTask?.cancel()
        let request: [String: Any] = ["op": "prewarm", "id": selected ?? "", "relay": relay]
        prewarmTask = Task { _ = await backendReply(request) }
    }

    /// 查询出口 IP 归属地，成功且状态为 `ok` 时同步写入 `lastKnownExitLocation`。
    /// - Parameter ip: 已实测的公网出口 IP。
    private func loadExitLocation(for ip: String) {
        locationTask?.cancel()
        let requestID = UUID()
        let capturedLangVersion = browserLanguageVersion
        locationRequestID = requestID
        exitLocation = nil
        loadingExitLocation = true
        // 地点是补充信息，独立查询，不占用连接操作或改变验证结果。
        locationTask = Task {
            let result = await backendReply(["op": "exit_location", "ip": ip])
            guard !Task.isCancelled, locationRequestID == requestID, exitIP == ip,
                  running, stateKnown, verifiedAt != nil else { return }
            if result["ok"] as? Bool == true {
                if let value: ExitLocation = decode(result["location"]), value.ip == ip {
                    exitLocation = value
                    if value.status == "ok" {
                        lastKnownExitLocation = value
                    }
                }
                if !busy, browserLanguageVersion == capturedLangVersion {
                    applyBrowserLanguageFields(result)
                }
            }
            loadingExitLocation = false
            locationTask = nil
        }
    }

    var currentUsage: SubscriptionUsage? { subscriptions.first { $0.uid == subscriptionUID }?.usage }

    /// 刷新当前订阅的到期时间与已用流量，结束后恢复链路状态轮询与静默核验调度。
    func refreshSubscriptionUsage() {
        guard !busy, !subscriptionUID.isEmpty else {
            return
        }

        let uid = subscriptionUID
        stopAutoStatusPolling()
        busy = true
        usageMessage = ""
        activity = "正在读取订阅到期时间与流量…"

        Task {
            let result = await backendReply(["op": "refresh_subscription_usage", "uid": uid])
            if result["ok"] as? Bool == true, let values: [Subscription] = decode(result["subscriptions"]) {
                subscriptions = values
                usageMessage = result["message"] as? String ?? "订阅用量已刷新。"
            } else {
                usageMessage = result["error"] as? String ?? "用量获取失败，保留上次数据。"
            }

            busy = false
            // 刷新期间置 busy=true 可能拦截到站的静默核验结果或 Darwin 唤醒，结束后补做一次协调与补拉。
            reconcileAutoStatusPolling()
            reconcileSilentVerification()
            flushPendingLinkStatusSync()
        }
    }

    /// 统一回填后端返回的 11 个 Chrome 语言与进程检测字段，供 status、verify、silent_verify 与 exit_location 共用。
    /// - Parameter result: 后端返回的字典。
    private func applyBrowserLanguageFields(_ result: [String: Any]) {
        if let value = result["browser_language"] as? Bool, browserLanguage != value { browserLanguage = value }
        if let value = result["browser_language_mode"] as? String, !value.isEmpty, browserLanguageMode != value {
            browserLanguageMode = value
        }
        if let value = result["browser_language_target"] as? String, browserLanguageTarget != value {
            browserLanguageTarget = value
        }
        if let value = result["browser_language_applied"] as? String, browserLanguageApplied != value {
            browserLanguageApplied = value
        }
        if let value = result["browser_language_pending"] as? String, browserLanguagePending != value {
            browserLanguagePending = value
        }
        if let value = result["browser_language_live"] as? String, browserLanguageLive != value {
            browserLanguageLive = value
        }
        if let value = result["browser_language_drifted"] as? Bool, browserLanguageDrifted != value {
            browserLanguageDrifted = value
        }
        if let value = result["browser_language_fallback"] as? Bool, browserLanguageFallback != value {
            browserLanguageFallback = value
        }
        if let value = result["browser_language_country_code"] as? String, browserLanguageCountryCode != value {
            browserLanguageCountryCode = value
        }
        if let value = result["chrome_installed"] as? Bool, chromeInstalled != value { chromeInstalled = value }
        if let value = result["chrome_running"] as? Bool {
            let effectiveRunning = value && ChromeLocaleOption.isChromeRunningLive
            if chromeRunning != effectiveRunning {
                chromeRunning = effectiveRunning
            }
        }

        // 若后端刚登记 pending 的瞬间 Chrome 恰好已完成退出，立即补挂 700ms 静默落盘任务，防止错过退出通知。
        if !browserLanguagePending.isEmpty && !chromeRunning && chromeFlushTask == nil {
            scheduleChromeLanguageFlush()
        }
    }

    /// 应用后端返回的状态或局部结果，验证回复不能覆盖更新的线路版本。
    /// - Parameters:
    ///   - result: 后端操作返回的字段。
    ///   - op: 产生结果的操作名。
    private func apply(_ result: [String: Any], forOp op: String = "") {
        if let values: [ExitProfile] = decode(result["profiles"]) {
            profiles = values
            if !profiles.contains(where: { $0.id == selected }) { selected = nil }
        }
        if let values: [Subscription] = decode(result["subscriptions"]) { subscriptions = values }
        if let value = result["subscription_uid"] as? String {
            if value != subscriptionUID { nodeDelays = [:]; usageMessage = "" }
            subscriptionUID = value
        }
        if let values: [String: NodeDelay] = decode(result["node_delays"]) { nodeDelays = values }
        if let value = result["subscription"] as? String { subscription = value.isEmpty ? "尚未选择订阅" : value }
        if let value = result["tun"] as? Bool { tun = value }
        if let value = result["state_known"] as? Bool { stateKnown = value }
        if let value = result["running"] as? Bool, result["state_known"] as? Bool != false { running = value; stateKnown = true }
        if let value = result["service_error"] as? String { serviceError = value }
        if let value = result["recovery_needed"] as? Bool { recoveryNeeded = value }
        if let value = result["migrated"] as? Bool { migrated = value }
        if let value = result["global_static"] as? Bool { globalStatic = value }
        if let value = result["sync_timezone"] as? Bool { syncTimezone = value }
        if let value = result["direct_whitelist"] as? [String] { directWhitelist = value }
        if let value = result["relay_only_targets"] as? [String], value != relayOnlyTargets {
            relayOnlyTargets = value
        }
        if let value = result["route_exclude_builtin"] as? [String], routeExcludeBuiltin != value { routeExcludeBuiltin = value }
        if let value = result["route_exclude_custom"] as? [String], routeExcludeCustom != value { routeExcludeCustom = value }
        if let value = result["route_exclude_gateways"] as? [String], routeExcludeGateways != value { routeExcludeGateways = value }
        if let value = result["route_exclude_limit"] as? Int, routeExcludeLimit != value { routeExcludeLimit = value }
        if let value = result["route_exclude_path"] as? String, routeExcludePath != value { routeExcludePath = value }
        if let value = result["route_exclude_error"] as? String, routeExcludeError != value { routeExcludeError = value }
        if let value = result["route_exclude_pending"] as? Bool, routeExcludePending != value { routeExcludePending = value }
        applyBrowserLanguageFields(result)
        if let value = result["timezone"] as? String { appliedTimezone = value }
        // 后端通过磁盘可执行文件查询服务，不能用子进程的 enabled 覆盖当前旧进程自身的签名状态。
        if let value = result["service_status"] as? String, ["enabled", "notRegistered"].contains(value) {
            refreshServiceStatus(reportedStatus: value)
        }

        if let value = result["backup"] as? Bool { hasBackup = value }

        // 先更新 configured_exit，使后续 updateAutoVersion 判断 isRelayOnlyActive 时读到本次配置。
        if result["configured_exit"] is NSNull { configuredServer = ""; configuredPort = 0 }
        if let proxy = result["configured_exit"] as? [String: Any] {
            configuredServer = proxy["server"] as? String ?? ""
            configuredPort = proxy["port"] as? Int ?? 0
        }

        // 能力与链路代次字段仅在回包存在对应键时更新，避免 save/verify 等局部回复误清状态。
        updateNetworkSupport(result)

        let previousConfigGen = configGeneration
        let previousNetworkGen = networkGeneration

        // 自动模式字段仅在回包存在对应键时更新，避免 verify/save 等局部响应把自动状态覆盖为 false。
        if let value = result["auto_relay"] as? Bool { autoRelay = value }

        let canApplyVerifySummary = op != "verify" || !isRunningAutoRelay || acceptsVerifyAutoResult(result)
        if canApplyVerifySummary {
            if let value = result["config_generation"] as? String, configGeneration != value { configGeneration = value }
            if let value = result["link_state"] as? String, linkState != value { linkState = value }
            if let value = result["tun_healthy"] as? Bool, tunHealthy != value { tunHealthy = value }
        }

        if op == "verify" {
            // verify 期间心跳已停，若代次一致且版本未倒退，直接同步实测对应的最新版本号与活动线路。
            if isRunningAutoRelay && canApplyVerifySummary,
               let network = result["network_generation"] as? Int,
               let selection = result["selection_version"] as? Int {
                networkGeneration = network
                selectionVersion = selection
            } else if !isRunningAutoRelay && supportsNetworkRecovery,
                      let network = result["network_generation"] as? Int {
                networkGeneration = network
            }
        } else if autoRelay {
            updateAutoVersion(result)
        } else if supportsNetworkRecovery, let network = result["network_generation"] as? Int {
            if !previousConfigGen.isEmpty && (configGeneration != previousConfigGen || network != previousNetworkGen) {
                clearExitVerification(preserveLocationCache: configGeneration == previousConfigGen)
                cancelSilentVerification(resetRetry: true)
            }
            networkGeneration = network
        }

        if canApplyVerifySummary {
            if let value = result["auto_relay_state"] as? String { updateAutoRelayState(value) }
            if let value = result["active_relay"] as? String { activeAutoRelayName = value }
            if let value = result["active_subscription_uid"] as? String { activeSubscriptionUID = value }
            if let value = result["active_subscription"] as? String { activeSubscriptionName = value }
            if let value = result["active_fallback"] as? Bool { activeFallback = value }
            if result.keys.contains("active_relay_delay_ms") { activeRelayDelayMs = result["active_relay_delay_ms"] as? Int }
            if let value = result["active_auto_subscriptions"] as? [String: String] { activeAutoSubscriptions = value }
        }

        if let values = result["nodes"] as? [String] {
            nodes = values
            activeRelay = result["relay"] as? String ?? ""
            if values.isEmpty {
                relay = ""
            } else if activeRelay == Self.autoRelayValue || values.contains(activeRelay) {
                relay = activeRelay
            } else {
                relay = Self.autoRelayValue
            }
        }
        if let value = result["selected_profile_id"] as? String { activeProfileID = value }
        if let value = result["selected_id"] as? String {
            selected = profiles.contains(where: { $0.id == value }) ? value : nil
        }

        // 局部验证只接受当前代次且版本未倒退的结果；完整事务回复已带回最新服务版本。
        if let ip = result["ip"] as? String, !ip.isEmpty, running, stateKnown,
           !isRunningAutoRelay || (canApplyVerifySummary && autoRelayHealthy && matchesAutoExit(result)) {
            exitIP = ip
            verifiedAt = Date()
            relayChangedNotice = ""
            if supportsNetworkRecovery && !configGeneration.isEmpty {
                verifiedKey = currentTargetVerifyKey()
                silentVerifyFailCount = 0
                silentVerifyLockWaitCount = 0
                if silentVerifyExhausted { silentVerifyExhausted = false }
            }
            resolveExitLocation(for: ip)
            if result["deferred_checks_pending"] as? Bool == true { runDeferredChecks(for: ip) }
        }

        if !running || !stateKnown {
            clearExitVerification()
            pendingLinkStatusSync = false
            cancelSilentVerification(resetRetry: true)
            verifiedKey = nil
            if !running && stateKnown {
                if !configGeneration.isEmpty { configGeneration = "" }
                if linkState != "inactive" { linkState = "inactive" }
                if tunHealthy { tunHealthy = false }
                resetRunningAutoSummary()
            }
        } else if !autoRelay {
            // verify 仅复测已回滚的手动线路，不能清掉切自动失败留下的顶部横幅；新能力下需保留手动网络代次。
            resetRunningAutoSummary(
                preserveUnavailableBanner: op == "verify",
                preserveNetworkGeneration: supportsNetworkRecovery
            )
        }

        if isRunningAutoRelay {
            stopManualLatencyTasks()
            stopLatencySchedule()
        } else if backgroundLatencyAllowed {
            startLatencySchedule()
            if !nodes.isEmpty && nodes.contains(where: { nodeDelays[$0] == nil }) {
                requestBackgroundLatency()
            }
        } else {
            stopLatencySchedule()
        }
    }

    private func decode<T: Decodable>(_ object: Any?) -> T? {
        guard let object, let data = try? JSONSerialization.data(withJSONObject: object) else { return nil }
        return try? JSONDecoder().decode(T.self, from: data)
    }
}

private extension NSColor {
    convenience init(rgb: UInt32) {
        self.init(srgbRed: CGFloat((rgb >> 16) & 0xFF) / 255, green: CGFloat((rgb >> 8) & 0xFF) / 255,
                  blue: CGFloat(rgb & 0xFF) / 255, alpha: 1)
    }
}

/// 界面配色：浅色取自设计稿，深色为对应的暗色版本。
enum Palette {
    /// 生成随系统浅色与暗色外观动态切换的 AppKit 颜色。
    /// - Parameters:
    ///   - light: 浅色模式下的 24 位十六进制 RGB 值。
    ///   - dark: 暗色模式下的 24 位十六进制 RGB 值。
    /// - Returns: 按当前外观实时解析的 `NSColor`。
    static func nsColor(_ light: UInt32, _ dark: UInt32) -> NSColor {
        NSColor(name: nil) { appearance in
            NSColor(rgb: appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light)
        }
    }

    /// 生成随系统浅色与暗色外观动态切换的 SwiftUI 颜色。
    /// - Parameters:
    ///   - light: 浅色模式下的 24 位十六进制 RGB 值。
    ///   - dark: 暗色模式下的 24 位十六进制 RGB 值。
    /// - Returns: 绑定动态 `NSColor` 的 SwiftUI `Color`。
    static func dynamic(_ light: UInt32, _ dark: UInt32) -> Color {
        Color(nsColor: nsColor(light, dark))
    }
    static let accent = dynamic(0x2563EB, 0x3B82F6)
    static let accentText = dynamic(0x1D4ED8, 0x93B4FB)
    static let accentSoft = dynamic(0xEEF3FE, 0x1E2A44)
    static let accentBorder = dynamic(0xC9D8FB, 0x34507F)
    static let selected = dynamic(0xF5F8FF, 0x1A2236)
    static let text = dynamic(0x111827, 0xF3F4F6)
    static let text2 = dynamic(0x4B5563, 0xA9AFBA)
    static let text3 = dynamic(0x5F6673, 0x949AA5)
    static let border = dynamic(0xE4E7EC, 0x33363D)
    static let divider = dynamic(0xEEF0F3, 0x2A2D33)
    static let surface = dynamic(0xFFFFFF, 0x1E1F23)
    static let sidebar = dynamic(0xF2F3F6, 0x18191C)
    static let subtle = dynamic(0xF7F8FA, 0x25262B)
    static let chip = dynamic(0xF2F4F7, 0x2C2E33)
    static let track = dynamic(0xCDD2DA, 0x4A4E57)
    static let idle = dynamic(0xC4CAD4, 0x555A64)
    static let success = dynamic(0x067647, 0x4ADE80)
    static let successSoft = dynamic(0xECFDF3, 0x14301F)
    static let successDot = dynamic(0x17B26A, 0x22C55E)
    static let warning = dynamic(0xB54708, 0xFDB022)
    static let warningSoft = dynamic(0xFFF4E5, 0x3A2A12)
    static let danger = dynamic(0xB42318, 0xF97066)
    static let dangerSoft = dynamic(0xFEF3F2, 0x3A1A18)
    static let dangerBorder = dynamic(0xFECDCA, 0x5A2A26)
}

/// 剩余天数仅供本次静态 IP 列表计算使用，不随资料保存。
private struct ProfileListRow: Identifiable {
    enum ExpiryStatus { case ok, soon, expired, unknown }

    let profile: ExitProfile
    let daysLeft: Int?
    var id: String { profile.id }

    var expiryStatus: ExpiryStatus {
        guard let days = daysLeft else { return .unknown }

        return days < 0 ? .expired : (days <= 14 ? .soon : .ok)
    }
}

/// 同一次列表计算或清理复核共用当天零点和日期格式器。
private struct ProfileExpiry {
    private let calendar = Calendar.current
    private let formatter = DateFormatter()
    private let today: Date

    /// 按当前系统时区确定本次计算的日期基准。
    /// - Parameter date: 用来判断到期日的本地参考时间。
    init(on date: Date = Date()) {
        today = calendar.startOfDay(for: date)

        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd"
        formatter.timeZone = calendar.timeZone
    }

    /// 计算单条静态 IP 的到期状态，未填写或无法解析时保留未知状态。
    /// - Parameter profile: 静态 IP 资料。
    /// - Returns: 带剩余天数的列表行。
    func row(for profile: ExitProfile) -> ProfileListRow {
        // 只取日期部分，按本地自然日计算，避免夏令时切换影响天数。
        let days = formatter.date(from: String(profile.expired.prefix(10))).flatMap {
            calendar.dateComponents([.day], from: today, to: calendar.startOfDay(for: $0)).day
        }

        return ProfileListRow(profile: profile, daysLeft: days)
    }
}

extension SubscriptionUsage {
    var daysLeft: Int? {
        guard let expires_at, expires_at > 0 else { return nil }
        let calendar = Calendar.current
        let date = Date(timeIntervalSince1970: Double(expires_at))
        return calendar.dateComponents([.day], from: calendar.startOfDay(for: Date()), to: calendar.startOfDay(for: date)).day
    }
    var updatedShortLabel: String {
        if status == "stale" { return "历史数据" }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        guard let date = fetched_at.flatMap({ formatter.date(from: $0) ?? ISO8601DateFormatter().date(from: $0) }) else { return "尚无数据" }
        let output = DateFormatter()
        output.dateFormat = "MM-dd HH:mm"
        return output.string(from: date)
    }
}

/// 设计稿的按钮样式：主按钮蓝底、次按钮白底描边、浅蓝强调、浅红断开、无边框图标。
struct PanelButtonStyle: ButtonStyle {
    enum Kind { case primary, secondary, tinted, danger, ghost }
    var kind: Kind = .secondary
    var height: CGFloat = 36
    var radius: CGFloat = 10
    var primaryFill: Color = Palette.accent
    @Environment(\.isEnabled) private var isEnabled

    /// 按主次级别和按压状态绘制面板按钮，主按钮可单独指定白字下的背景色。
    /// - Parameter configuration: SwiftUI 提供的标签和按压状态。
    /// - Returns: 含按钮底色、边框和点击区域的控件。
    func makeBody(configuration: Configuration) -> some View {
        let large = kind == .primary || kind == .danger
        let foreground: Color, background: Color, stroke: Color
        switch kind {
        case .primary: (foreground, background, stroke) = (.white, primaryFill, .clear)
        case .secondary: (foreground, background, stroke) = (Palette.text, Palette.surface, Palette.border)
        case .tinted: (foreground, background, stroke) = (Palette.accentText, Palette.accentSoft, .clear)
        case .danger: (foreground, background, stroke) = (Palette.danger, Palette.dangerSoft, Palette.dangerBorder)
        case .ghost: (foreground, background, stroke) = (Palette.text2, .clear, .clear)
        }

        return configuration.label
            .font(.system(size: large ? 14 : 12, weight: large || kind == .tinted ? .semibold : .medium))
            .padding(.horizontal, kind == .ghost ? 8 : (large ? 18 : 13)).frame(height: height)
            .foregroundStyle(foreground)
            .background(background, in: RoundedRectangle(cornerRadius: radius))
            .overlay(RoundedRectangle(cornerRadius: radius).strokeBorder(stroke))
            .overlay(RoundedRectangle(cornerRadius: radius).fill(Color.primary.opacity(configuration.isPressed ? 0.08 : 0)))
            .shadow(color: kind == .primary && isEnabled ? Palette.accent.opacity(0.28) : .clear, radius: 8, y: 4)
            .opacity(isEnabled ? 1 : 0.45)
            .contentShape(RoundedRectangle(cornerRadius: radius))
    }
}

/// 整块可点的卡片、列表行：只加按下反馈和禁用透明度。
struct PressableStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(isEnabled ? (configuration.isPressed ? 0.8 : 1) : 0.55)
    }
}

/// 连接状态圆点：已验证时叠加静态光晕。
struct PulseDot: View {
    var color: Color
    var animate: Bool

    var body: some View {
        Circle().fill(color).frame(width: 7, height: 7)
            .background {
                // 使用静态光晕代替 repeatForever 动画，避免每帧触发 NSHostingView 全树重绘。
                if animate {
                    Circle().fill(color.opacity(0.24)).frame(width: 15, height: 15)
                }
            }
    }
}

struct SubscriptionRow: View {
    let item: Subscription
    let selected: Bool
    let canSelect: Bool
    let canDelete: Bool
    let connected: Bool
    let onSelect: () -> Void
    let onDelete: () -> Void
    @State private var hovered = false

    private var accessibilitySummary: String {
        let state = selected ? "当前订阅" : "点击选择"
        let used = item.usage?.usedLabel ?? "未提供"
        let total = item.usage?.totalLabel ?? "未提供"
        let expiry = item.usage?.expiryLabel ?? "未提供期限"
        let history = item.usage?.status == "stale" ? "，历史数据" : ""
        return "\(item.name)，\(state)，已用 \(used)，总量 \(total)，到期 \(expiry)\(history)"
    }

    /// 头像配色按订阅 uid 固定，切换顺序不会变色。
    private var avatarColors: (Color, Color) {
        let options: [(Color, Color)] = [
            (Palette.dynamic(0xE3EBFD, 0x1E2A44), Palette.dynamic(0x1D4ED8, 0x93B4FB)),
            (Palette.dynamic(0xFDE9E2, 0x3A2018), Palette.dynamic(0xB93815, 0xF4A386)),
            (Palette.dynamic(0xE3F6EC, 0x14301F), Palette.dynamic(0x067647, 0x6EE7A0)),
            (Palette.dynamic(0xEFE8FD, 0x2A2140), Palette.dynamic(0x6D28D9, 0xC4B5FD))
        ]
        let sum = item.uid.unicodeScalars.reduce(0) { $0 + Int($1.value) }
        return options[sum % options.count]
    }

    var body: some View {
        HStack(spacing: 4) {
            Button(action: onSelect) {
                HStack(spacing: 10) {
                    Text(String(item.name.prefix(1))).font(.system(size: 14, weight: .semibold))
                        .frame(width: 32, height: 32)
                        .foregroundStyle(avatarColors.1)
                        .background(avatarColors.0, in: RoundedRectangle(cornerRadius: 9))
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(item.name).font(.system(size: 13, weight: .semibold)).foregroundStyle(Palette.text).lineLimit(1)
                            if item.usage?.status == "stale" {
                                Text("历史数据").font(.system(size: 10, weight: .medium)).foregroundStyle(Palette.warning)
                                    .padding(.horizontal, 5).padding(.vertical, 1)
                                    .background(Palette.warningSoft, in: RoundedRectangle(cornerRadius: 5)).fixedSize()
                            }
                        }
                        Text("\(item.usage?.usedLabel ?? "未提供") / \(item.usage?.totalLabel ?? "未提供")")
                            .font(.system(size: 11, design: .monospaced)).foregroundStyle(Palette.text2).lineLimit(1)
                    }
                    Spacer(minLength: 0)
                    if selected {
                        Image(systemName: "checkmark").font(.system(size: 8, weight: .heavy)).foregroundStyle(.white)
                            .frame(width: 18, height: 18).background(Palette.accent, in: Circle())
                    }
                }.contentShape(Rectangle())
            }.buttonStyle(PressableStyle()).disabled(!canSelect)
                .help(item.name + "\n已用 / 总量；以服务商订阅返回值为准。")
                .accessibilityLabel(accessibilitySummary)
            if hovered {
                Menu {
                    Button("删除订阅", role: .destructive, action: onDelete).disabled(!canDelete)
                    if connected { Text("停止连接后可删除当前订阅") }
                } label: { Image(systemName: "ellipsis").font(.system(size: 12, weight: .semibold)) }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).frame(width: 20, height: 20)
                    .help("管理「\(item.name)」").accessibilityLabel("管理订阅：\(item.name)")
            }
        }.padding(.horizontal, 10).padding(.vertical, 9)
            .background(selected ? Palette.surface : (hovered ? Color.primary.opacity(0.04) : Color.clear), in: RoundedRectangle(cornerRadius: 10))
            .shadow(color: selected ? .black.opacity(0.08) : .clear, radius: 2, y: 1)
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(selected ? Color.primary.opacity(0.06) : .clear))
            .onHover { hovered = $0 }
            .contextMenu {
                Button("删除订阅", role: .destructive, action: onDelete).disabled(!canDelete)
                if connected { Text("停止连接后可删除当前订阅") }
            }
    }
}

/// 中转节点选择弹出面板：顶部固定「自动选择（最快节点）」高亮卡片，下方滚动展示手动节点与延迟。
struct RelayPickerPopover: View {
    let nodes: [String]
    let nodeDelays: [String: NodeDelay]
    let testingNodeNames: Set<String>
    let selection: String
    let panelWidth: CGFloat
    let onSelect: (String) -> Void

    @State private var highlightedItem: String?
    @FocusState private var pickerFocused: Bool

    private var allOptions: [String] { [Model.autoRelayValue] + nodes }

    var body: some View {
        ScrollViewReader { proxy in
            VStack(alignment: .leading, spacing: 0) {
                autoOptionCard
                    .padding(.horizontal, 10)
                    .padding(.top, 10)
                    .padding(.bottom, 8)

                Rectangle()
                    .fill(Palette.divider)
                    .frame(height: 1)

                HStack {
                    Text("手动指定节点")
                    Spacer()
                    Text("共 \(nodes.count) 个")
                        .monospacedDigit()
                }
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(Palette.text3)
                .padding(.horizontal, 14)
                .padding(.top, 8)
                .padding(.bottom, 5)

                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(nodes, id: \.self) { name in
                            manualNodeRow(name)
                                .id(name)
                        }
                    }
                    .padding(.horizontal, 8)
                    .padding(.bottom, 8)
                }
                .frame(height: min(CGFloat(nodes.count) * 36 + 8, 320))
            }
            .frame(width: min(max(panelWidth, 380), 520))
            .focusable()
            .focused($pickerFocused)
            .focusEffectDisabled()
            .onKeyPress(.upArrow) {
                moveHighlight(by: -1, proxy: proxy)
                return .handled
            }
            .onKeyPress(.downArrow) {
                moveHighlight(by: 1, proxy: proxy)
                return .handled
            }
            .onKeyPress(.return) {
                guard let target = highlightedItem, allOptions.contains(target) else { return .ignored }
                onSelect(target)
                return .handled
            }
            .task {
                highlightedItem = allOptions.contains(selection) ? selection : Model.autoRelayValue
                pickerFocused = true
                // 等 popover 与 LazyVStack 完成首帧布局后再滚到当前手动节点，避免同步 onAppear 失效。
                await Task.yield()
                guard selection != Model.autoRelayValue, nodes.contains(selection) else { return }
                proxy.scrollTo(selection, anchor: .center)
            }
            .onDisappear {
                highlightedItem = nil
            }
        }
    }

    /// 响应上下方向键在自动选项与手动节点间移动焦点并滚动可见。
    /// - Parameters:
    ///   - delta: 移动偏移（-1 向上，1 向下）。
    ///   - proxy: 手动列表滚动代理。
    private func moveHighlight(by delta: Int, proxy: ScrollViewProxy) {
        let options = allOptions
        let current = highlightedItem.flatMap { options.firstIndex(of: $0) } ?? (delta > 0 ? -1 : options.count)
        let nextIndex = min(max(current + delta, 0), options.count - 1)
        let next = options[nextIndex]
        highlightedItem = next

        if next != Model.autoRelayValue {
            proxy.scrollTo(next)
        }
    }

    /// 顶部置顶的自动选择推荐卡片，点击选择自动模式。
    private var autoOptionCard: some View {
        let isSelected = selection == Model.autoRelayValue
        let isActive = highlightedItem == Model.autoRelayValue
        let cardFill = (isSelected || isActive) ? Palette.accentSoft : Palette.selected
        let borderColor = isSelected ? Palette.accent : (isActive ? Palette.accent.opacity(0.65) : Palette.accentBorder)

        return Button {
            onSelect(Model.autoRelayValue)
        } label: {
            HStack(spacing: 11) {
                Image(systemName: "bolt.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 34, height: 34)
                    .background(Palette.accent, in: RoundedRectangle(cornerRadius: 9))

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(Model.autoRelayDisplayTitle)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(Palette.text)
                            .lineLimit(1)
                        Text("推荐")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Palette.accent, in: Capsule())
                            .fixedSize()
                    }
                    Text("主机场优先 · 延迟异常自动切换")
                        .font(.system(size: 11))
                        .foregroundStyle(Palette.text2)
                        .lineLimit(1)
                }

                Spacer(minLength: 6)

                if isSelected {
                    selectedCheckmark
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 9)
            .background(cardFill, in: RoundedRectangle(cornerRadius: 10))
            .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(borderColor, lineWidth: isSelected ? 1.5 : 1))
            .contentShape(RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(PressableStyle())
        .onHover { inside in
            if inside {
                highlightedItem = Model.autoRelayValue
            }
        }
        .accessibilityLabel("\(Model.autoRelayDisplayTitle)，推荐，主机场优先，延迟异常自动切换")
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    /// 渲染单个手动节点选项行，延迟胶囊右对齐并按测速状态着色。
    /// - Parameter name: 节点名称。
    /// - Returns: 可点击的手动节点行视图。
    private func manualNodeRow(_ name: String) -> some View {
        let isSelected = selection == name
        let isActive = highlightedItem == name
        let badge = delayBadge(for: name)
        let rowFill: Color = isSelected ? Palette.selected : (isActive ? Color.primary.opacity(0.05) : Color.clear)

        return Button {
            onSelect(name)
        } label: {
            HStack(spacing: 8) {
                Text(name)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                    .foregroundStyle(Palette.text)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 8)

                Text(badge.label)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundStyle(badge.foreground)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(badge.background, in: Capsule())
                    .fixedSize()

                // 隐藏态仍占 18×18 宽度，让每行右侧延迟胶囊对齐在同一纵列。
                selectedCheckmark
                    .opacity(isSelected ? 1 : 0)
            }
            .padding(.horizontal, 8)
            .frame(height: 34)
            .background(rowFill, in: RoundedRectangle(cornerRadius: 8))
            .contentShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(PressableStyle())
        .help(name)
        .onHover { inside in
            if inside {
                highlightedItem = name
            }
        }
        .accessibilityLabel("\(name)，延迟 \(badge.label)")
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    /// 与左侧订阅列表保持一致的圆形勾选标记。
    private var selectedCheckmark: some View {
        Image(systemName: "checkmark")
            .font(.system(size: 8, weight: .heavy))
            .foregroundStyle(.white)
            .frame(width: 18, height: 18)
            .background(Palette.accent, in: Circle())
            .accessibilityHidden(true)
    }

    /// 根据测速状态返回延迟标签文本及前景色、背景色。
    /// - Parameter name: 节点名称。
    /// - Returns: 延迟文案与配色元组。
    private func delayBadge(for name: String) -> (label: String, foreground: Color, background: Color) {
        if testingNodeNames.contains(name) {
            return ("测速中…", Palette.text3, Palette.chip)
        }

        guard let delay = nodeDelays[name] else {
            return ("未测", Palette.text3, Palette.chip)
        }

        if delay.status == "ok" {
            return (delay.label, Palette.success, Palette.successSoft)
        }

        return (delay.label, Palette.warning, Palette.warningSoft)
    }
}

/// 不响应鼠标命中的图标视图，让放大镜区域的点击交由外层搜索框容器统一聚焦。
private final class PassthroughImageView: NSImageView {
    /// 忽略自身命中测试，把鼠标事件透传给父视图。
    /// - Parameter point: 父坐标系中的点击位置。
    /// - Returns: 固定返回 `nil`。
    override func hitTest(_ point: NSPoint) -> NSView? {
        nil
    }
}

/// 仅在用户主动点击时才接受第一响应者的文本输入框，阻止窗口打开或弹窗关闭时被 AppKit 自动聚焦。
private final class ClickToFocusTextField: NSTextField {
    private var allowsFocus = false
    var onFocusChange: ((Bool) -> Void)?

    override var acceptsFirstResponder: Bool {
        allowsFocus && isEnabled && !isHiddenOrHasHiddenAncestor
    }

    override var canBecomeKeyView: Bool {
        false
    }

    /// 仅在显式允许聚焦期间接收第一响应者，并通知外层挂载外部点击监听。
    /// - Returns: 成功进入编辑态时返回 `true`。
    override func becomeFirstResponder() -> Bool {
        guard allowsFocus, super.becomeFirstResponder() else {
            return false
        }

        onFocusChange?(true)
        return true
    }

    /// 用户左键点击输入框时临时放开聚焦限制，交由 AppKit 定位光标或处理拖拽选区。
    /// - Parameter event: 左键按下事件。
    override func mouseDown(with event: NSEvent) {
        withFocusAllowed {
            super.mouseDown(with: event)
        }
    }

    /// 用户右键点击输入框时临时放开聚焦限制，支持未聚焦状态下直接右键粘贴。
    /// - Parameter event: 右键按下事件。
    override func rightMouseDown(with event: NSEvent) {
        withFocusAllowed {
            super.rightMouseDown(with: event)
        }
    }

    /// 字段编辑器退出第一响应者时通知外层移除外部点击监听。
    /// - Parameter notification: AppKit 文本结束编辑通知。
    override func textDidEndEditing(_ notification: Notification) {
        super.textDidEndEditing(notification)
        onFocusChange?(false)
    }

    /// 由外层搜索框内边距或图标区域点击触发聚焦，并将光标置于当前文本末尾。
    func focusAtEnd() {
        guard currentEditor() == nil else {
            return
        }

        // AppKit 编程式聚焦默认全选文本，这里显式把选区收拢到末尾光标。
        withFocusAllowed {
            if window?.makeFirstResponder(self) == true, let editor = currentEditor() {
                let length = (stringValue as NSString).length
                editor.selectedRange = NSRange(location: length, length: 0)
            }
        }
    }

    /// 在显式用户交互期间临时放开第一响应者门禁，并在进入编辑态后挂载外部失焦监听。
    /// - Parameter body: 触发 AppKit 聚焦的同步操作。
    private func withFocusAllowed(_ body: () -> Void) {
        guard isEnabled else {
            return
        }

        allowsFocus = true
        defer { allowsFocus = false }
        body()

        if currentEditor() != nil {
            onFocusChange?(true)
        }
    }
}

/// 承载搜索图标、按需聚焦输入框与清除按钮的容器视图，统一管理命中区域、输入法保护和点击外部失焦。
private final class SearchBoxView: NSView, NSTextFieldDelegate {
    private let iconView = PassthroughImageView()
    private let textField = ClickToFocusTextField(string: "")
    private let clearButton = NSButton()
    nonisolated(unsafe) private var mouseMonitor: Any?
    private var syncedText = ""
    var onTextChange: ((String) -> Void)?

    override var isFlipped: Bool {
        true
    }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        setupSubviews()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    deinit {
        if let monitor = mouseMonitor {
            NSEvent.removeMonitor(monitor)
        }
    }

    /// 读取当前输入框文本；处于编辑态时优先读取字段编辑器中的实时内容。
    private var currentText: String {
        textField.currentEditor()?.string ?? textField.stringValue
    }

    /// 初始化放大镜图标、无边框单行输入框与清除按钮的外观和事件回调。
    private func setupSubviews() {
        let symbolConfig = NSImage.SymbolConfiguration(pointSize: 13, weight: .regular)
        iconView.image = NSImage(systemSymbolName: "magnifyingglass", accessibilityDescription: nil)?
            .withSymbolConfiguration(symbolConfig)
        iconView.imageScaling = .scaleProportionallyDown
        iconView.contentTintColor = Palette.nsColor(0x5F6673, 0x949AA5)
        iconView.setAccessibilityElement(false)
        addSubview(iconView)

        // 先关换行再开滚动，避免 NSTextFieldCell 重置横向滚动标记导致长文本无法滚动。
        textField.placeholderString = "搜索名称或 IP"
        textField.isBordered = false
        textField.isBezeled = false
        textField.drawsBackground = false
        textField.focusRingType = .none
        textField.font = .systemFont(ofSize: 13)
        textField.textColor = Palette.nsColor(0x111827, 0xF3F4F6)
        textField.usesSingleLineMode = true
        textField.cell?.wraps = false
        textField.cell?.isScrollable = true
        textField.delegate = self
        textField.onFocusChange = { [weak self] focused in
            if focused {
                self?.installMouseMonitor()
                return
            }

            self?.removeMouseMonitor()
        }
        addSubview(textField)

        clearButton.isBordered = false
        clearButton.bezelStyle = .regularSquare
        clearButton.imagePosition = .imageOnly
        clearButton.imageScaling = .scaleProportionallyDown
        clearButton.image = NSImage(systemSymbolName: "xmark.circle.fill", accessibilityDescription: "清除搜索")?
            .withSymbolConfiguration(symbolConfig)
        clearButton.contentTintColor = Palette.nsColor(0x5F6673, 0x949AA5)
        // 拒绝抢占第一响应者：未聚焦时点清除不唤醒光标，已聚焦时点清除不中断输入。
        clearButton.refusesFirstResponder = true
        clearButton.setAccessibilityLabel("清除搜索")
        clearButton.target = self
        clearButton.action = #selector(handleClear)
        clearButton.isHidden = true
        addSubview(clearButton)
    }

    /// 按固定内边距排布图标、输入框与清除按钮；预留清除按钮宽度避免编辑中途改框触发裁剪区偏移。
    override func layout() {
        super.layout()
        let padding: CGFloat = 12
        let spacing: CGFloat = 8
        let iconSize: CGFloat = 15
        let clearSize: CGFloat = 16

        iconView.frame = NSRect(
            x: padding,
            y: floor((bounds.height - iconSize) / 2),
            width: iconSize,
            height: iconSize
        )
        clearButton.frame = NSRect(
            x: max(0, bounds.width - padding - clearSize),
            y: floor((bounds.height - clearSize) / 2),
            width: clearSize,
            height: clearSize
        )

        let textLeft = iconView.frame.maxX + spacing
        let textRight = clearButton.frame.minX - spacing
        let textHeight = ceil(textField.intrinsicContentSize.height)
        textField.frame = NSRect(
            x: textLeft,
            y: floor((bounds.height - textHeight) / 2),
            width: max(0, textRight - textLeft),
            height: textHeight
        )
    }

    /// 按可用状态与清除按钮显隐更新鼠标指针区域：输入区显示文本光标，清除按钮显示箭头。
    override func resetCursorRects() {
        super.resetCursorRects()
        guard textField.isEnabled else {
            return
        }

        if clearButton.isHidden {
            addCursorRect(bounds, cursor: .iBeam)
            return
        }

        let inputArea = NSRect(x: 0, y: 0, width: max(0, clearButton.frame.minX), height: bounds.height)
        addCursorRect(inputArea, cursor: .iBeam)
        addCursorRect(clearButton.frame, cursor: .arrow)
    }

    /// 点击放大镜图标或上下内边距区域时，将焦点转交给内部输入框。
    /// - Parameter event: 左键按下事件。
    override func mouseDown(with event: NSEvent) {
        textField.focusAtEnd()
    }

    /// 在容器边缘区域右键点击时先聚焦输入框再转发事件，便于直接弹出粘贴菜单。
    /// - Parameter event: 右键按下事件。
    override func rightMouseDown(with event: NSEvent) {
        guard textField.isEnabled else {
            return
        }

        textField.focusAtEnd()
        if let editor = textField.currentEditor() {
            editor.rightMouseDown(with: event)
        }
    }

    /// 视图移出窗口时移除本地鼠标事件监听，避免悬挂回调。
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil {
            removeMouseMonitor()
        }
    }

    /// 输入内容变化时刷新清除按钮；中文输入法组合态未上屏期间暂不回写筛选词，避免列表误闪空态。
    /// - Parameter obj: AppKit 文本变更通知。
    func controlTextDidChange(_ obj: Notification) {
        let current = currentText
        updateClearButton(for: current)

        if let editor = textField.currentEditor() as? NSTextView, editor.hasMarkedText() {
            return
        }

        emitTextChange(current)
    }

    /// 非输入法组合态下按 Esc 或回车退出输入焦点，停止光标闪烁。
    /// - Parameters:
    ///   - control: 触发命令的输入控件。
    ///   - textView: 当前活跃的字段编辑器。
    ///   - commandSelector: AppKit 解析出的键盘命令选择器。
    /// - Returns: 已拦截并处理命令时返回 `true`。
    func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
        guard !textView.hasMarkedText() else {
            return false
        }

        if commandSelector == #selector(NSResponder.cancelOperation(_:))
            || commandSelector == #selector(NSResponder.insertNewline(_:)) {
            control.window?.makeFirstResponder(nil)
            return true
        }

        return false
    }

    /// 字段编辑器结束编辑时同步最终上屏文本，防止组合态未提交即失焦导致筛选词滞后。
    /// - Parameter obj: AppKit 文本结束编辑通知。
    func controlTextDidEndEditing(_ obj: Notification) {
        let current = textField.stringValue
        updateClearButton(for: current)
        emitTextChange(current)
    }

    /// 接收 SwiftUI 外部传入的搜索文本，仅在外部值相对上次同步值变化时更新输入框。
    /// - Parameter value: SwiftUI 当前绑定的搜索文本。
    func applyExternalText(_ value: String) {
        guard syncedText != value else {
            return
        }

        syncedText = value
        writeText(value)
    }

    /// 同步可用状态；更新遮罩弹出导致控件禁用时主动收起第一响应者，隐藏背景闪烁光标。
    /// - Parameter enabled: 控件当前是否可交互。
    func setEnabled(_ enabled: Bool) {
        guard textField.isEnabled != enabled else {
            return
        }

        if !enabled && textField.currentEditor() != nil {
            window?.makeFirstResponder(nil)
        }

        textField.isEnabled = enabled
        clearButton.isEnabled = enabled
        alphaValue = enabled ? 1 : 0.5
        window?.invalidateCursorRects(for: self)
    }

    /// 清空搜索文本与未上屏输入法编码，保持当前聚焦或未聚焦状态不变。
    @objc private func handleClear() {
        writeText("")
        emitTextChange("")
    }

    /// 记录最新已同步文本并回调给 SwiftUI 绑定。
    /// - Parameter value: 已确认上屏或已清空的文本。
    private func emitTextChange(_ value: String) {
        syncedText = value
        onTextChange?(value)
    }

    /// 根据搜索词是否为空切换清除按钮显隐，并刷新鼠标指针区域。
    /// - Parameter value: 当前搜索文本。
    private func updateClearButton(for value: String) {
        let shouldHide = value.isEmpty
        guard clearButton.isHidden != shouldHide else {
            return
        }

        clearButton.isHidden = shouldHide
        window?.invalidateCursorRects(for: self)
    }

    /// 将外部变更或清除动作写入输入框；编辑态下直接更新字段编辑器以保留当前焦点。
    /// - Parameter value: 目标搜索文本。
    private func writeText(_ value: String) {
        updateClearButton(for: value)
        guard currentText != value else {
            return
        }

        if let editor = textField.currentEditor() {
            (editor as? NSTextView)?.inputContext?.discardMarkedText()
            editor.string = value
            let length = (value as NSString).length
            editor.selectedRange = NSRange(location: length, length: 0)
            textField.validateEditing()
            return
        }

        textField.stringValue = value
    }

    /// 挂载同窗口鼠标按下监听：点击搜索框外部时退出编辑态，保留右键菜单与输入法候选窗点击。
    private func installMouseMonitor() {
        guard mouseMonitor == nil else {
            return
        }

        mouseMonitor = NSEvent.addLocalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        ) { [weak self] event in
            guard let self, let window = self.window else {
                return event
            }

            guard self.textField.currentEditor() != nil else {
                self.removeMouseMonitor()
                return event
            }

            // 仅拦截同一主窗口内的外部点击，放行右键粘贴菜单、顶部菜单栏与输入法候选浮窗。
            guard event.window === window else {
                return event
            }

            let point = self.convert(event.locationInWindow, from: nil)
            if !self.bounds.contains(point) {
                window.makeFirstResponder(nil)
            }

            return event
        }
    }

    /// 移除已注册的本地鼠标事件监听器。
    private func removeMouseMonitor() {
        guard let monitor = mouseMonitor else {
            return
        }

        NSEvent.removeMonitor(monitor)
        mouseMonitor = nil
    }
}

/// 静态 IP 库搜索框：桥接按需聚焦、点击外部失焦与中文输入法保护的 AppKit 搜索视图。
private struct ProfileSearchField: NSViewRepresentable {
    @Binding var text: String

    /// 创建原生搜索框容器视图并写入初始状态。
    /// - Parameter context: SwiftUI 上下文环境。
    /// - Returns: 初始化完成的 `SearchBoxView`。
    func makeNSView(context: Context) -> SearchBoxView {
        let view = SearchBoxView()
        bind(to: view, isEnabled: context.environment.isEnabled)
        return view
    }

    /// 同步最新文本绑定闭包、外部筛选词重置及可用状态。
    /// - Parameters:
    ///   - nsView: 已挂载的 `SearchBoxView`。
    ///   - context: SwiftUI 最新上下文环境。
    func updateNSView(_ nsView: SearchBoxView, context: Context) {
        bind(to: nsView, isEnabled: context.environment.isEnabled)
    }

    /// 将当前 SwiftUI 文本绑定、外部值与可用状态应用到原生视图。
    /// - Parameters:
    ///   - view: 目标 `SearchBoxView`。
    ///   - isEnabled: 环境中的控件可用状态。
    private func bind(to view: SearchBoxView, isEnabled: Bool) {
        let binding = $text
        view.onTextChange = { value in
            if binding.wrappedValue != value {
                binding.wrappedValue = value
            }
        }
        view.applyExternalText(text)
        view.setEnabled(isEnabled)
    }
}

struct ContentView: View {
    enum Filter: CaseIterable { case all, ok, soon, expired }
    enum SortKey { case name, expiry }

    // 只在自然日或系统时区变化时通知列表，沿用系统唤醒后的跨日通知。
    private static let profileDateChanges = NotificationCenter.default.publisher(for: .NSCalendarDayChanged)
        .merge(with: NotificationCenter.default.publisher(for: .NSSystemTimeZoneDidChange))
        .receive(on: DispatchQueue.main)

    @ObservedObject var model: Model
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @State private var profileReferenceDate = Date()
    @State private var search = ""
    @State private var filter: Filter = .all
    @State private var sortKey: SortKey = .expiry
    @State private var sortAscending = true
    @State private var adding = false
    @State private var editing: ExitProfile?
    @State private var profileToDelete: ExitProfile?
    @State private var purging = false
    @State private var confirming = false
    @State private var restoring = false
    @State private var addingSubscription = false
    @State private var subscriptionToDelete: Subscription?
    @State private var migrating = false
    @State private var targetSubscription: Subscription?
    @State private var nodeSelectorHovered = false
    @State private var nodePickerOpen = false
    @State private var nodeSelectorWidth: CGFloat = 420
    @State private var confirmingChromeRestart = false
    @State private var editingWhitelist = false
    @State private var editingRelayOnlyTargets = false
    @State private var editingRouteExclude = false
    /// 关闭「使用静态 IP」前的选择，重新开启时优先恢复。
    @State private var lastProfileID: String?

    private var usingStatic: Bool { model.selected != nil }
    private var locked: Bool { model.busy || !model.stateKnown || model.recoveryNeeded }

    /// 统计和清理范围取自全库，只有显示行受搜索、筛选和排序影响。
    private struct ProfileList {
        var rows: [ProfileListRow] = []
        var counts: [Filter: Int] = [:]
        var purgeableCount = 0
        var firstUsable: ExitProfile?
    }

    /// 按当前日期和时区计算静态 IP 列表，排序比较时复用每条记录的剩余天数。
    /// - Parameter date: 本轮展示或选择出口时的参考时间。
    /// - Returns: 全库统计、可见行及原始顺序下的首个可用出口。
    private func profileList(on date: Date) -> ProfileList {
        let profiles = model.profiles
        var list = ProfileList()
        list.counts[.all] = profiles.count
        guard !profiles.isEmpty else { return list }

        let expiry = ProfileExpiry(on: date)
        let selectedFilter = filter
        let query = search
        if selectedFilter == .all && query.isEmpty {
            list.rows.reserveCapacity(profiles.count)
        }

        for profile in profiles {
            let row = expiry.row(for: profile)
            let category: Filter = switch row.expiryStatus {
            case .ok, .unknown: .ok
            case .soon: .soon
            case .expired: .expired
            }
            list.counts[category, default: 0] += 1

            // 展示时只统计可清理数量，用户确认时才生成删除列表。
            if canPurge(row) {
                list.purgeableCount += 1
            }

            if list.firstUsable == nil && category != .expired {
                list.firstUsable = profile
            }

            guard selectedFilter == .all || selectedFilter == category,
                  query.isEmpty || "\(profile.name) \(profile.server)".localizedCaseInsensitiveContains(query) else {
                continue
            }

            list.rows.append(row)
        }

        list.rows.sort { [sortKey, sortAscending] a, b in
            switch sortKey {
            case .name:
                let order = a.profile.name.localizedStandardCompare(b.profile.name)
                return sortAscending ? order == .orderedAscending : order == .orderedDescending
            case .expiry:
                // 沿用未知日期的排序值，升序时置尾，降序时置首。
                let left = a.daysLeft ?? Int.max, right = b.daysLeft ?? Int.max
                return sortAscending ? left < right : left > right
            }
        }

        return list
    }

    /// 判断过期记录是否允许清理，保留已选记录及与当前出口同地址、同端口的记录。
    /// - Parameter row: 本次核对过到期日的静态 IP 行。
    /// - Returns: 可以删除时为 true。
    private func canPurge(_ row: ProfileListRow) -> Bool {
        row.expiryStatus == .expired && !isConfigured(row.profile) && row.id != model.selected
    }

    /// 确认清理时按入库顺序复核日期和出口保护条件，不受搜索、筛选和表格排序影响。
    private var expiredProfileIDs: [String] {
        let expiry = ProfileExpiry()

        return model.profiles.compactMap { profile in
            canPurge(expiry.row(for: profile)) ? profile.id : nil
        }
    }

    private func isConfigured(_ profile: ExitProfile) -> Bool {
        profile.server == model.configuredServer && profile.port == model.configuredPort
    }

    /// 当前选择（静态 IP 与中转节点）是否与已保存配置一致。
    private var selectionSaved: Bool {
        let profileSaved = model.selectedProfile.map(isConfigured) ?? model.configuredServer.isEmpty
        return profileSaved && model.relay == model.activeRelay
    }

    /// 自动检查可能在编辑或确认操作期间返回，等待现有窗口收起再展示结果。
    private var presentingEditor: Bool {
        adding || editing != nil || addingSubscription || editingWhitelist || editingRelayOnlyTargets ||
        editingRouteExclude || confirming || restoring || migrating || targetSubscription != nil ||
        subscriptionToDelete != nil || profileToDelete != nil || purging || confirmingChromeRestart || nodePickerOpen ||
        model.serviceUpdateWarning != nil
    }

    var body: some View {
        let showingUpdate = model.updateVisible && !presentingEditor
        HStack(spacing: 0) {
            sidebar.frame(width: 248)
            Rectangle().fill(Palette.border).frame(width: 1)
            ScrollView {
                VStack(alignment: .leading, spacing: 26) {
                    header
                        .alert(item: $model.serviceUpdateWarning) { package in
                            Alert(title: Text("安装网络服务后需要重新下载更新"),
                                  message: Text("安装成功后会清除已下载的 v\(package.version) 更新包。是否继续安装网络服务？"),
                                  primaryButton: .cancel(Text("取消")),
                                  secondaryButton: .default(Text("继续安装")) { model.registerService(approvedPackage: package.id) })
                        }
                    if !model.updateBanner.isEmpty {
                        Label(model.updateBanner, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(Palette.warning).textSelection(.enabled)
                    }
                    if model.appBundleReplaced {
                        replacedAppNotice
                    } else if !model.serviceReady {
                        serviceNotice
                    }
                    if !model.appBundleReplaced && !model.serviceVersionMismatch && (model.recoveryNeeded || !model.serviceError.isEmpty) { recoveryNotice }
                    if !model.autoUnavailableBanner.isEmpty { autoUnavailableNotice }
                    hero
                    exitSettings
                    library
                }.padding(.horizontal, 28).padding(.top, 24).padding(.bottom, 30)
                    .frame(maxWidth: .infinity, alignment: .topLeading)
            }.background(Palette.surface)
        }
        .foregroundStyle(Palette.text)
        .frame(minWidth: 1000, minHeight: 720)
        .disabled(showingUpdate)
        .accessibilityHidden(showingUpdate)
        .blur(radius: showingUpdate ? 2.5 : 0)
        .overlay {
            if showingUpdate {
                Palette.dynamic(0x1F2B43, 0x00040E).opacity(colorScheme == .dark ? 0.46 : 0.18)
                UpdateSheet(model: model)
            }
        }
        .overlay(alignment: .bottom) {
            if !model.updateToast.isEmpty {
                Label(model.updateToast, systemImage: "checkmark.circle")
                    .foregroundStyle(Palette.success).padding(.horizontal, 16).padding(.vertical, 10)
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 12))
                    .shadow(color: .black.opacity(0.12), radius: 8, y: 3).padding(.bottom, 17)
                    .allowsHitTesting(false)
            }
        }
        .task {
            model.load()
            await model.restoreUpdateOnce()
        }
        .onDisappear { model.hideUpdate() }
        .alert(item: Binding(get: { presentingEditor ? nil : model.updateCheckResult },
                             set: { model.updateCheckResult = $0 })) { result in
            Alert(title: Text(result.title), message: Text(result.detail),
                  primaryButton: .default(Text("好")),
                  secondaryButton: .default(Text("在 GitHub 查看")) { NSWorkspace.shared.open(UpdateSource.releasesPage) })
        }
        .onChange(of: scenePhase) { _, phase in model.setSceneActive(phase == .active) }
        .onChange(of: model.prewarmKey) { _, _ in model.prewarm() }
        .onChange(of: model.profiles.map { "\($0.id) \($0.name) \($0.server)" }) { _, _ in reconcileSelection() }
        .sheet(isPresented: $adding) { AddView(model: model) }
        .sheet(item: $editing) { profile in AddView(model: model, existing: profile) }
        .sheet(isPresented: $addingSubscription) { AddSubscriptionView(model: model) }
        .sheet(isPresented: $editingWhitelist) { WhitelistView(model: model) }
        .sheet(isPresented: $editingRelayOnlyTargets) { RelayOnlyTargetsView(model: model) }
        .sheet(isPresented: $editingRouteExclude) { RouteExcludeView(model: model) }
        .alert(model.running ? "应用这个静态出口？" : "保存这个出口选择？", isPresented: $confirming) {
            Button("取消", role: .cancel) {}
            Button(model.running ? "验证并切换" : "保存选择") {
                model.call(["op": "switch", "id": model.selected ?? "", "relay": model.relay])
            }
        } message: {
            Text("\(model.selectedProfile?.server ?? "不使用静态 IP") · \(model.relay == Model.autoRelayValue ? Model.autoRelayDisplayTitle : model.relay)\n" + (model.running ? "先备份并验证出口，失败恢复原配置。" : "保存静态 IP 和中转节点，点击开始连接后生效。"))
        }
        .alert("恢复上次配置？", isPresented: $restoring) {
            Button("取消", role: .cancel) {}
            Button("恢复") { model.call(["op": "restore"]) }
        } message: {
            Text("「仅走中转」名单将恢复到备份时的内容，旧备份没有名单时会清空。恢复可能覆盖或删除绕过 TUN 网段文件（route-exclude.conf），原文件会先备份到 standalone/backups 目录。")
        }
    }

    // MARK: - 侧栏

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "globe").font(.system(size: 17, weight: .medium)).foregroundStyle(.white)
                    .frame(width: 34, height: 34)
                    .background(Palette.accent, in: RoundedRectangle(cornerRadius: 9))
                    .shadow(color: Palette.accent.opacity(0.25), radius: 3, y: 2)
                VStack(alignment: .leading, spacing: 1) {
                    Text("静态出口").font(.system(size: 15, weight: .semibold))
                    Text("个人网络管理").font(.system(size: 11)).foregroundStyle(Palette.text2)
                }
            }.padding(.horizontal, 18).padding(.top, 20).padding(.bottom, 20)
            HStack(spacing: 6) {
                Text("机场订阅").font(.system(size: 11, weight: .semibold)).foregroundStyle(Palette.text2)
                Spacer()
                Menu {
                    Button("添加订阅链接") { addingSubscription = true }
                    Button("导入本地 YAML") { importSubscription() }
                } label: { Image(systemName: "plus").font(.system(size: 13, weight: .medium)) }
                    .menuStyle(.borderlessButton).menuIndicator(.hidden).frame(width: 26, height: 26)
                    .help("添加机场订阅").accessibilityLabel("添加机场订阅").disabled(model.busy)
            }.padding(.leading, 20).padding(.trailing, 14).padding(.bottom, 4)
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    VStack(spacing: 2) {
                        ForEach(model.subscriptions) { item in
                            SubscriptionRow(item: item, selected: item.uid == model.subscriptionUID,
                                            canSelect: !model.busy && model.stateKnown && !model.recoveryNeeded,
                                            canDelete: canDeleteSubscription(item),
                                            connected: model.running && item.uid == model.subscriptionUID,
                                            onSelect: {
                                if item.uid != model.subscriptionUID {
                                    if model.running { targetSubscription = item } else { selectSubscription(item) }
                                }
                            }, onDelete: { subscriptionToDelete = item })
                        }
                    }
                    if model.subscriptions.isEmpty {
                        VStack(spacing: 12) {
                            Image(systemName: "server.rack").font(.system(size: 24)).foregroundStyle(Palette.text3)
                            Text("还没有机场订阅").font(.callout)
                            Button("添加订阅") { addingSubscription = true }.buttonStyle(PanelButtonStyle(kind: .tinted))
                            Button("导入 YAML") { importSubscription() }.buttonStyle(.link)
                        }.frame(maxWidth: .infinity).padding(.vertical, 20).disabled(model.busy)
                    }
                    if !model.subscriptionUID.isEmpty { planCard }
                    if !model.migrated && model.subscriptions.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("已有 Clash Verge 配置？").font(.system(size: 12, weight: .semibold))
                            Text("首次使用可复制订阅与静态 IP，之后独立管理。").font(.system(size: 11)).foregroundStyle(Palette.text2)
                            Button("迁移已有配置") { migrating = true }.buttonStyle(PanelButtonStyle(kind: .secondary, height: 32)).disabled(model.busy)
                        }.padding(12).background(Palette.accentSoft, in: RoundedRectangle(cornerRadius: 12))
                    }
                }.padding(.horizontal, 12).padding(.vertical, 6)
            }
            sidebarFooter
        }.frame(maxHeight: .infinity).background(Palette.sidebar)
            .alert("切换机场订阅？", isPresented: Binding(get: { targetSubscription != nil }, set: { if !$0 { targetSubscription = nil } }), presenting: targetSubscription) { item in
                Button("取消", role: .cancel) { targetSubscription = nil }
                Button("切换") { selectSubscription(item); targetSubscription = nil }
            } message: { item in Text("切换到「\(item.name)」，保留静态出口和国内直连规则。切换过程中可能短暂影响新建连接。") }
            .alert("删除订阅？", isPresented: Binding(get: { subscriptionToDelete != nil }, set: { if !$0 { subscriptionToDelete = nil } }), presenting: subscriptionToDelete) { item in
                Button("取消", role: .cancel) { subscriptionToDelete = nil }
                Button("删除", role: .destructive) {
                    model.call(["op": "delete_subscription", "uid": item.uid]) { ok in if ok { model.load(verify: false) } }
                    subscriptionToDelete = nil
                }.disabled(!canDeleteSubscription(item))
            } message: { item in
                Text(
                    "删除本机保存的「\(item.name)」及其节点，不会取消服务商套餐。"
                    + (model.subscriptionInActiveAutoPool(item.uid) ? "\n本次自动连接的备用池仍包含该订阅，当前连接期间可能继续使用其节点，重连后不再生效。" : "")
                )
            }
            .alert("从 Clash Verge 迁移配置？", isPresented: $migrating) {
                Button("取消", role: .cancel) {}
                Button("迁移到个人版") { model.call(["op": "migrate"]) { ok in if ok { model.load(verify: false) } } }
            } message: { Text("一次性复制本机订阅和静态 IP。迁移后由个人版保存和管理，日常运行无需 Clash Verge。") }
    }

    private var planCard: some View {
        let usage = model.currentUsage
        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 6) {
                Text("当前套餐 · \(model.selectedSubscription?.name ?? "")").font(.system(size: 12, weight: .semibold)).lineLimit(1)
                Spacer(minLength: 4)
                Button { model.refreshSubscriptionUsage() } label: {
                    Image(systemName: "arrow.clockwise").font(.system(size: 12, weight: .medium)).frame(width: 28, height: 28).contentShape(Rectangle())
                }.buttonStyle(.plain).foregroundStyle(Palette.text2).disabled(model.busy)
                    .help("刷新用量").accessibilityLabel("刷新套餐用量")
            }
            HStack(spacing: 14) {
                ZStack {
                    Circle().stroke(Palette.divider, lineWidth: 7)
                    Circle().trim(from: 0, to: usage?.fraction ?? 0)
                        .stroke((usage?.fraction ?? 0) >= 0.9 ? Palette.warning : Palette.accent, style: StrokeStyle(lineWidth: 7, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Text(usage?.fraction.map { "\(Int(($0 * 100).rounded()))%" } ?? "—")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                }.frame(width: 60, height: 60)
                    .accessibilityElement(children: .ignore).accessibilityLabel("套餐用量比例")
                    .accessibilityValue(usage?.fraction.map { "\(Int($0 * 100))%" } ?? "未提供")
                VStack(alignment: .leading, spacing: 1) {
                    Text("已用流量").font(.system(size: 11)).foregroundStyle(Palette.text2)
                    Text(usage?.usedLabel ?? "未提供").font(.system(size: 17, weight: .semibold, design: .monospaced))
                        .lineLimit(1).minimumScaleFactor(0.7)
                    Text("共 \(usage?.totalLabel ?? "未提供")").font(.system(size: 11, design: .monospaced)).foregroundStyle(Palette.text2)
                        .lineLimit(1).minimumScaleFactor(0.8)
                }
            }
            VStack(spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text("到期").foregroundStyle(Palette.text2)
                    Spacer(minLength: 4)
                    Text(usage?.expiryLabel ?? "未提供期限").font(.system(size: 11, design: .monospaced))
                        .help(usage?.fullExpiryLabel ?? "服务商未提供期限")
                    if let days = usage?.daysLeft, days >= 0 {
                        Text("· 剩 \(days) 天").fontWeight(.medium).foregroundStyle(Palette.success)
                    }
                }
                HStack(spacing: 6) {
                    Text("更新").foregroundStyle(Palette.text2)
                    Spacer(minLength: 4)
                    Text(usage?.updatedShortLabel ?? "尚无数据").font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(usage?.status == "stale" ? Palette.warning : Palette.text)
                        .help(usage?.snapshotLabel ?? "尚无用量数据")
                }
                ForEach([usage?.reason ?? "", model.usageMessage].filter { !$0.isEmpty }, id: \.self) { note in
                    Text(note).foregroundStyle(Palette.text2).frame(maxWidth: .infinity, alignment: .leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }.font(.system(size: 11)).padding(.top, 12)
                .overlay(alignment: .top) { Rectangle().fill(Palette.divider).frame(height: 1) }
            Button {
                model.call(["op": "update_subscription", "uid": model.subscriptionUID]) { ok in if ok { model.load(verify: false) } }
            } label: {
                Label("更新节点", systemImage: "arrow.triangle.2.circlepath").frame(maxWidth: .infinity)
            }.buttonStyle(PanelButtonStyle(kind: .secondary, height: 38)).disabled(model.busy)
        }.padding(14)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Color.primary.opacity(0.06)))
            .shadow(color: .black.opacity(0.05), radius: 1, y: 1)
    }

    private var sidebarFooter: some View {
        let status = model.busy ? model.activity : (model.message.isEmpty ? "就绪 · 数据仅存本机" : model.message)
        return VStack(alignment: .leading, spacing: 6) {
            Button { restoring = true } label: {
                Label("恢复上次配置", systemImage: "arrow.uturn.backward").frame(maxWidth: .infinity, alignment: .leading)
            }.buttonStyle(PanelButtonStyle(kind: .ghost, height: 34)).disabled(model.busy || !model.hasBackup)
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                if model.busy { ProgressView().controlSize(.mini) }
                else { Circle().fill(model.error ? Palette.warning : Palette.successDot).frame(width: 6, height: 6) }
                Text(status).foregroundStyle(model.error ? Palette.warning : Palette.text2)
                    .lineLimit(4).textSelection(.enabled).help(status)
                Spacer(minLength: 4)
                Text("v\(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "")")
                    .font(.system(size: 11, design: .monospaced)).foregroundStyle(Palette.text3)
            }.font(.system(size: 11)).padding(.horizontal, 8)
        }.padding(.horizontal, 12).padding(.top, 10).padding(.bottom, 14)
            .overlay(alignment: .top) { Rectangle().fill(Palette.border).frame(height: 1) }
    }

    // MARK: - 主区

    private var header: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 2) {
                Text("连接概览").font(.system(size: 22, weight: .semibold))
                Text(usingStatic ? (model.globalStatic ? "公网 TCP 默认使用静态出口" : "国内直连 · 国外 TCP 默认使用静态出口") : "国内直连 · 国外经中转节点")
                    .font(.system(size: 13)).foregroundStyle(Palette.text2)
            }
            Spacer()
            Button { model.load() } label: { Label("刷新", systemImage: "arrow.clockwise") }
                .buttonStyle(PanelButtonStyle(kind: .secondary, height: 38)).disabled(model.busy)
            UpdateToolbarButton(model: model)
            Menu {
                Button(model.updatePhase.transferring && !model.restoringUpdate ? "查看更新进度…" : (model.checkingUpdate ? "正在检查更新…" : "检查更新…")) {
                    model.checkForUpdates(manual: true)
                }.disabled(model.checkingUpdate || model.registeringService || model.updatePhase.installingUpdate ||
                           !model.updateBlockReason.isEmpty)
                Button("在 GitHub 查看发布记录") { NSWorkspace.shared.open(UpdateSource.releasesPage) }
                if model.serviceReady {
                    Button("重新安装网络服务") { model.registerService() }
                        .disabled(model.running || !model.stateKnown || model.busy || !model.updateBlockReason.isEmpty)
                }
            } label: {
                Image(systemName: "slider.horizontal.3").font(.system(size: 14, weight: .medium))
                    .frame(width: 44, height: 38).contentShape(Rectangle())
            }.menuStyle(.borderlessButton).fixedSize()
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Palette.border))
                .help("检查更新与网络服务").accessibilityLabel("设置")
        }
    }

    private func notice(icon: String, title: String, detail: [String], action: String, perform: @escaping () -> Void) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Image(systemName: icon).font(.title2).foregroundStyle(Palette.warning)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.system(size: 13, weight: .semibold))
                ForEach(detail.filter { !$0.isEmpty }, id: \.self) { line in
                    Text(line).font(.system(size: 12)).foregroundStyle(Palette.text2).textSelection(.enabled)
                }
            }
            Spacer(minLength: 5)
            Button(action, action: perform).buttonStyle(PanelButtonStyle(kind: .secondary, height: 34)).disabled(model.busy)
        }.padding(14).background(Palette.warningSoft, in: RoundedRectangle(cornerRadius: 14))
    }

    private var replacedAppNotice: some View {
        notice(icon: "arrow.triangle.2.circlepath.circle",
               title: model.serviceLabel,
               detail: ["应用文件已被替换，当前窗口无法确认连接状态。重启界面不会停止服务。如果新版提示签名不匹配，更新网络服务会断开连接。"],
               action: "重启应用") {
            model.relaunchApp()
        }
    }

    private var serviceNotice: some View {
        let detail = model.serviceVersionMismatch
            ? "检测到旧版本网络服务；点击后会自动停止旧服务、清理旧应用副本与运行态，并保留你的订阅、静态 IP 与设置。"
            : "安装时需要输入一次管理员密码；订阅和静态 IP 可以先离线管理。"
        let action = model.serviceVersionMismatch ? "更新网络服务" : "安装网络服务"
        return notice(icon: "lock.shield", title: model.serviceLabel, detail: [detail], action: action) {
            model.registerService()
        }
        .disabled(!model.updateBlockReason.isEmpty)
    }

    private var recoveryNotice: some View {
        notice(icon: "exclamationmark.shield",
               title: model.recoveryNeeded ? "上次配置操作尚未恢复完成" : "网络服务状态需要确认",
               detail: [model.serviceError, model.recoveryNeeded ? "请先停止连接，确认服务停止后再选择出口或恢复配置。" : "未确认服务停止前，暂停切换订阅和启动新连接；你仍可尝试停止连接。"],
               action: "停止连接") { model.call(["op": "stop"]) { ok in if ok { model.load(verify: false) } } }
    }

    private var autoUnavailableNotice: some View {
        notice(icon: "wifi.exclamationmark",
               title: "暂无可用中转节点",
               detail: [model.autoUnavailableBanner],
               action: "知道了") { model.autoUnavailableBanner = "" }
    }

    private enum HeroRecoveryPhase {
        case offline
        case recovering
        case waiting
        case tunConflict
        case exhausted
    }

    /// 统一判定 Hero 区域的网络恢复展示阶段，避免徽章、主标题与说明重复分支。
    private var heroRecoveryPhase: HeroRecoveryPhase? {
        guard model.supportsNetworkRecovery, model.running, model.stateKnown else {
            return nil
        }

        switch model.linkState {
        case "offline": return .offline
        case "recovering": return .recovering
        case "waiting": return .waiting
        case "tun_conflict": return .tunConflict
        default: break
        }

        if model.linkState == "ready" && (!model.isRunningAutoRelay || model.autoRelayHealthy) {
            // 静默核验执行中与退避等待窗口均归为恢复中，避免重试间隙闪退为待验证。
            if model.silentVerifying || model.silentVerifyScheduled {
                return .recovering
            }

            if model.silentVerifyExhausted && !model.checking {
                return .exhausted
            }
        }

        return nil
    }

    private var statusBadge: (String, Color, Color, Color) {
        if !model.stateKnown { return ("状态未知", Palette.warningSoft, Palette.warning, Palette.warning) }
        if let phase = heroRecoveryPhase {
            switch phase {
            case .offline:
                return ("等待网络", Palette.warningSoft, Palette.warning, Palette.warning)
            case .recovering:
                return ("恢复中", Palette.warningSoft, Palette.warning, Palette.warning)
            case .waiting:
                return ("等待通网", Palette.warningSoft, Palette.warning, Palette.warning)
            case .tunConflict:
                return ("路由冲突", Palette.dangerSoft, Palette.danger, Palette.danger)
            case .exhausted:
                return ("待验证", Palette.warningSoft, Palette.warning, Palette.warning)
            }
        }
        if model.isRunningAutoRelay {
            switch model.autoRelayState {
            case "probing": return ("探测中", Palette.warningSoft, Palette.warning, Palette.warning)
            case "unavailable": return ("暂无可用中转", Palette.dangerSoft, Palette.danger, Palette.danger)
            case "unknown": return ("状态待确认", Palette.warningSoft, Palette.warning, Palette.warning)
            default: break
            }
        }
        if model.connectionVerified { return ("已连接", Palette.successSoft, Palette.success, Palette.successDot) }
        if model.running { return ("待验证", Palette.warningSoft, Palette.warning, Palette.warning) }
        return ("未连接", Palette.chip, Palette.text2, Palette.idle)
    }

    private func heroTitleText(showVerifiedIP: Bool) -> String {
        if !model.stateKnown {
            return "状态待确认"
        }

        if let phase = heroRecoveryPhase {
            switch phase {
            case .offline: return "等待网络恢复"
            case .recovering: return "正在自动恢复"
            case .waiting: return "等待网络通畅"
            case .tunConflict: return "TUN 路由未生效"
            case .exhausted: return "出口暂未确认"
            }
        }

        if showVerifiedIP {
            return model.exitIP
        }

        if model.isRunningAutoRelay {
            switch model.autoRelayState {
            case "probing": return "正在探测中转"
            case "unavailable": return "暂无可用中转"
            case "unknown": return "中转状态待确认"
            default: break
            }
        }

        return model.running ? "等待检测" : "尚未连接"
    }

    private var hero: some View {
        let badge = statusBadge
        let showVerifiedIP = model.hasVerifiedCurrentExit
        let titleText = heroTitleText(showVerifiedIP: showVerifiedIP)

        return VStack(alignment: .leading, spacing: 20) {
            HStack(alignment: .bottom, spacing: 20) {
                VStack(alignment: .leading, spacing: 16) {
                    HStack(spacing: 8) {
                        PulseDot(color: badge.3, animate: model.connectionVerified)
                        Text(badge.0).font(.system(size: 12, weight: .semibold))
                    }.foregroundStyle(badge.2).padding(.horizontal, 11).frame(height: 26)
                        .background(badge.1, in: Capsule())
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Text(model.isRunningAutoRelay && model.isRelayOnlyActive ? "上次实测公网出口" : "当前公网出口")
                                .font(.system(size: 13)).foregroundStyle(Palette.text3)
                            if model.checking || model.silentVerifying { ProgressView().controlSize(.mini) }
                        }
                        HStack(spacing: 10) {
                            Text(titleText)
                                .font(.system(size: 36, weight: showVerifiedIP ? .medium : .semibold, design: showVerifiedIP ? .monospaced : .default))
                                .textSelection(.enabled).lineLimit(1).minimumScaleFactor(0.7)
                            if showVerifiedIP {
                                Button { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(model.exitIP, forType: .string) } label: {
                                    Image(systemName: "doc.on.doc").frame(width: 28, height: 28).contentShape(Rectangle())
                                }.buttonStyle(.plain).foregroundStyle(Palette.text3).help("复制出口 IP").accessibilityLabel("复制出口 IP")
                            }
                        }
                        heroDetail
                    }
                }
                Spacer(minLength: 0)
                HStack(spacing: 10) {
                    if model.running && model.stateKnown {
                        Button("重新检测") { model.call(["op": "verify", "reselect_fastest": true]) }
                            .buttonStyle(PanelButtonStyle(kind: .ghost, height: 44)).disabled(model.busy)
                    }
                    if !model.relay.isEmpty {
                        if selectionSaved {
                            Label("已保存为默认", systemImage: "checkmark").font(.system(size: 13)).foregroundStyle(Palette.text2)
                                .labelStyle(SavedLabelStyle()).padding(.horizontal, 6)
                        } else {
                            Button { confirming = true } label: {
                                Label(model.running ? "应用所选出口" : "保存选择", systemImage: "bookmark")
                            }.buttonStyle(PanelButtonStyle(kind: .secondary, height: 44, radius: 12))
                                .disabled(model.busy || !model.stateKnown || model.recoveryNeeded)
                        }
                    }
                    if model.shouldOfferStop {
                        Button { model.call(["op": "stop"]) { ok in if ok { model.load(verify: false) } } } label: {
                            Label("断开连接", systemImage: "power").frame(minWidth: 96)
                        }.buttonStyle(PanelButtonStyle(kind: .danger, height: 44, radius: 12)).disabled(model.busy)
                    } else {
                        Button { model.call(["op": "start", "id": model.selected ?? "", "relay": model.relay]) } label: {
                            Label("开始连接", systemImage: "power").frame(minWidth: 96)
                        }.buttonStyle(PanelButtonStyle(kind: .primary, height: 44, radius: 12))
                            .disabled(model.busy || model.relay.isEmpty || model.subscriptionUID.isEmpty || !model.serviceReady || !model.stateKnown || model.recoveryNeeded)
                    }
                }
            }
            nodeSelector
        }.padding(.horizontal, 26).padding(.vertical, 24)
            .background(alignment: .topTrailing) { heroGlobe.offset(x: 96, y: -124) }
            .background(Palette.surface)
            .clipShape(RoundedRectangle(cornerRadius: 18))
            .overlay(RoundedRectangle(cornerRadius: 18).strokeBorder(Palette.border))
            .shadow(color: .black.opacity(0.07), radius: 16, y: 8)
    }

    @ViewBuilder private var heroDetail: some View {
        if model.appBundleReplaced {
            Text("磁盘上的应用已更新，请点击上方「重启应用」后重新确认连接状态")
                .font(.system(size: 13)).foregroundStyle(Palette.warning)
        } else if model.serviceVersionMismatch {
            Text("检测到旧版本网络服务，请先点击上方「更新网络服务」")
                .font(.system(size: 13)).foregroundStyle(Palette.text2)
        } else if let phase = heroRecoveryPhase {
            switch phase {
            case .offline:
                Text(model.isRelayOnlyActive
                     ? "无可用物理网络，连网后将自动恢复"
                     : "无可用物理网络，连网后将自动恢复（静态 IP 保持不变）")
                    .font(.system(size: 13)).foregroundStyle(Palette.text2)
            case .recovering:
                Text("网络已切换，正在自动连接并核验出口…").font(.system(size: 13)).foregroundStyle(Palette.text2)
            case .waiting:
                Text("当前网络暂不可通（如等待认证），通网后自动恢复").font(.system(size: 13)).foregroundStyle(Palette.warning)
            case .tunConflict:
                Text(model.serviceError.isEmpty ? "内核运行中，但整机 TUN 路由未生效；请停止后检查其他 VPN。" : model.serviceError)
                    .font(.system(size: 13)).foregroundStyle(Palette.danger)
            case .exhausted:
                Text("自动检测未通过，可点击「重新检测」重试").font(.system(size: 13)).foregroundStyle(Palette.warning)
            }
        } else if model.hasVerifiedCurrentExit {
            HStack(spacing: 6) {
                Image(systemName: "mappin.and.ellipse").foregroundStyle(Palette.accent)
                Text(model.loadingExitLocation ? "正在查询地点…" : (model.exitLocation?.label ?? "地点暂不可用"))
                    .textSelection(.enabled)
                    .help(model.exitLocation?.help ?? "连接验证后单独查询 IP 归属地，查询失败不影响网络连接。")
                if model.exitLocation?.status == "stale" { Text("历史缓存").foregroundStyle(Palette.text3) }
                if let at = model.verifiedAt { Text("· 已实测 \(at.formatted(date: .omitted, time: .standard))").foregroundStyle(Palette.text3) }
            }.font(.system(size: 13)).foregroundStyle(Palette.text2)
        } else if model.isRunningAutoRelay && !model.autoRelayHealthy {
            // 自动模式处于探测、阻断或待确认时优先显示链路状态，避免被切入 REJECT 触发的 relayChangedNotice 遮挡。
            switch model.autoRelayState {
            case "probing":
                Text("正在按需探测中转节点").font(.system(size: 13)).foregroundStyle(Palette.text2)
            case "unavailable":
                Text(model.configuredServer.isEmpty
                     ? "暂无可用中转，代理连接可能受阻，正在等待恢复"
                     : "已配置静态出口 \(model.configuredServer)（可用性待确认）· 暂无可用中转，正在等待恢复")
                    .font(.system(size: 13)).foregroundStyle(Palette.warning)
            default:
                Text(model.configuredServer.isEmpty
                     ? "中转状态待确认"
                     : "已配置静态出口 \(model.configuredServer)（可用性待确认）· 中转状态待确认")
                    .font(.system(size: 13)).foregroundStyle(Palette.warning)
            }
        } else if !model.relayChangedNotice.isEmpty {
            Text(model.relayChangedNotice).font(.system(size: 13)).foregroundStyle(Palette.warning)
        } else if model.checking {
            Text("正在通过当前线路检测…").font(.system(size: 13)).foregroundStyle(Palette.text2)
        } else if !model.serviceReady {
            Text("请先安装配套网络服务")
                .font(.system(size: 13)).foregroundStyle(Palette.text2)
        } else {
            Text(!model.stateKnown ? "无法确认连接状态，请刷新或停止连接" : (model.running ? "检测后显示实际公网出口" : "选择订阅与中转节点（静态 IP 可选），然后开始连接"))
                .font(.system(size: 13)).foregroundStyle(Palette.text2)
        }
    }

    private var heroGlobe: some View {
        Canvas { context, size in
            let rect = CGRect(origin: .zero, size: size).insetBy(dx: 20, dy: 20)
            let shading = GraphicsContext.Shading.color(Palette.accent)
            context.stroke(Path(ellipseIn: rect), with: shading, lineWidth: 1)
            for width in [rect.width * 0.4, rect.width * 0.75] {
                context.stroke(Path(ellipseIn: CGRect(x: rect.midX - width / 2, y: rect.minY, width: width, height: rect.height)), with: shading, lineWidth: 1)
            }
            var lines = Path()
            lines.move(to: CGPoint(x: rect.midX, y: rect.minY)); lines.addLine(to: CGPoint(x: rect.midX, y: rect.maxY))
            lines.move(to: CGPoint(x: rect.minX, y: rect.midY)); lines.addLine(to: CGPoint(x: rect.maxX, y: rect.midY))
            for y in [rect.minY + rect.height * 0.25, rect.minY + rect.height * 0.75] {
                let half = rect.width / 2 * 0.866
                lines.move(to: CGPoint(x: rect.midX - half, y: y)); lines.addLine(to: CGPoint(x: rect.midX + half, y: y))
            }
            context.stroke(lines, with: shading, lineWidth: 1)
        }.frame(width: 400, height: 400).opacity(0.09).allowsHitTesting(false).accessibilityHidden(true)
    }

    /// 中转节点独占一行，自动模式展示当前实际线路与延迟状态；手动模式右侧提供节点测速。
    private var nodeSelector: some View {
        let isAutoSelected = model.isDraftAutoRelay
        let delay = model.nodeDelays[model.relay]
        // 订阅无节点、服务状态未确认或待恢复时不开放选择器，防止界面与服务状态脱节。
        let canOpenPicker = !model.busy && !model.nodes.isEmpty && model.stateKnown && !model.recoveryNeeded
        let testable = model.manualLatencyAllowed && !model.busy && !model.subscriptionUID.isEmpty && !model.nodes.isEmpty && model.stateKnown && !model.recoveryNeeded
        let source = model.resolvedActiveSubscription
        let primaryTitle = nodeSelectorPrimaryTitle(sourceName: source.name)
        let selectorBorder = (nodeSelectorHovered || nodePickerOpen) && canOpenPicker
            ? Palette.accent.opacity(0.6)
            : (isAutoSelected ? Palette.accentBorder : Palette.border)

        return HStack(spacing: 10) {
            Button {
                nodePickerOpen.toggle()
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: isAutoSelected ? "bolt.fill" : "server.rack")
                        .font(.system(size: isAutoSelected ? 14 : 15, weight: isAutoSelected ? .semibold : .regular))
                        .foregroundStyle(isAutoSelected ? Color.white : Palette.accent)
                        .frame(width: 34, height: 34)
                        .background(isAutoSelected ? Palette.accent : Palette.accentSoft, in: RoundedRectangle(cornerRadius: 9))

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(isAutoSelected ? "中转节点 · 自动选择（主机场优先）" : "中转节点 · 点击切换")
                                .font(.system(size: 11)).foregroundStyle(Palette.text3)
                            if isAutoSelected && model.isRunningAutoRelay && model.autoRelayHealthy && model.activeFallback {
                                Text("备用").font(.system(size: 10, weight: .semibold)).foregroundStyle(Palette.warning)
                                    .padding(.horizontal, 5).padding(.vertical, 1)
                                    .background(Palette.warningSoft, in: RoundedRectangle(cornerRadius: 5)).fixedSize()
                            }
                            if isAutoSelected && model.isRunningAutoRelay && model.autoRelayHealthy && source.removed {
                                Text("已从订阅列表移除").font(.system(size: 10, weight: .medium)).foregroundStyle(Palette.text2)
                                    .padding(.horizontal, 5).padding(.vertical, 1)
                                    .background(Palette.chip, in: RoundedRectangle(cornerRadius: 5)).fixedSize()
                            }
                        }
                        Text(primaryTitle)
                            .font(.system(size: 14, weight: .semibold)).foregroundStyle(Palette.text).lineLimit(1).truncationMode(.middle)
                    }

                    Spacer(minLength: 8)

                    if isAutoSelected {
                        autoRelayStatusPill
                    } else if !model.relay.isEmpty {
                        Label(model.nodeDelayLabel(model.relay), systemImage: "waveform.path.ecg")
                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                            .foregroundStyle(delay?.status == "ok" ? Palette.success : Palette.text3)
                            .padding(.horizontal, 9).padding(.vertical, 4)
                            .background(delay?.status == "ok" ? Palette.successSoft : Palette.chip, in: Capsule()).fixedSize()
                    }

                    Image(systemName: "chevron.up.chevron.down").font(.system(size: 11, weight: .semibold)).foregroundStyle(Palette.text3)
                }
                .padding(.horizontal, 10)
                .frame(height: 54)
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(selectorBorder))
                .contentShape(RoundedRectangle(cornerRadius: 12))
            }
            .buttonStyle(PressableStyle())
            .disabled(!canOpenPicker)
            .background {
                GeometryReader { proxy in
                    Color.clear
                        .onAppear { nodeSelectorWidth = proxy.size.width }
                        .onChange(of: proxy.size.width) { _, width in nodeSelectorWidth = width }
                }
            }
            .popover(isPresented: $nodePickerOpen, arrowEdge: .bottom) {
                RelayPickerPopover(nodes: model.nodes,
                                   nodeDelays: model.nodeDelays,
                                   testingNodeNames: model.testingNodeNames,
                                   selection: model.relay,
                                   panelWidth: nodeSelectorWidth,
                                   onSelect: selectRelayFromPopover)
            }
            .onChange(of: canOpenPicker) { _, allowed in
                if !allowed {
                    nodePickerOpen = false
                    nodeSelectorHovered = false
                }
            }
            .onChange(of: nodePickerOpen) { _, open in
                if !open {
                    nodeSelectorHovered = false
                }
            }
            .onHover { nodeSelectorHovered = $0 }
            .accessibilityLabel("选择中转节点")
            .accessibilityValue(primaryTitle)
            .help(model.relay.isEmpty ? "先选择机场订阅，再选择中转节点" : (isAutoSelected ? model.nodeDelayHelp(Model.autoRelayValue) : model.relay + "\n" + model.nodeDelayHelp(model.relay)))

            if !model.latencyProgress.isEmpty {
                ProgressView().controlSize(.small)
                Text(model.latencyProgress).font(.system(size: 12).monospacedDigit()).foregroundStyle(Palette.text2).fixedSize()
                Button("取消测速") { model.cancelLatencyTest() }.buttonStyle(PanelButtonStyle(kind: .secondary, height: 40))
            } else {
                Button { model.testNodeLatencies(onlySelected: true) } label: { Label("测当前节点", systemImage: "speedometer") }
                    .buttonStyle(PanelButtonStyle(kind: .secondary, height: 40)).disabled(!testable || model.relay.isEmpty || isAutoSelected)
                Button { model.testNodeLatencies() } label: { Label("测全部节点", systemImage: "arrow.clockwise") }
                    .buttonStyle(PanelButtonStyle(kind: .tinted, height: 40)).disabled(!testable)
                    .help(model.manualLatencyAllowed
                          ? "测速全部节点；应用打开期间每 10 分钟也会自动测速。"
                          : (model.isRunningAutoRelay || (!model.running && model.isDraftAutoRelay)
                             ? "自动选择模式下由服务按需探测，手动测速已暂停。"
                             : "等待网络恢复就绪后可测速。"))
            }
        }
    }

    /// 处理弹出面板中的节点点选：关闭面板并按需更新当前中转节点选择。
    /// - Parameter target: 目标节点名或 `Model.autoRelayValue`。
    private func selectRelayFromPopover(_ target: String) {
        nodePickerOpen = false
        nodeSelectorHovered = false

        // 重复点击当前项仅关闭面板，不重复触发状态写入或后端切换。
        guard target != model.relay || (model.running && target != model.activeRelay) else { return }

        // 离线直接更新草稿；连接中等待后端切换落盘，避免在途期间展示未生效节点。
        if !model.running {
            model.relay = target
        }
        model.chooseRelay(target)
    }

    private func nodeSelectorPrimaryTitle(sourceName: String) -> String {
        if model.relay.isEmpty {
            return "请选择订阅和节点"
        }

        if !model.isDraftAutoRelay {
            return model.relay
        }

        if !model.isRunningAutoRelay {
            return Model.autoRelayDisplayTitle
        }

        if model.supportsNetworkRecovery {
            // 物理离线或认证页等待期间展示温和等待文案，避免与上方 Hero 恢复态语义冲突。
            if model.linkState == "offline" {
                return "等待物理网络恢复"
            }

            if model.linkState == "waiting" {
                return "等待当前网络通畅"
            }
        }

        switch model.autoRelayState {
        case "probing":
            return "正在按需探测中转节点"
        case "unavailable":
            return "暂无可用中转，代理连接可能受阻，正在等待恢复"
        case "unknown":
            return "中转状态待确认"
        case "ready", "degraded":
            if !model.activeAutoRelayName.isEmpty {
                let prefix = sourceName.isEmpty ? "" : "\(sourceName) · "
                return "当前：\(prefix)\(model.activeAutoRelayName)"
            }
            return Model.autoRelayDisplayTitle
        default:
            return Model.autoRelayDisplayTitle
        }
    }

    @ViewBuilder private var autoRelayStatusPill: some View {
        if !model.isRunningAutoRelay {
            Text("按需探测")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Palette.text3)
                .padding(.horizontal, 9).padding(.vertical, 4)
                .background(Palette.chip, in: Capsule()).fixedSize()
        } else if model.supportsNetworkRecovery && ["offline", "waiting"].contains(model.linkState) {
            Text(model.linkState == "offline" ? "等待网络" : "等待通网")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Palette.warning)
                .padding(.horizontal, 9).padding(.vertical, 4)
                .background(Palette.warningSoft, in: Capsule()).fixedSize()
        } else {
            switch model.autoRelayState {
            case "ready":
                if let delay = model.activeRelayDelayMs {
                    Label("\(delay) ms · 已达标", systemImage: "waveform.path.ecg")
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundStyle(Palette.success)
                        .padding(.horizontal, 9).padding(.vertical, 4)
                        .background(Palette.successSoft, in: Capsule()).fixedSize()
                }
            case "degraded":
                if let delay = model.activeRelayDelayMs {
                    Label("\(delay) ms · 可用但较慢", systemImage: "waveform.path.ecg")
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundStyle(Palette.warning)
                        .padding(.horizontal, 9).padding(.vertical, 4)
                        .background(Palette.warningSoft, in: Capsule()).fixedSize()
                }
            case "probing":
                HStack(spacing: 5) {
                    ProgressView().controlSize(.mini)
                    Text("探测中").font(.system(size: 12, weight: .medium))
                }
                .foregroundStyle(Palette.warning)
                .padding(.horizontal, 9).padding(.vertical, 4)
                .background(Palette.warningSoft, in: Capsule()).fixedSize()
            case "unavailable":
                Text("已阻断等待恢复")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Palette.danger)
                    .padding(.horizontal, 9).padding(.vertical, 4)
                    .background(Palette.dangerSoft, in: Capsule()).fixedSize()
            default:
                Text("待确认")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Palette.warning)
                    .padding(.horizontal, 9).padding(.vertical, 4)
                    .background(Palette.warningSoft, in: Capsule()).fixedSize()
            }
        }
    }

    // MARK: - 静态 IP 库

    /// 静态 IP 库的分类、表格和清理提示共用本次计算结果。
    private var library: some View {
        // 唤醒、重新打开窗口或其他重绘可能早于跨日通知，过了当天就按实时时间计算。
        let date = Calendar.current.isDateInToday(profileReferenceDate) ? profileReferenceDate : Date()
        let list = profileList(on: date)

        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Text("静态 IP 库").font(.system(size: 17, weight: .semibold))
                Text("\(model.profiles.count)").font(.system(size: 12, weight: .medium, design: .monospaced)).foregroundStyle(Palette.text2)
                    .padding(.horizontal, 8).padding(.vertical, 1).background(Palette.chip, in: Capsule())
                Spacer()
                Button { importCSV() } label: { Label("导入 CSV", systemImage: "square.and.arrow.down") }
                    .buttonStyle(PanelButtonStyle(kind: .secondary, height: 38))
                Button { adding = true } label: { Label("添加", systemImage: "plus") }
                    .buttonStyle(PanelButtonStyle(kind: .tinted, height: 38))
            }.disabled(model.busy)
            if model.profiles.isEmpty {
                VStack(spacing: 10) {
                    Image(systemName: "externaldrive.badge.plus").font(.system(size: 28, weight: .light)).foregroundStyle(Palette.text3)
                    Text("还没有保存的静态 IP").font(.headline)
                    Text("导入服务商 CSV，或添加代理地址和账号。也可以不用静态 IP，仅通过中转节点连接。").font(.caption).foregroundStyle(Palette.text2)
                    Button("导入 CSV") { importCSV() }.buttonStyle(PanelButtonStyle(kind: .tinted)).disabled(model.busy)
                }.frame(maxWidth: .infinity).padding(28)
                    .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Palette.border))
            } else {
                HStack(spacing: 10) {
                    HStack(spacing: 6) {
                        ForEach(Filter.allCases, id: \.self) { item in
                            filterChip(item, count: list.counts[item, default: 0])
                        }
                    }
                    Spacer(minLength: 8)
                    ProfileSearchField(text: $search)
                        .frame(width: 220, height: 36)
                        .background(Palette.chip, in: RoundedRectangle(cornerRadius: 10))
                }
                profileTable(list.rows, expiredCount: list.purgeableCount)
            }
        }
        .onReceive(Self.profileDateChanges) { _ in
            profileReferenceDate = Date()
        }
        .alert("删除这个静态 IP？", isPresented: Binding(get: { profileToDelete != nil }, set: { if !$0 { profileToDelete = nil } }), presenting: profileToDelete) { profile in
            Button("取消", role: .cancel) { profileToDelete = nil }
            Button("删除", role: .destructive) {
                model.call(["op": "delete", "id": profile.id])
                profileToDelete = nil
            }
        } message: { profile in Text("删除「\(profile.name)」的本机记录和钥匙串密码。删除后，需重新添加才能再次选择这个出口。") }
        .alert("清理已过期的静态 IP？", isPresented: $purging) {
            Button("取消", role: .cancel) {}
            // 弹窗打开后选择、运行出口或日期可能变化，确认时重新核对删除范围。
            Button("全部删除", role: .destructive) { purgeExpired(expiredProfileIDs) }
        } message: { Text("删除 \(list.purgeableCount) 个已过期静态 IP 的本机记录和钥匙串密码。正在使用的出口不会被删除。") }
    }

    /// 显示静态 IP 分类及全库计数。
    /// - Parameters:
    ///   - item: 筛选类别。
    ///   - count: 该类别在搜索前的记录数。
    /// - Returns: 可切换筛选条件的按钮视图。
    private func filterChip(_ item: Filter, count: Int) -> some View {
        let on = filter == item
        let (label, dot): (String, Color?) = switch item {
        case .all: ("全部", nil)
        case .ok: ("可用", Palette.successDot)
        case .soon: ("即将到期", Palette.dynamic(0xF79009, 0xFDB022))
        case .expired: ("已过期", Palette.dynamic(0xF04438, 0xF97066))
        }

        return Button { filter = item } label: {
            HStack(spacing: 6) {
                if let dot { Circle().fill(dot).frame(width: 7, height: 7) }
                Text(label).font(.system(size: 12, weight: .medium))
                Text("\(count)").font(.system(size: 11, design: .monospaced)).foregroundStyle(on ? Palette.accentText : Palette.text3)
            }.padding(.horizontal, 12).frame(height: 32)
                .foregroundStyle(on ? Palette.accentText : Palette.text)
                .background(on ? Palette.accentSoft : Palette.surface, in: Capsule())
                .overlay(Capsule().strokeBorder(on ? Palette.accentBorder : Palette.border))
                .contentShape(Capsule())
        }.buttonStyle(PressableStyle()).accessibilityAddTraits(on ? .isSelected : [])
    }

    private func sortButton(_ title: String, _ key: SortKey) -> some View {
        Button {
            if sortKey == key { sortAscending.toggle() } else { sortKey = key; sortAscending = true }
        } label: {
            HStack(spacing: 4) {
                Text(title)
                Image(systemName: sortKey == key ? (sortAscending ? "arrow.up" : "arrow.down") : "arrow.up.arrow.down")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundStyle(sortKey == key ? Palette.accentText : Palette.idle)
            }.contentShape(Rectangle())
        }.buttonStyle(.plain)
    }

    private func columns<A: View, B: View, C: View, D: View, E: View>(_ a: A, _ b: B, _ c: C, _ d: D, _ e: E) -> some View {
        HStack(spacing: 12) {
            a.frame(width: 22)
            b.frame(minWidth: 110, maxWidth: .infinity, alignment: .leading)
            c.frame(minWidth: 150, maxWidth: .infinity, alignment: .leading)
            d.frame(width: 64, alignment: .leading)
            e.frame(width: 170, alignment: .leading)
        }
    }

    /// 展示筛选后的静态 IP 和全库清理入口。
    /// - Parameters:
    ///   - rows: 已按当前排序方式排列的显示行。
    ///   - expiredCount: 全库可清理的过期记录数。
    /// - Returns: 静态 IP 表格视图。
    private func profileTable(_ rows: [ProfileListRow], expiredCount: Int) -> some View {
        let lastID = rows.last?.id
        let selectedServer = model.selectedProfile?.server

        return VStack(spacing: 0) {
            HStack(spacing: 8) {
                columns(Color.clear, sortButton("名称", .name), Text("代理地址"), Text("协议"), sortButton("到期时间", .expiry))
                Color.clear.frame(width: 30)
            }.font(.system(size: 12, weight: .medium)).foregroundStyle(Palette.text3)
                .padding(.horizontal, 20).frame(height: 38)
                .background(Palette.subtle)
                .overlay(alignment: .bottom) { Rectangle().fill(Palette.border).frame(height: 1) }
            if rows.isEmpty {
                VStack(spacing: 10) {
                    Text("没有符合条件的静态 IP").font(.system(size: 13)).foregroundStyle(Palette.text3)
                    Button("清除筛选") { search = ""; filter = .all }.buttonStyle(PanelButtonStyle(kind: .secondary, height: 32))
                }.frame(maxWidth: .infinity).padding(.vertical, 36)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(rows) { row in
                            profileRow(row, last: row.id == lastID)
                        }
                    }
                }.frame(height: min(CGFloat(rows.count) * 53, 340))
            }
            HStack(spacing: 8) {
                HStack(spacing: 0) {
                    Text("显示 \(rows.count) / \(model.profiles.count) 个 · 当前选择 ")
                    Text(selectedServer ?? "不使用静态 IP")
                        .font(.system(size: 12, design: selectedServer == nil ? .default : .monospaced)).foregroundStyle(Palette.text)
                }.lineLimit(1)
                Spacer()
                if expiredCount > 0 {
                    Button { purging = true } label: {
                        Label("清理已过期（\(expiredCount)）", systemImage: "trash")
                    }.buttonStyle(.plain).foregroundStyle(Palette.danger).font(.system(size: 12, weight: .medium)).disabled(model.busy)
                }
            }.font(.system(size: 12)).foregroundStyle(Palette.text3)
                .padding(.horizontal, 20).frame(minHeight: 42)
                .overlay(alignment: .top) { Rectangle().fill(Palette.border).frame(height: 1) }
        }.background(Palette.surface)
            .clipShape(RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Palette.border))
    }

    /// 展示一条静态 IP 及其到期状态。
    /// - Parameters:
    ///   - row: 当前资料和本轮计算的剩余天数。
    ///   - last: 是否为末行，决定是否显示分隔线。
    /// - Returns: 带选择及编辑操作的静态 IP 行视图。
    private func profileRow(_ row: ProfileListRow, last: Bool) -> some View {
        let profile = row.profile
        let on = model.selected == profile.id
        let status = row.expiryStatus
        let expired = status == .expired
        let days = row.daysLeft ?? 0

        let (pill, pillForeground, pillBackground): (String, Color, Color) = switch status {
        case .expired: ("已过期 \(-days) 天", Palette.danger, Palette.dangerSoft)
        case .soon: ("剩 \(days) 天", Palette.warning, Palette.warningSoft)
        case .ok: ("剩 \(days) 天", Palette.text3, .clear)
        case .unknown: ("", .clear, .clear)
        }

        return HStack(spacing: 8) {
            Button {
                guard !on else { return }

                // 跨日通知可能晚于点击。只复核当前行，避免用前一天的状态发起切换。
                if ProfileExpiry().row(for: profile).expiryStatus == .expired {
                    profileReferenceDate = Date()
                    return
                }

                model.selected = profile.id
                model.chooseProfile(profile.id)
            } label: {
                columns(
                    Circle().strokeBorder(on ? Palette.accent : (expired ? Palette.idle : Palette.text3), style: StrokeStyle(lineWidth: on ? 5 : 1.5, dash: expired && !on ? [3, 2] : []))
                        .frame(width: 18, height: 18),
                    HStack(spacing: 8) {
                        Text(profile.name).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                            .foregroundStyle(expired ? Palette.text3 : Palette.text)
                        if isConfigured(profile) {
                            Text(model.running ? "使用中" : "已保存").font(.system(size: 10, weight: .semibold)).foregroundStyle(Palette.accentText)
                                .padding(.horizontal, 6).padding(.vertical, 1)
                                .background(Palette.accentSoft, in: RoundedRectangle(cornerRadius: 6)).fixedSize()
                        }
                    },
                    Text(profile.address).font(.system(size: 12, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                        .foregroundStyle(expired ? Palette.text3 : Palette.text2),
                    Text(profile.protocol.uppercased()).font(.system(size: 10, weight: .semibold)).tracking(0.4)
                        .foregroundStyle(Palette.text2).padding(.horizontal, 7).padding(.vertical, 3)
                        .background(Palette.chip, in: RoundedRectangle(cornerRadius: 6)),
                    HStack(spacing: 8) {
                        Text(profile.expiryLabel).font(.system(size: 12, design: .monospaced)).foregroundStyle(expired ? Palette.text3 : Palette.text2)
                        if !pill.isEmpty {
                            Text(pill).font(.system(size: 11, weight: .medium)).foregroundStyle(pillForeground)
                                .padding(.horizontal, 7).padding(.vertical, 1).background(pillBackground, in: Capsule()).fixedSize()
                        }
                    }
                ).padding(.horizontal, 8).frame(minHeight: 46).contentShape(Rectangle())
            }.buttonStyle(PressableStyle())
                .disabled(model.busy || (expired && !on))
                .help(expired ? "已过期，不能选择；如已续费请编辑到期时间。" : profile.name)
                .accessibilityAddTraits(on ? .isSelected : [])
            Menu {
                Button("编辑") { editing = profile }
                Button("删除", role: .destructive) { profileToDelete = profile }
            } label: { Image(systemName: "ellipsis").font(.system(size: 13, weight: .semibold)) }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).frame(width: 30, height: 30)
                .disabled(model.busy).accessibilityLabel("更多操作：\(profile.name)")
        }.padding(.horizontal, 12).padding(.vertical, 3)
            .background(on ? Palette.selected : Palette.surface)
            .overlay(alignment: .bottom) { if !last { Rectangle().fill(Palette.divider).frame(height: 1) } }
            .contextMenu {
                Button("编辑") { editing = profile }
                Button("删除", role: .destructive) { profileToDelete = profile }
            }
    }

    // MARK: - 出口设置

    /// 「使用静态 IP」跟随列表选择，关闭即仅用中转节点出口；在列表中点选静态 IP 也会自动开启。
    private var exitSettings: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text("出口设置").font(.system(size: 17, weight: .semibold))
                Text("出口路由与环境一致性").font(.system(size: 13)).foregroundStyle(Palette.text3)
            }
            // 五段式无空位布局：静态路由双列 -> 系统时区整行 -> 分流名单双列 -> 企业 VPN 整行 -> 末行 Chrome 语言整行。
            Grid(horizontalSpacing: 0, verticalSpacing: 0) {
                GridRow {
                    settingRow("使用静态 IP",
                               detail: usingStatic ? (model.globalStatic ? "公网 TCP 默认经静态出口" : "国外 TCP 默认经静态出口，国内直连") : "已关闭，仅通过中转节点出口",
                               isOn: usingStatic, enabled: !locked && !(model.profiles.isEmpty && !usingStatic)) { setUsingStatic(!usingStatic) }
                        .help("关闭后仅通过中转节点连接；已连接时立即切换并验证，失败自动恢复。")
                    settingRow("国内也走静态 IP",
                               detail: usingStatic ? "国内网站默认经静态出口，关闭则直连" : "需先开启「使用静态 IP」",
                               isOn: model.globalStatic, enabled: !locked && (usingStatic || model.globalStatic)) { model.setGlobalStatic(!model.globalStatic) }
                        .help("开启后国内公网 TCP 默认经静态 IP，仍保留直连和仅走中转规则。未命中直连的公网 UDP 会被拦截。")
                }
                Rectangle().fill(Palette.divider).frame(height: 1).gridCellColumns(2)
                GridRow {
                    settingRow("时区跟随出口",
                               detail: model.appliedTimezone.isEmpty ? "系统时区与出口所在地保持一致" : "已设为 \(model.appliedTimezone)",
                               isOn: model.syncTimezone, enabled: !locked) { model.setSyncTimezone(!model.syncTimezone) }
                        .gridCellColumns(2)
                        .help("开启后连接期间把系统时区设为出口 IP 所在地时区（暂停“自动设置时区”），刷新网页即可生效（个别长时间未重启的 Chrome 需重启）；菜单栏时钟也会随之改变。关闭、停止连接或重启电脑后恢复原设置。")
                }
                Rectangle().fill(Palette.divider).frame(height: 1).gridCellColumns(2)
                GridRow {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("直连白名单").font(.system(size: 13, weight: .semibold))
                            Text(model.directWhitelist.isEmpty ? "命中的网站与 IP 用本机网络直连，不经静态 IP 和中转节点" : "\(model.directWhitelist.count) 条 · " + model.directWhitelist.prefix(3).map { $0.hasPrefix("/") ? URL(fileURLWithPath: $0).deletingPathExtension().lastPathComponent : $0 }.joined(separator: "、") + (model.directWhitelist.count > 3 ? "…" : ""))
                                .font(.system(size: 11)).foregroundStyle(Palette.text2).lineLimit(1).truncationMode(.tail)
                        }
                        Spacer(minLength: 8)
                        Button("编辑") { editingWhitelist = true }.controlSize(.small).disabled(locked)
                    }.padding(.horizontal, 16).padding(.vertical, 11)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .help("填入的域名（含子域名）、IP/网段与应用在所有模式下都直接使用本机网络，TCP 与 UDP 均放行，域名用国内 DNS 解析。")
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("仅走中转").font(.system(size: 13, weight: .semibold))
                            Text("\(model.relayOnlyTargets.count) 条 · 跳过静态 IP，使用当前机场")
                                .font(.system(size: 11)).foregroundStyle(Palette.text2).lineLimit(1)
                        }
                        Spacer(minLength: 8)
                        Button("编辑") { editingRelayOnlyTargets = true }.controlSize(.small).disabled(locked)
                            .accessibilityLabel("编辑仅走中转名单")
                    }.padding(.horizontal, 16).padding(.vertical, 11)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .help("仅对原本使用静态出口的目标生效，直连规则优先。")
                }
                Rectangle().fill(Palette.divider).frame(height: 1).gridCellColumns(2)
                GridRow {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("绕过 TUN · 企业 VPN").font(.system(size: 13, weight: .semibold))
                            Text(routeExcludeSummary)
                                .font(.system(size: 11))
                                .foregroundStyle(!model.routeExcludeError.isEmpty ? Palette.danger : (routeWarning ? Palette.warning : Palette.text2))
                                .lineLimit(1).truncationMode(.tail)
                        }
                        Spacer(minLength: 8)
                        Button("编辑") { editingRouteExclude = true }.controlSize(.small)
                            .disabled(model.busy || model.recoveryNeeded)
                    }.padding(.horizontal, 16).padding(.vertical, 11)
                        .frame(maxWidth: .infinity, alignment: .leading).gridCellColumns(2)
                        .help("支持 VPN 网关完整域名、IPv4 地址和网段。仅指定的网关域名使用真实地址，其他域名仍按原配置解析。")
                }
                Rectangle().fill(Palette.divider).frame(height: 1).gridCellColumns(2)
                GridRow {
                    chromeLanguageRow.gridCellColumns(2)
                }
            }.background(Palette.surface, in: RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(Palette.border))
        }.alert(chromeRestartAlertTitle, isPresented: $confirmingChromeRestart) {
            Button("稍后自己重启", role: .cancel) {}
            Button("退出并重开 Chrome") {
                model.setBrowserLanguage(enabled: model.browserLanguage, mode: model.browserLanguageMode, restartNow: true)
            }
        } message: {
            Text("需要先正常退出 Chrome 才能写入语言设置，完成后将自动重新打开并恢复标签页。未保存的网页表单内容可能丢失。")
        }
    }

    private struct ChromeRowPresentation {
        var badgeText: String?
        var badgeForeground: Color = Palette.text2
        var badgeBackground: Color = Palette.chip
        var detail: String
        var actionTitle: String?
    }

    /// 按规格状态矩阵计算末行「Chrome 语言」的徽章、副标题与按需动作按钮。
    private var chromeRowPresentation: ChromeRowPresentation {
        if !model.chromeInstalled {
            return ChromeRowPresentation(
                detail: "未检测到 Google Chrome，安装并启动一次后可管理语言"
            )
        }

        if !model.browserLanguage {
            if model.browserLanguagePending == "restore" {
                let liveName = ChromeLocaleOption.displayLabel(for: model.browserLanguageLive)
                let text = liveName.isEmpty
                    ? "下次关闭重开 Chrome 后恢复原设置"
                    : "当前 Chrome 仍为 \(liveName)，下次关闭重开后恢复原设置"
                return ChromeRowPresentation(
                    badgeText: "待重启还原",
                    badgeForeground: Palette.warning,
                    badgeBackground: Palette.warningSoft,
                    detail: text,
                    actionTitle: "立即重开"
                )
            }

            let liveFull = ChromeLocaleOption.displayLabel(for: model.browserLanguageLive, includeCode: true)
            let text = liveFull.isEmpty
                ? "浏览器界面与网页请求语言保持原设置"
                : "未接管浏览器语言 · 当前 Chrome：\(liveFull)"
            return ChromeRowPresentation(detail: text)
        }

        if !model.browserLanguagePending.isEmpty && model.browserLanguagePending != "restore" {
            let pendingFull = ChromeLocaleOption.displayLabel(for: model.browserLanguagePending, includeCode: true)
            let liveName = ChromeLocaleOption.displayLabel(for: model.browserLanguageLive)
            let text = liveName.isEmpty
                ? "下次关闭重开 Chrome 后自动切为 \(pendingFull)"
                : "当前 Chrome 仍为 \(liveName)，下次关闭重开后自动切为 \(pendingFull)"
            return ChromeRowPresentation(
                badgeText: "待重启生效",
                badgeForeground: Palette.warning,
                badgeBackground: Palette.warningSoft,
                detail: text,
                actionTitle: "立即重开"
            )
        }

        if model.browserLanguageDrifted {
            let liveFull = ChromeLocaleOption.displayLabel(for: model.browserLanguageLive, includeCode: true)
            let text = liveFull.isEmpty
                ? "检测到 Chrome 当前语言已被外部修改，未自动覆盖"
                : "检测到 Chrome 当前语言已变为 \(liveFull)，未自动覆盖"
            return ChromeRowPresentation(
                badgeText: "与目标不一致",
                badgeForeground: Palette.accentText,
                badgeBackground: Palette.accentSoft,
                detail: text,
                actionTitle: "重新同步"
            )
        }

        if model.browserLanguageMode == ChromeLocaleOption.autoMode && model.browserLanguageTarget.isEmpty {
            let currentHoldCode = !model.browserLanguageLive.isEmpty ? model.browserLanguageLive : model.browserLanguageApplied
            if !model.browserLanguageApplied.isEmpty, !currentHoldCode.isEmpty {
                let holdFull = ChromeLocaleOption.displayLabel(for: currentHoldCode, includeCode: true)
                return ChromeRowPresentation(
                    badgeText: "已同步",
                    badgeForeground: Palette.success,
                    badgeBackground: Palette.successSoft,
                    detail: "跟随出口 IP · 待确认出口地点（当前保持 \(holdFull)）"
                )
            }

            return ChromeRowPresentation(detail: "跟随出口 IP · 连接并确认出口地点后自动匹配")
        }

        let effectiveCode = model.browserLanguageTarget.isEmpty ? model.browserLanguageApplied : model.browserLanguageTarget
        let targetFull = ChromeLocaleOption.displayLabel(for: effectiveCode, includeCode: true)
        let regionName = ChromeLocaleOption.localizedRegionName(for: model.browserLanguageCountryCode)

        if model.browserLanguageMode == ChromeLocaleOption.autoMode && model.browserLanguageFallback {
            let regionText = regionName.isEmpty ? "当前地区" : regionName
            return ChromeRowPresentation(
                badgeText: "已同步",
                badgeForeground: Palette.success,
                badgeBackground: Palette.successSoft,
                detail: "出口 IP 归属\(regionText) · 自动模式保守使用 English (US)"
            )
        }

        if model.browserLanguageMode == ChromeLocaleOption.autoMode {
            let regionText = regionName.isEmpty ? "已确认出口" : regionName
            return ChromeRowPresentation(
                badgeText: "已同步",
                badgeForeground: Palette.success,
                badgeBackground: Palette.successSoft,
                detail: "跟随当前出口 IP（\(regionText)）· 界面与网页语言均为 \(targetFull)"
            )
        }

        return ChromeRowPresentation(
            badgeText: "已同步",
            badgeForeground: Palette.success,
            badgeBackground: Palette.successSoft,
            detail: "固定指定语言 · 界面与网页语言均为 \(targetFull)"
        )
    }

    /// 生成手动点击「立即重开 / 重新同步」时的二次确认弹窗标题。
    private var chromeRestartAlertTitle: String {
        if !model.browserLanguage || model.browserLanguagePending == "restore" {
            return "立即重启 Chrome 并恢复原语言？"
        }

        let code = !model.browserLanguagePending.isEmpty
            ? model.browserLanguagePending
            : (!model.browserLanguageTarget.isEmpty ? model.browserLanguageTarget : model.browserLanguageApplied)
        let label = ChromeLocaleOption.displayLabel(for: code)
        if label.isEmpty {
            return "立即退出并重开 Chrome？"
        }

        return "立即重启 Chrome 并切为 \(label)？"
    }

    /// 点击「立即重开」或「重新同步」：若此刻 Chrome 进程已不在运行则直接离线落盘（不拉起 Chrome，锁残留时显式提示），否则弹确认框。
    private func triggerChromeImmediateSync() {
        if !ChromeLocaleOption.isChromeRunningLive {
            model.setBrowserLanguage(
                enabled: model.browserLanguage,
                mode: model.browserLanguageMode,
                restartNow: false,
                failOnStaleLock: true
            )
            return
        }

        confirmingChromeRestart = true
    }

    /// 构建「出口设置」末行独立整行的 Chrome 语言管理视图（主开关 + 语言模式下拉 + 按需重开/重同步动作）。
    private var chromeLanguageRow: some View {
        let presentation = chromeRowPresentation
        let controlsLocked = !model.chromeInstalled || model.busy

        return HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 7) {
                    Text("Chrome 语言").font(.system(size: 13, weight: .semibold))
                    if let badge = presentation.badgeText {
                        Text(badge)
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(presentation.badgeForeground)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 1.5)
                            .background(presentation.badgeBackground, in: Capsule())
                    }
                }
                Text(presentation.detail)
                    .font(.system(size: 11))
                    .foregroundStyle(Palette.text2)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Spacer(minLength: 8)
            HStack(spacing: 10) {
                if let actionTitle = presentation.actionTitle {
                    Button(actionTitle) { triggerChromeImmediateSync() }
                        .controlSize(.small)
                        .disabled(model.busy)
                }
                Picker("Chrome 语言模式", selection: Binding(
                    get: { model.browserLanguageMode },
                    set: { next in
                        guard next != model.browserLanguageMode else { return }
                        model.setBrowserLanguage(enabled: true, mode: next, restartNow: false)
                    }
                )) {
                    Text("跟随出口IP").tag(ChromeLocaleOption.autoMode)
                    Divider()
                    ForEach(ChromeLocaleOption.all) { option in
                        Text(option.label).tag(option.code)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .controlSize(.small)
                .frame(width: 172)
                .disabled(!model.browserLanguage || controlsLocked)

                Toggle("Chrome 语言", isOn: Binding(
                    get: { model.browserLanguage },
                    set: { next in
                        guard next != model.browserLanguage else { return }
                        model.setBrowserLanguage(enabled: next, mode: model.browserLanguageMode, restartNow: false)
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .tint(Palette.accent)
                .disabled(controlsLocked)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .opacity(model.chromeInstalled ? 1 : 0.55)
        .help("支持跟随当前实测出口 IP 自动匹配国家/地区语言或手动固定语言，同步修改 Chrome 界面语言（AppleLanguages）与网页请求语言（navigator.language、Accept-Language）。Chrome 运行中默认在下次关闭重开时自动生效，也可按需点击立即重开；关闭开关即可恢复最初设置。")
    }

    private var routeWarning: Bool {
        model.routeExcludePending || (model.running && model.stateKnown && !model.vpnGatewayWarning.isEmpty)
            || (model.serviceReady && (!model.supportsRouteExclude || (!model.routeExcludeGateways.isEmpty && !model.supportsVPNGateway)))
    }

    private var routeExcludeSummary: String {
        if !model.routeExcludeError.isEmpty {
            return "配置文件存在错误，请点击编辑修复"
        }

        if model.serviceReady && !model.supportsRouteExclude {
            return "需重装网络服务以启用内置私网与企业 VPN 绕过"
        }

        if model.serviceReady && !model.supportsVPNGateway && !model.routeExcludeGateways.isEmpty {
            return "需更新网络服务以启用 VPN 网关域名"
        }

        if model.routeExcludePending {
            return "配置已修改，尚未应用到当前连接"
        }

        if model.running && model.stateKnown && !model.vpnGatewayWarning.isEmpty {
            return model.vpnGatewayWarning
        }

        if let first = model.routeExcludeGateways.first {
            if model.running && model.stateKnown && model.serviceReady && !model.vpnGatewayVerified {
                return "网关已配置，等待核对系统 DNS 和路由"
            }

            return "\(model.routeExcludeGateways.count) 个 VPN 网关 · \(model.routeExcludeCustom.count) 条自定义网段 · \(first)"
        }

        if model.routeExcludeCustom.isEmpty {
            return "内置私网已绕过，可添加 VPN 网关域名或 IPv4 网段"
        }

        let preview = model.routeExcludeCustom.prefix(2).joined(separator: "、")
        let suffix = model.routeExcludeCustom.count > 2 ? "…" : ""
        return "内置私网 + \(model.routeExcludeCustom.count) 条自定义 · \(preview)\(suffix)"
    }

    private func settingRow(_ title: String, detail: String, isOn: Bool, enabled: Bool, action: @escaping () -> Void) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(size: 13, weight: .semibold))
                Text(detail).font(.system(size: 11)).foregroundStyle(Palette.text2).lineLimit(1)
            }
            Spacer(minLength: 8)
            Toggle(title, isOn: Binding(get: { isOn }, set: { _ in action() }))
                .labelsHidden().toggleStyle(.switch).controlSize(.small).tint(Palette.accent)
        }.padding(.horizontal, 16).padding(.vertical, 11)
            .frame(maxWidth: .infinity, alignment: .leading)
            .disabled(!enabled).opacity(enabled ? 1 : 0.55)
    }

    /// 开关静态出口，重新开启时优先恢复上次选择。
    /// - Parameter on: 是否启用静态 IP。
    /// - Returns: 无，已连接时沿用现有切换流程。
    private func setUsingStatic(_ on: Bool) {
        if !on {
            guard let current = model.selected else { return }

            lastProfileID = current
            model.selected = nil
            model.chooseProfile(nil)
            return
        }

        guard model.selected == nil else { return }

        // 只有上次选择和运行出口都不存在时，才按当前筛选顺序和原始入库顺序依次回退。
        let profiles = model.profiles
        let target = profiles.first { $0.id == lastProfileID } ?? profiles.first(where: isConfigured) ?? defaultStaticProfile
        guard let target else { return }

        model.selected = target.id
        model.chooseProfile(target.id)
    }

    /// 无历史选择可恢复时，先取可见的未过期记录，再从全库取值。
    private var defaultStaticProfile: ExitProfile? {
        let list = profileList(on: Date())

        return list.rows.first { $0.expiryStatus != .expired }?.profile ?? list.firstUsable ?? model.profiles.first
    }

    /// 按确认时的清理顺序逐条删除静态 IP，任一失败即停止。
    /// - Parameters:
    ///   - ids: 用户确认时可删除的 ID 列表。
    ///   - index: 本次要删除的位置，从零开始。
    /// - Returns: 无，每次完成后由回调推进。
    private func purgeExpired(_ ids: [String], index: Int = 0) {
        guard index < ids.count else { return }

        // 只在删除成功后推进下标，后端仍逐条处理，无需为每次回调复制剩余 ID。
        model.call(["op": "delete", "id": ids[index]]) { ok in
            if ok {
                purgeExpired(ids, index: index + 1)
            }
        }
    }

    private func selectSubscription(_ item: Subscription) {
        model.call(["op": "select_subscription", "uid": item.uid])
    }

    private func canDeleteSubscription(_ item: Subscription) -> Bool {
        !model.busy && model.stateKnown && !model.recoveryNeeded &&
        model.subscriptions.contains { $0.uid == item.uid } &&
        !(model.running && item.uid == model.subscriptionUID)
    }

    /// 只在静态 IP 被删除时清除选择；搜索过滤不改变选择，否则会被当作「不使用静态 IP」。
    private func reconcileSelection() {
        if let id = model.selected, !model.profiles.contains(where: { $0.id == id }) { model.selected = nil }
    }

    private func importCSV() {
        let panel = NSOpenPanel()
        panel.title = "导入静态 IP CSV"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url { model.call(["op": "import", "path": url.path]) }
    }

    private func importSubscription() {
        let panel = NSOpenPanel()
        panel.title = "导入机场订阅 YAML"
        panel.message = "选择包含代理节点的 YAML 配置。导入后可在本机独立管理。"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            model.call(["op": "import_subscription", "path": url.path, "name": url.deletingPathExtension().lastPathComponent]) { ok in
                if ok { model.load(verify: false) }
            }
        }
    }
}

struct SavedLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 6) {
            configuration.icon.foregroundStyle(Palette.success).font(.system(size: 12, weight: .semibold))
            configuration.title
        }
    }
}

struct WhitelistView: View {
    @ObservedObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    /// 应用路径可能含空格与逗号，整行保留；其余行可用逗号或空格分隔多条。
    private var entries: [String] {
        text.split(whereSeparator: \.isNewline).flatMap { line -> [String] in
            let value = line.trimmingCharacters(in: .whitespaces)
            if value.hasPrefix("/") { return [value] }
            return value.split(whereSeparator: { $0 == "," || $0 == "，" || $0 == " " }).map(String.init)
        }.filter { !$0.isEmpty }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("直连白名单").font(.title2.bold())
            Text("每行一个域名、网址、IP/网段或应用。命中的流量用本机网络直连，不经静态 IP 和中转节点。")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $text)
                .font(.system(size: 13, design: .monospaced)).frame(height: 220)
                .scrollContentBackground(.hidden).padding(6)
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Palette.border))
            Text("例：example.com（含所有子域名）、https://a.example.com/path、203.0.113.5、203.0.113.0/24；通配符 superevaluation*.nhdisz.cn（* 任意字符，? 单个字符，DNS 不走国内）。应用含其全部子进程，但其域名解析无法按应用区分。已连接时保存会立即重新应用并验证。")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if model.error { Text(model.message).font(.caption).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                Button("添加应用…") { addApps() }
                Text("\(entries.count) 条").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("取消") { dismiss() }
                Button("保存") { model.setWhitelist(entries) { ok in if ok { dismiss() } } }
                    .buttonStyle(.borderedProminent)
            }.disabled(model.busy)
        }.padding(24).frame(width: 480)
            .onAppear { text = model.directWhitelist.joined(separator: "\n") }
    }

    private func addApps() {
        let panel = NSOpenPanel()
        panel.title = "选择直连的应用"
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK else { return }
        let existing = Set(entries)
        let paths = panel.urls.map { $0.standardizedFileURL.path }.filter { !existing.contains($0) }
        guard !paths.isEmpty else { return }
        text += (text.isEmpty || text.hasSuffix("\n") ? "" : "\n") + paths.joined(separator: "\n")
    }
}

/// 编辑所有静态 IP 共用的目标，保存前仅在弹窗中保留草稿。
struct RelayOnlyTargetsView: View {
    @ObservedObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var saveError = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("仅走中转").font(.title2.bold())
            Text("所有静态 IP 共用。命中的网站看到当前机场的出口 IP，自动切换节点后 IP 可能变化。")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            TextEditor(text: $text)
                .font(.system(size: 13, design: .monospaced)).frame(height: 200)
                .scrollContentBackground(.hidden).padding(6)
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8))
                .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Palette.border))
                .accessibilityLabel("仅走中转的域名、IPv4 或网段")
            Text("每行一个目标，最多 128 条。可填 example.com（含子域名）、网址（仅取主机名）、203.0.113.5 或 203.0.113.0/24。直连规则优先。")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Text("保存后仅新连接切换出口。已有连接会继续使用原出口，如需立即切换，请重连目标应用。")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if !saveError.isEmpty {
                Text(saveError).font(.caption).foregroundStyle(.red).textSelection(.enabled)
            }

            HStack {
                if model.busy { Text(model.activity).font(.caption).foregroundStyle(.secondary) }
                Spacer()
                Button("取消") { dismiss() }
                Button("保存") {
                    saveError = ""
                    model.setRelayOnlyTargets(text) { ok in
                        if ok {
                            dismiss()
                            return
                        }

                        saveError = model.ruleSaveError ?? model.message
                    }
                }.buttonStyle(.borderedProminent)
            }
        }.padding(24).frame(width: 480)
            .disabled(model.busy)
            .interactiveDismissDisabled(model.busy)
            .onAppear { text = model.relayOnlyTargets.joined(separator: "\n") }
    }
}

/// 在原配置文件中编辑手动网段和网关域名，运行时 IP 单独展示，避免写回旧地址。
struct RouteExcludeView: View {
    @ObservedObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var loading = true
    @State private var loadError = ""
    @State private var saveError = ""
    @State private var filePath = ""
    @State private var loadedText = ""
    @State private var loadedRevision: String?

    private var saveDisabled: Bool {
        loading || loadedRevision == nil || (!loadError.isEmpty && text == loadedText)
    }

    private var canRefreshGateways: Bool {
        model.running && model.stateKnown && model.serviceReady
            && model.supportsVPNGateway && !model.vpnGatewayAddresses.isEmpty
    }

    private var nonCommentLineCount: Int {
        text.components(separatedBy: .newlines).filter { line in
            let body = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? ""
            return !body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }.count
    }

    private var editorStatus: String {
        if loading { return "正在读取配置文件…" }
        if loadedRevision == nil { return "只读预览" }

        return "已填写 \(nonCommentLineCount) 行"
    }

    private var gatewayDetails: String {
        model.vpnGatewayAddresses.keys.sorted().map { host in
            let ips = model.vpnGatewayAddresses[host, default: []].joined(separator: "、")
            let old = model.vpnGatewayRetained[host, default: []].joined(separator: "、")
            let detail = "\(host)  →  \(ips)"

            return old.isEmpty ? detail : "\(detail)\n旧连接保留路由  \(old)"
        }.joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("绕过 TUN · 企业 VPN").font(.title2.bold())
            Text("填写 VPN 登录地址中的域名，连接时自动解析真实 IPv4 并绕过 TUN。无需填写协议、端口或路径。")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 6) {
                Text("内置默认绕过（始终生效，无需重复填写）：")
                    .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                Text(model.routeExcludeBuiltin.joined(separator: " · "))
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(Palette.text)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Palette.border))

            VStack(alignment: .leading, spacing: 6) {
                Text("每行一个网关域名（最多 \(vpnGatewayLimit) 个）或 IPv4 / CIDR（最多 \(model.routeExcludeLimit) 条），支持 # 注释")
                    .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                TextEditor(text: $text)
                    .font(.system(size: 13, design: .monospaced)).frame(height: 152)
                    .scrollContentBackground(.hidden).padding(6)
                    .background(Palette.surface, in: RoundedRectangle(cornerRadius: 8))
                    .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Palette.border))
                    .disabled(loading || loadedRevision == nil || model.busy)
            }

            Text("例如 vpn.example.com 或 58.60.63.50/32。只填写专用网关，所有应用访问相同 IP 时都会绕过 TUN；若公司内网网关解析到 100.64.0.0/10，把对应 IP 或网段写在此处即可放行。")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)

            if model.serviceReady && !model.supportsVPNGateway {
                Text("使用网关域名前请先更新配套网络服务。").font(.caption).foregroundStyle(Palette.warning)
            }

            if model.running && model.stateKnown && model.serviceReady && !model.vpnGatewayAddresses.isEmpty {
                VStack(alignment: .leading, spacing: 5) {
                    Label(model.vpnGatewayVerified ? "网关 DNS 与路由已核对" : "网关 DNS 与路由待核对",
                          systemImage: model.vpnGatewayVerified ? "checkmark.circle" : "clock")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(model.vpnGatewayVerified ? Palette.text : Palette.warning)
                    ScrollView {
                        Text(gatewayDetails).font(.system(size: 12, design: .monospaced))
                            .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                    }.frame(height: model.vpnGatewayAddresses.count == 1 && model.vpnGatewayRetained.isEmpty ? 36 : 64)
                    if !model.vpnGatewayWarning.isEmpty {
                        Text(model.vpnGatewayWarning).font(.caption).foregroundStyle(Palette.warning)
                    }
                }
            }

            if model.running {
                Label("更新网关后，旧地址保留到断开或删除该域名。重载配置可能中断下载和 SSH 会话。", systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(Palette.warning).fixedSize(horizontal: false, vertical: true)
            }

            if !loadError.isEmpty || !saveError.isEmpty {
                Text(loadError.isEmpty ? saveError : loadError).font(.caption).foregroundStyle(.red).textSelection(.enabled)
            }

            HStack {
                let promoteRefresh = canRefreshGateways && model.vpnGatewayPending && text == loadedText
                Button("在访达中显示") { revealConfigFile() }.disabled(loading)
                Text(editorStatus).font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("取消") { dismiss() }
                if canRefreshGateways {
                    if promoteRefresh {
                        Button("更新网关地址") { submit(refreshGateways: true) }
                            .buttonStyle(.borderedProminent)
                            .disabled(saveDisabled)
                    } else {
                        Button("更新网关地址") { submit(refreshGateways: true) }
                            .disabled(saveDisabled)
                    }
                }
                if promoteRefresh {
                    Button("保存") { submit(refreshGateways: false) }
                        .disabled(saveDisabled)
                } else {
                    Button("保存") { submit(refreshGateways: false) }
                        .buttonStyle(.borderedProminent)
                        .disabled(saveDisabled)
                }
            }.disabled(model.busy)
        }
        .padding(24).frame(width: 580)
        .onAppear { reloadFromDisk() }
    }

    /// 提交当前配置草稿；点击「更新网关地址」时显式强制从物理网卡重新解析。
    /// - Parameter refreshGateways: 是否强制轮换已绑定的网关地址。
    private func submit(refreshGateways: Bool) {
        guard let loadedRevision else { return }

        loadError = ""
        saveError = ""
        model.setRouteExclude(text, revision: loadedRevision, refreshGateways: refreshGateways) { ok in
            if ok {
                dismiss()
                return
            }

            // 只展示本次保存的错误，重新打开后不再沿用旧草稿的冲突提示。
            saveError = model.ruleSaveError ?? model.message
        }
    }

    /// 打开弹窗时一并记录原文和版本，超限或读取失败时保持只读。
    private func reloadFromDisk() {
        loading = true
        loadError = ""
        loadedRevision = nil

        model.getRouteExclude(ensureFile: false) { result in
            loading = false
            if result["ok"] as? Bool != true {
                loadError = result["error"] as? String ?? "无法读取绕过 TUN 配置文件。"
                return
            }

            text = result["text"] as? String ?? ""
            loadedText = text
            loadedRevision = result["revision"] as? String
            filePath = result["path"] as? String ?? model.routeExcludePath
            loadError = result["error"] as? String ?? ""
        }
    }

    /// 若文件尚未创建则先写入默认模板，再在访达中高亮定位配置文件。
    private func revealConfigFile() {
        loading = true
        model.getRouteExclude(ensureFile: loadedRevision == "missing") { result in
            loading = false
            guard result["ok"] as? Bool == true else {
                loadError = result["error"] as? String ?? "无法创建绕过 TUN 配置文件。"
                return
            }

            let resolved = result["path"] as? String ?? filePath
            if !resolved.isEmpty {
                filePath = resolved
                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: resolved)])
            }

            // 仅接纳本次创建的模板。外部改动不得更新旧草稿的版本，否则保存时无法发现冲突。
            if result["created"] as? Bool == true, let template = result["text"] as? String {
                if text == loadedText { text = template }

                loadedText = template
                loadedRevision = result["revision"] as? String
            }
        }
    }
}

struct AddSubscriptionView: View {
    @ObservedObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @State private var url = ""
    private var validURL: Bool {
        guard let value = URL(string: url.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = value.scheme?.lowercased(), ["https", "http"].contains(scheme),
              let host = value.host, !host.isEmpty else { return false }
        return true
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("添加机场订阅").font(.title2.bold())
            Text("粘贴订阅链接，名称将自动获取。").font(.callout).foregroundStyle(.secondary)
            Form {
                SecureField("订阅链接", text: $url)
            }.textFieldStyle(.roundedBorder)
            Text("订阅链接可能包含访问凭证，只在本机保存。添加后可随时更新节点。").font(.caption).foregroundStyle(.secondary)
            if model.error { Text(model.message).font(.caption).foregroundStyle(.red).textSelection(.enabled) }
            HStack {
                Spacer()
                Button("取消") { dismiss() }
                Button("添加订阅") {
                    model.call(["op": "add_subscription", "url": url.trimmingCharacters(in: .whitespacesAndNewlines)]) { ok in
                        if ok { dismiss(); model.load(verify: false) }
                    }
                }.buttonStyle(.borderedProminent).disabled(!validURL)
            }.disabled(model.busy)
        }.padding(24).frame(width: 460)
    }
}

struct AddView: View {
    @ObservedObject var model: Model
    var existing: ExitProfile? = nil
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var server = ""
    @State private var port = "443"
    @State private var username = ""
    @State private var password = ""
    @State private var expected = ""
    @State private var proto = "socks5"
    @State private var expired = ""
    private var validPort: Bool { Int(port).map { (1...65535).contains($0) } ?? false }
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(existing == nil ? "添加静态 IP" : "编辑静态 IP").font(.title2.bold())
            Form {
                Section("代理信息") {
                    TextField("名称", text: $name)
                    TextField("服务器地址", text: $server)
                    TextField("端口", text: $port)
                    Picker("协议", selection: $proto) {
                        Text("SOCKS5").tag("socks5")
                        Text("HTTP").tag("http")
                        Text("HTTPS").tag("https")
                    }
                }
                Section("认证与校验") {
                    TextField("账号", text: $username)
                    SecureField(existing == nil ? "密码" : "密码（留空保留）", text: $password)
                    TextField("预期出口 IP", text: $expected)
                    TextField("到期时间", text: $expired)
                }
            }.formStyle(.grouped)
            Text("密码保存在钥匙串。预期 IP 留空时，只检查公网连通性。").font(.caption).foregroundStyle(.secondary)
            if model.error { Text(model.message).font(.caption).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("取消") { dismiss() }
                Button("保存") {
                    model.call(["op": "save", "profile": ["id": existing?.id ?? "", "name": name, "server": server, "port": port, "protocol": proto, "username": username, "password": password, "expected": expected, "expired": expired]]) { ok in if ok { dismiss() } }
                }.buttonStyle(.borderedProminent).disabled(server.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !validPort)
            }.disabled(model.busy)
        }.padding(22).frame(width: 450, height: 550)
            .onAppear {
                if let profile = existing {
                    name = profile.name; server = profile.server; port = String(profile.port)
                    username = profile.username; expected = profile.expected; proto = profile.protocol; expired = profile.expired
                }
            }
    }
}

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
    weak var model: Model?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// 拦截菜单、系统及安装脚本交接触发的退出，同一次异步退出只向 AppKit 回复一次。
    /// - Parameter sender: 正在请求退出的应用。
    /// - Returns: 已交接或无在途任务时立即退出，安装决策中拒绝退出，取消任务时延迟退出。
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let model, !model.updateHandedOff else {
            return .terminateNow
        }
        guard !model.updatePhase.installingUpdate, !model.registeringService else {
            return .terminateCancel
        }
        if model.quitting {
            return .terminateLater
        }
        guard model.hasUpdateWork else {
            return .terminateNow
        }

        // 在让出主线程前标记退出，排队中的末块回调不能抢先发布安装包。
        model.quitting = true
        Task {
            await model.finishUpdateForQuit()
            sender.reply(toApplicationShouldTerminate: true)
        }

        return .terminateLater
    }

    /// 用户已在系统设置放行本应用；清除包内其余文件的下载隔离标记，避免内置 Python 和内核再被逐个拦截。
    /// 隔离标记不属于签名内容；应用位于只读位置时静默失败。
    func applicationDidFinishLaunching(_ notification: Notification) {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/xattr")
        task.arguments = ["-dr", "com.apple.quarantine", Bundle.main.bundlePath]
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        // 同步等待（通常几十毫秒），确保首次启动后台前已清除。
        if (try? task.run()) != nil { task.waitUntilExit() }
    }
}

struct ManagerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = Model()
    var body: some Scene {
        Window("静态出口管理器 · 个人版", id: "main") {
            ContentView(model: model).onAppear { delegate.model = model }
        }
            .defaultSize(width: 1180, height: 880)
            .windowResizability(.contentMinSize)
            .commands {
                CommandGroup(replacing: .appTermination) {
                    Button("停止连接并退出") {
                        model.call(["op": "stop"]) { ok in
                            if ok && model.stateKnown && !model.running { NSApplication.shared.terminate(nil) }
                            else if ok { model.error = true; model.setMessage("尚未确认连接已经停止，管理器保持打开。请刷新后再试。") }
                        }
                    }.disabled(model.busy || !model.serviceReady)
                    Button(model.shouldOfferStop ? "退出管理器（不停止连接）" : "退出管理器") { NSApplication.shared.terminate(nil) }
                        .keyboardShortcut("q").disabled(model.busy)
                }
            }
    }
}

ManagerApp.main()
