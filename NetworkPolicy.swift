import Foundation
import CoreFoundation

enum NetworkFailure: Error, LocalizedError {
    case message(String)
    var errorDescription: String? { if case .message(let value) = self { return value }; return nil }
}

let staticExitRules = [
    "DOMAIN,localhost,DIRECT", "DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,lan,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve", "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve", "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT", "IP-CIDR6,::/0,REJECT,no-resolve",
    "NETWORK,UDP,REJECT", "MATCH,静态IP出口"
]
// 未选择静态 IP：国外 TCP 以选定中转节点为出口，其余规则与静态出口模式一致。
let relayOnlyRules = Array(staticExitRules.dropLast()) + ["MATCH,静态IP机场中转"]
// 国内也走静态 IP：只保留本机与局域网直连；静态出口不支持 UDP，公网 UDP 一律拒绝。
let globalStaticRules = Array(staticExitRules.prefix(11)) + Array(staticExitRules.suffix(3))

// 直连白名单：插在局域网规则之后，三种模式下都优先直连。逐条按固定格式校验，不能借此注入其他规则或出口。
let whitelistIndex = 11
let whitelistLimit = 500
private let whitelistDomainPattern = try! NSRegularExpression(pattern: "^DOMAIN-SUFFIX,((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?),DIRECT$")
private let whitelistNetwork = try! NSRegularExpression(pattern: "^(IP-CIDR|IP-CIDR6),([0-9a-f.:]+)/([0-9]{1,3}),DIRECT,no-resolve$")

private let regexSpecial = Set("\\.+*?()|[]{}^$")

/// 应用规则：PROCESS-PATH-REGEX,^<转义后的 .app 路径>/,DIRECT。还原路径后逐项校验，再按同一规则转义比对，
/// 只能匹配一个具体应用目录，不能写入任意正则。
func whitelistAppPath(_ rule: String) -> String? {
    let prefix = "PROCESS-PATH-REGEX,^", suffix = "/,DIRECT"
    guard rule.hasPrefix(prefix), rule.hasSuffix(suffix), rule.utf8.count <= 2100 else { return nil }
    let escaped = rule.dropFirst(prefix.count).dropLast(suffix.count)
    var path = "", pending = false
    for char in escaped {
        if pending { guard regexSpecial.contains(char) else { return nil }; path.append(char); pending = false }
        else if char == "\\" { pending = true }
        else { guard !regexSpecial.contains(char) else { return nil }; path.append(char) }
    }
    let parts = path.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
    guard !pending, path.hasPrefix("/"), path.hasSuffix(".app"), path.utf8.count <= 1024, !path.contains(","),
          cleanString(path, max: 1024, empty: false), parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { return nil }
    return path
}

/// 通配符规则：DOMAIN-WILDCARD,<模式>,DIRECT。只含小写字母、数字、点、连字符、* 与 ?，
/// 最后一个通配符之后须是至少两段的合法域名，拒绝 *.com 这类过宽的写法。
func whitelistWildcard(_ rule: String) -> String? {
    let prefix = "DOMAIN-WILDCARD,", suffix = ",DIRECT"
    guard rule.hasPrefix(prefix), rule.hasSuffix(suffix) else { return nil }
    let pattern = String(rule.dropFirst(prefix.count).dropLast(suffix.count))
    let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789.-*?")
    guard (1...253).contains(pattern.utf8.count), pattern.allSatisfy(allowed.contains),
          let last = pattern.lastIndex(where: { $0 == "*" || $0 == "?" }) else { return nil }
    let tail = pattern[pattern.index(after: last)...]
    guard tail.hasPrefix("."), let domain = whitelistDomain("DOMAIN-SUFFIX," + tail.dropFirst() + ",DIRECT"), !domain.isEmpty else { return nil }
    return pattern
}

/// 合法白名单规则返回其域名（IP、应用与通配符规则返回空字符串），否则返回 nil。
func whitelistDomain(_ rule: String) -> String? {
    if whitelistAppPath(rule) != nil || whitelistWildcard(rule) != nil { return "" }
    let range = NSRange(rule.startIndex..., in: rule)
    if let match = whitelistDomainPattern.firstMatch(in: rule, range: range), let domain = Range(match.range(at: 1), in: rule) {
        return rule[domain].utf8.count <= 253 ? String(rule[domain]) : nil
    }
    guard let match = whitelistNetwork.firstMatch(in: rule, range: range),
          let kind = Range(match.range(at: 1), in: rule), let address = Range(match.range(at: 2), in: rule),
          let prefix = Range(match.range(at: 3), in: rule), let length = Int(rule[prefix]) else { return nil }
    let v4 = rule[kind] == "IP-CIDR"
    var buffer = [UInt8](repeating: 0, count: 16)
    guard inet_pton(v4 ? AF_INET : AF_INET6, String(rule[address]), &buffer) == 1,
          (1...(v4 ? 32 : 128)).contains(length) else { return nil }
    return ""
}

private let relayOnlyTargetLimit = 128
private let relayOnlyDomainGuard = "DOMAIN-WILDCARD,?*,静态IP出口"

/// 分离静态出口兜底前的仅中转名单，限定域名、隔离规则和 IPv4 的顺序。
/// - Parameter rules: 内核配置的完整规则数组。
/// - Returns: 去掉仅中转段后的规则与经校验的仅中转段。
func splitRelayOnlyTargets(_ rules: [String]) throws -> (remaining: [String], targets: [String]) {
    guard rules.last == staticExitRules.last, let reject = rules.lastIndex(of: "NETWORK,UDP,REJECT"),
          reject + 2 < rules.count else {
        return (rules, [])
    }

    // 域名隔离项不计入用户名额，只在有地址规则时允许出现一次。
    let range = (reject + 1)..<(rules.count - 1)
    let targets = rules[range]
    let separator = targets.firstIndex(of: relayOnlyDomainGuard)
    guard targets.count <= relayOnlyTargetLimit + (separator == nil ? 0 : 1),
          Set(targets).count == targets.count, targets.last != relayOnlyDomainGuard else {
        throw policyFailure("仅走中转名单重复、超限或缺少地址规则。")
    }

    for index in range where index != separator {
        let rule = rules[index]
        let fields = rule.split(separator: ",", maxSplits: 3, omittingEmptySubsequences: false)
        if let separator, index > separator {
            guard fields.count == 4, fields[0] == "IP-CIDR", fields[2] == relayGroupName,
                  fields[3] == "no-resolve", parseStrictIPv4CIDR(String(fields[1]), minPrefix: 1) != nil else {
                throw policyFailure("仅走中转的 IPv4 规则无效。")
            }
            continue
        }

        // 复用直连域名的语法检查，但不能把仅中转域名加入国内 DNS 策略。
        guard fields.count == 3, fields[0] == "DOMAIN-SUFFIX", fields[2] == relayGroupName,
              let host = whitelistDomain("DOMAIN-SUFFIX," + fields[1] + ",DIRECT"),
              !host.allSatisfy({ $0.isNumber || $0 == "." }) else {
            throw policyFailure("仅走中转的域名规则无效。")
        }
    }

    var remaining = rules
    remaining.removeSubrange(range)
    return (remaining, Array(targets))
}

/// 仅中转名单只影响新连接，原有直连和手动网段变更仍清理旧连接。
/// - Parameters:
///   - previous: 上一次运行的受限内核配置，首次启动为 nil
///   - next: 即将应用的受限内核配置
/// - Returns: 需要旧连接按新策略重建时返回 true。
func shouldCloseConnections(previous: [String: Any]?, next: [String: Any]) -> Bool {
    guard let previous,
          let beforeRules = previous["rules"] as? [String],
          let afterRules = next["rules"] as? [String] else {
        return false
    }

    if beforeRules != afterRules {
        // 比较时只忽略通过校验的名单段，仍需检查同次应用中的路由变化。
        guard let before = try? splitRelayOnlyTargets(beforeRules),
              let after = try? splitRelayOnlyTargets(afterRules),
              before.remaining == after.remaining else {
            return true
        }
    }

    let beforeExclude = (previous["tun"] as? [String: Any])?["route-exclude-address"] as? [String] ?? []
    let afterExclude = (next["tun"] as? [String: Any])?["route-exclude-address"] as? [String] ?? []
    guard beforeExclude != afterExclude else { return false }

    // 自动项只增加 /32。同一批 IP 同时写入 hosts，只有这些地址的增删可豁免全局清理。
    let beforeHosts = previous["hosts"] as? [String: [String]] ?? [:]
    let afterHosts = next["hosts"] as? [String: [String]] ?? [:]
    let rotated = Set(beforeHosts.values.joined()).symmetricDifference(afterHosts.values.joined())
    let changed = Set(beforeExclude).symmetricDifference(afterExclude)
    return !changed.isSubset(of: rotated.map { $0 + "/32" })
}

/// 拆出网关和白名单，校验剩余规则与固定模式一致。
/// - Parameter rules: 客户端提交的完整规则数组。
/// - Returns: 基础规则、全部直连扩展规则、普通白名单域名和精确匹配的 VPN 网关。
func splitWhitelist(_ rules: [String]) throws -> (base: [String], whitelist: [String], domains: [String], gateways: [String]) {
    guard rules.count >= whitelistIndex else { throw policyFailure("配置不符合静态出口服务的范围。") }

    // 网关必须位于局域网规则与普通白名单之间。仅这一小组精确域名允许影响 Fake-IP 和系统路由。
    var gateways: [String] = []
    var index = whitelistIndex
    while index < rules.count, rules[index].hasPrefix("DOMAIN,") {
        let suffixRule = "DOMAIN-SUFFIX," + rules[index].dropFirst("DOMAIN,".count)
        guard let host = whitelistDomain(suffixRule), !host.isEmpty,
              rules[index] == "DOMAIN," + host + ",DIRECT",
              host.split(separator: ".").last?.allSatisfy(\.isNumber) == false,
              !host.hasSuffix(".lan"), !host.hasSuffix(".local"), gateways.count < vpnGatewayLimit else {
            throw policyFailure("VPN 网关仅支持最多 \(vpnGatewayLimit) 个完整域名。")
        }

        gateways.append(host)
        index += 1
    }

    var domains: [String] = []
    while index < rules.count, let domain = whitelistDomain(rules[index]) {
        if !domain.isEmpty { domains.append(domain) }
        index += 1
    }

    let whitelist = Array(rules[whitelistIndex..<index])
    let base = Array(rules.prefix(whitelistIndex)) + Array(rules.dropFirst(index))
    guard whitelist.count - gateways.count <= whitelistLimit, Set(whitelist).count == whitelist.count,
          [staticExitRules, relayOnlyRules, globalStaticRules].contains(base) else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    return (base, whitelist, domains, gateways)
}

/// 只接受系统时区库中真实存在的 IANA 名称；格式排除 “..” 与绝对路径，root 服务才会把它交给 systemsetup。
func validTimezoneName(_ value: String) -> Bool {
    guard value.utf8.count <= 64, value.range(of: "^[A-Za-z_]+(/[A-Za-z0-9_+\\-]+){1,2}$", options: .regularExpression) != nil else { return false }
    var info = stat()
    return stat("/usr/share/zoneinfo/" + value, &info) == 0 && info.st_mode & S_IFMT == S_IFREG
}

private func policyFailure(_ message: String = "配置包含不支持的字段或无效值。") -> NetworkFailure { .message(message) }
private func cleanString(_ value: Any?, max: Int = 8192, empty: Bool = true) -> Bool {
    guard let value = value as? String, value.utf8.count <= max, empty || !value.isEmpty else { return false }
    return !value.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) }
}
private func integer(_ value: Any?, range: ClosedRange<Int>) -> Int? {
    guard let value = value as? NSNumber, CFGetTypeID(value) != CFBooleanGetTypeID(),
          let number = Int(value.stringValue), range.contains(number) else { return nil }
    return number
}
private func boolean(_ value: Any) -> Bool { guard let value = value as? NSNumber else { return false }; return CFGetTypeID(value) == CFBooleanGetTypeID() }
private func stringList(_ value: Any?, max: Int = 32, itemMax: Int = 1024) -> Bool {
    guard let list = value as? [Any], list.count <= max else { return false }
    return list.allSatisfy { cleanString($0, max: itemMax) }
}

// 一次延迟测试最多覆盖的节点数与同时进行的探测数；单节点超时 5 秒。
let nodeDelayMaxNames = 256
let nodeDelayConcurrency = 16
let nodeDelayTimeoutMilliseconds = 5000

// 自动选点拓扑与保留名常量，与后端配置生成保持一致。
let autoRelayChoice = "自动选择"
let relayGroupName = "静态IP机场中转"
let staticExitName = "静态IP出口"
let autoPrimaryGroupBase = "自动选择:主机场"
let autoBackupGroupBase = "自动选择:备用机场"
let autoPrimaryGroupPrefix = "自动选择:主机场:"
let autoBackupGroupPrefix = "自动选择:备用机场:"
let autoProxyPrefix = "__auto__:"
let autoPoolLimit = 256
let autoGroupLimit = 90
let autoMaxGroupsPerPool = 3
let autoDelayThresholdMilliseconds = 100
// 手动点击「重新检测」寻优时的早停阈值，不影响 100 ms 的健康分级边界。
let autoFastestDelayThresholdMilliseconds = 20
let autoRelayCapability = "auto_relay_select_v1"

// 内置私网绕过基线（始终生效，让私网与企业 VPN 路由直接在内核态脱离 utun78）。
let builtInRouteExcludeAddresses = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16"
]
let routeExcludeCustomLimit = 32
let routeExcludeMinPrefix = 8

// 禁止与用户绕过网段重叠的保留及探测地址，避免破坏 fake-ip DNS 或 TUN 存活检测。
private let reservedRouteExcludeCIDRs = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "198.18.0.0/16",
    "1.1.1.1/32",
    "1.0.0.1/32",
    "224.0.0.0/4",
    "240.0.0.0/4"
]

/// 规范化后的 IPv4 闭区间，用于保留段重叠检查与按最小前缀 /8 折叠合并。
private struct IPv4Range: Equatable {
    let start: UInt32
    let end: UInt32
}

/// 严格解析规范 IPv4 CIDR（主机位全为 0、掩码在 `minPrefix...32` 内），拒绝非规范写法与 IPv6。
/// - Parameters:
///   - value: 待解析的 CIDR 字符串，如 `58.60.63.50/32`
///   - minPrefix: 允许的最小前缀长度，默认使用用户输入下限 `/8`
/// - Returns: 合法时返回对应 IPv4 闭区间，否则返回 nil
private func parseStrictIPv4CIDR(_ value: String, minPrefix: Int = routeExcludeMinPrefix) -> IPv4Range? {
    guard value.utf8.count <= 18 else {
        return nil
    }

    let parts = value.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count == 2 else {
        return nil
    }

    let address = String(parts[0])
    let prefixText = String(parts[1])
    guard !prefixText.isEmpty,
          prefixText.allSatisfy({ $0 >= "0" && $0 <= "9" }),
          !(prefixText.count > 1 && prefixText.hasPrefix("0")),
          let prefix = Int(prefixText),
          (minPrefix...32).contains(prefix) else {
        return nil
    }

    // 逐段限制纯十进制无前导零，避免不同平台解析器接受八进制或缩写 IPv4。
    let octets = address.split(separator: ".", omittingEmptySubsequences: false)
    guard octets.count == 4,
          octets.allSatisfy({ part in
              (1...3).contains(part.count)
                  && part.allSatisfy({ $0 >= "0" && $0 <= "9" })
                  && !(part.count > 1 && part.hasPrefix("0"))
          }) else {
        return nil
    }

    var addr = in_addr()
    guard address.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else {
        return nil
    }

    let ip = UInt32(bigEndian: addr.s_addr)
    let mask: UInt32 = prefix == 32 ? UInt32.max : (UInt32.max << UInt32(32 - prefix))
    guard (ip & ~mask) == 0 else {
        return nil
    }

    return IPv4Range(start: ip, end: ip | ~mask)
}

/// 将主机序 IPv4 网络号与前缀长度格式化为标准 CIDR 字符串。
/// - Parameters:
///   - network: 主机序 IPv4 网络地址
///   - prefix: 掩码长度（8...32）
/// - Returns: 点分十进制 CIDR 字符串
private func formatIPv4CIDR(network: UInt32, prefix: Int) -> String {
    let b1 = (network >> 24) & 0xFF
    let b2 = (network >> 16) & 0xFF
    let b3 = (network >> 8) & 0xFF
    let b4 = network & 0xFF
    return "\(b1).\(b2).\(b3).\(b4)/\(prefix)"
}

/// 合并重叠与相邻 IPv4 区间，并按最小前缀 /8 重拆为升序标准 CIDR 列表。
/// - Parameter ranges: 已通过前置校验的 IPv4 闭区间数组
/// - Returns: 合并折叠且单块不宽于 /8 的升序 CIDR 数组
private func collapseIPv4RangesMinPrefix8(_ ranges: [IPv4Range]) -> [String] {
    guard !ranges.isEmpty else {
        return []
    }

    let sorted = ranges.sorted { lhs, rhs in
        lhs.start != rhs.start ? lhs.start < rhs.start : lhs.end < rhs.end
    }

    var merged: [IPv4Range] = []
    for item in sorted {
        if let last = merged.last, UInt64(last.end) + 1 >= UInt64(item.start) {
            merged[merged.count - 1] = IPv4Range(start: last.start, end: max(last.end, item.end))
            continue
        }

        merged.append(item)
    }

    // 限制最大主机位为 24（即 /8），防止邻接私网或连续 /8 合并出宽于 /8 的网段绕过上限。
    let maxAllowedHostBits = 32 - routeExcludeMinPrefix
    var output: [String] = []
    for interval in merged {
        var cursor = UInt64(interval.start)
        let limit = UInt64(interval.end)

        while cursor <= limit {
            let remaining = limit - cursor + 1
            let alignBits = cursor == 0 ? 32 : cursor.trailingZeroBitCount
            var hostBits = min(maxAllowedHostBits, alignBits)

            while hostBits > 0 && (UInt64(1) << UInt64(hostBits)) > remaining {
                hostBits -= 1
            }

            output.append(formatIPv4CIDR(network: UInt32(cursor), prefix: 32 - hostBits))
            cursor += UInt64(1) << UInt64(hostBits)
        }
    }

    return output
}

// 预解析内置与保留区间，避免每次校验重复解析；保留段包含 /4 组播与未来保留网段，需放宽 minPrefix 至 4。
private let builtInRouteExcludeRanges: [IPv4Range] = {
    let ranges = builtInRouteExcludeAddresses.compactMap { parseStrictIPv4CIDR($0) }
    precondition(ranges.count == builtInRouteExcludeAddresses.count)
    return ranges
}()

private let reservedRouteExcludeRanges: [IPv4Range] = {
    let ranges = reservedRouteExcludeCIDRs.compactMap { parseStrictIPv4CIDR($0, minPrefix: 4) }
    precondition(ranges.count == reservedRouteExcludeCIDRs.count)
    return ranges
}()

/// 校验并重建内核 `tun.route-exclude-address` 列表，始终包含内置私网基线。
/// - Parameter raw: 客户端传入的 `tun["route-exclude-address"]` 原始值；缺省时返回内置基线
/// - Returns: 通过保留段校验并按最小前缀 /8 折叠后的确定性 CIDR 数组
func validatedRouteExcludeAddresses(_ raw: Any?) throws -> [String] {
    guard let raw else {
        return builtInRouteExcludeAddresses
    }

    let maxInputCount = builtInRouteExcludeAddresses.count + routeExcludeCustomLimit
    guard let entries = raw as? [String], entries.count <= maxInputCount else {
        throw policyFailure("绕过 TUN 网段格式无效或超出数量限制。")
    }

    var customRanges: [IPv4Range] = []

    for entry in entries {
        guard let range = parseStrictIPv4CIDR(entry) else {
            throw policyFailure("绕过 TUN 网段仅支持规范 IPv4 CIDR（掩码 /8 至 /32）：\(entry)")
        }

        if reservedRouteExcludeRanges.contains(where: { range.start <= $0.end && $0.start <= range.end }) {
            throw policyFailure("绕过 TUN 网段不能与系统保留或探测网段重叠：\(entry)")
        }

        // 完全落入内置私网基线的条目直接吸收，不计入自定义公网额度。
        if builtInRouteExcludeRanges.contains(where: { range.start >= $0.start && range.end <= $0.end }) {
            continue
        }

        customRanges.append(range)
    }

    let collapsedCustom = collapseIPv4RangesMinPrefix8(customRanges)
    guard collapsedCustom.count <= routeExcludeCustomLimit else {
        throw policyFailure("自定义绕过 TUN 网段最多支持 \(routeExcludeCustomLimit) 条。")
    }

    return collapseIPv4RangesMinPrefix8(builtInRouteExcludeRanges + customRanges)
}

// 企业内外网可能为同一网关返回不同地址。默认只放行 RFC 1918；100.64.0.0/10 仅在用户显式写入配置时放行。
private let privateGatewayRanges = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].compactMap {
    parseStrictIPv4CIDR($0)
}
private let cgnatGatewayRange = parseStrictIPv4CIDR("100.64.0.0/10")!
private let protectedGatewayRanges = reservedRouteExcludeRanges + builtInRouteExcludeRanges

/// 解析落入 `100.64.0.0/10` 内的规范 IPv4 CIDR，越界或非规范写法返回 nil。
/// - Parameter cidr: 待解析的 CIDR 字符串。
/// - Returns: 位于 `100.64.0.0/10` 内的闭区间，否则返回 nil。
private func parseCGNATRange(_ cidr: String) -> IPv4Range? {
    guard let range = parseStrictIPv4CIDR(cidr, minPrefix: 10),
          range.start >= cgnatGatewayRange.start,
          range.end <= cgnatGatewayRange.end else { return nil }

    return range
}

/// 校验用户显式允许用于 VPN 网关解析的 `100.64.0.0/10` 网段列表，拒绝越界网段。
/// - Parameter raw: 请求中的 `gateway_private_cidrs` 原始值；缺省返回空列表。
/// - Returns: 折叠后的规范 `100.64.0.0/10` 子网列表。
func validatedVPNGatewayPrivateCIDRs(_ raw: Any?) throws -> [String] {
    guard let raw else { return [] }

    guard let entries = raw as? [String], entries.count <= routeExcludeCustomLimit else {
        throw policyFailure("自定义网关私网网段格式无效或超出数量限制。")
    }

    var ranges: [IPv4Range] = []
    for entry in entries {
        guard let range = parseCGNATRange(entry) else {
            throw policyFailure("自定义网关私网网段仅支持 100.64.0.0/10 内的规范 IPv4 CIDR：\(entry)")
        }

        ranges.append(range)
    }

    let collapsed = collapseIPv4RangesMinPrefix8(ranges)
    guard collapsed.count <= routeExcludeCustomLimit else {
        throw policyFailure("自定义网关私网网段最多支持 \(routeExcludeCustomLimit) 条。")
    }

    return collapsed
}

/// 判断是否由内置 RFC 1918 网段或用户显式允许的 `100.64.0.0/10` 网段覆盖。
/// - Parameters:
///   - ip: 网关的点分十进制 IPv4 地址。
///   - extraPrivateCIDRs: 用户显式配置的 `100.64.0.0/10` 子网列表。
/// - Returns: 该地址允许经企业内网接口访问时为真。
func isPrivateGatewayIPv4(_ ip: String, extraPrivateCIDRs: [String] = []) -> Bool {
    guard let range = parseStrictIPv4CIDR(ip + "/32") else { return false }

    if privateGatewayRanges.contains(where: { $0.start <= range.start && range.start <= $0.end }) {
        return true
    }

    // 仅采信落入 100.64.0.0/10 内的用户声明网段，不放开保留段或公网段。
    return extraPrivateCIDRs.compactMap(parseCGNATRange).contains {
        $0.start <= range.start && range.start <= $0.end
    }
}

/// 校验网关 A 记录，内网地址只用于 DNS 应答，虚拟地址和探活地址仍然拒绝。
/// - Parameters:
///   - addresses: 按网关域名分组的解析结果。
///   - manual: 已绕过的网段，后台仅校验 DNS 结果时可省略。
///   - extraPrivateCIDRs: 用户显式配置的 `100.64.0.0/10` 网关私网网段。
/// - Returns: 手动网段未覆盖的公网主机路由，按地址去重排序。
func validatedVPNGatewayRoutes(_ addresses: [String: [String]], excluding manual: [String] = [],
                               extraPrivateCIDRs: [String] = []) throws -> [String] {
    let ips = Set(addresses.values.joined())
    guard !ips.isEmpty, !addresses.values.contains(where: \.isEmpty), ips.count <= routeExcludeCustomLimit else {
        throw policyFailure("VPN 网关必须有 IPv4 地址，合计最多支持 \(routeExcludeCustomLimit) 个地址。")
    }

    let networks = manual.compactMap { parseStrictIPv4CIDR($0) }
    let allowedPrivate = privateGatewayRanges + extraPrivateCIDRs.compactMap(parseCGNATRange)
    var routes: [String] = []
    for ip in ips.sorted() {
        guard let range = parseStrictIPv4CIDR(ip + "/32") else {
            throw policyFailure("VPN 网关返回的 IPv4 地址无效。")
        }

        if allowedPrivate.contains(where: { $0.start <= range.start && range.start <= $0.end }) {
            continue
        }

        if protectedGatewayRanges.contains(where: { $0.start <= range.start && range.start <= $0.end }) {
            throw policyFailure("VPN 网关解析到了虚拟地址、探活地址或保留地址，未应用。")
        }

        if !networks.contains(where: { $0.start <= range.start && range.start <= $0.end }) {
            routes.append(ip + "/32")
        }
    }

    return routes
}

/// 把网络服务解析到的地址同时用于 DNS 应答和网关路由，禁止客户端直接提交 hosts。
/// - Parameters:
///   - addresses: 物理接口上查询的完整网关域名与 A 记录集合。
///   - config: 已完成策略重建的内核配置，尚未合入动态地址。
///   - retained: 同一连接内仍需保护的旧网关地址，仅保留路由。
///   - extraPrivateCIDRs: 用户显式配置的 `100.64.0.0/10` 网关私网网段。
/// - Returns: 固定同一批 DNS 和路由地址后的内核配置。
func pinVPNGateways(_ addresses: [String: [String]], in config: [String: Any],
                    retaining retained: [String: [String]] = [:],
                    extraPrivateCIDRs: [String] = []) throws -> [String: Any] {
    guard var tun = config["tun"] as? [String: Any], let manual = tun["route-exclude-address"] as? [String],
          var dns = config["dns"] as? [String: Any] else {
        throw policyFailure("缺少 VPN 网关配置。")
    }

    // DNS 只发布本次应答，旧 TCP 隧道仍可沿用之前的 /32，手动覆盖的地址无需重复追加。
    let current = try validatedVPNGatewayRoutes(addresses, excluding: manual, extraPrivateCIDRs: extraPrivateCIDRs)
    let previous = retained.isEmpty ? [] : try validatedVPNGatewayRoutes(
        retained, excluding: manual + current, extraPrivateCIDRs: extraPrivateCIDRs
    )
    var result = config
    tun["route-exclude-address"] = manual + current + previous
    dns["use-hosts"] = true
    result["hosts"] = addresses
    result["dns"] = dns
    result["tun"] = tun
    return result
}

private let builtInRouteNames: Set<String> = [
    "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"
]

private let allowedIPVersions: Set<String> = [
    "dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"
]

/// 自动选点池中的单个候选节点描述，供服务侧按池与顺序调度。
struct AutoRelayCandidate: Equatable {
    let internalName: String
    let originalName: String
    let subscriptionUID: String
    let groupName: String
    let isBackup: Bool
    let order: Int
}

/// 自动选点拓扑中的单个 select 子组描述。
struct AutoRelaySubgroup: Equatable {
    let name: String
    let isBackup: Bool
    let members: [String]
}

/// 已通过白名单校验的自动选点拓扑计划，不随内核 JSON 下发。
struct AutoRelayPlan: Equatable {
    let primarySubscriptionUID: String
    let outerGroupName: String
    let outerMembers: [String]
    let subgroups: [AutoRelaySubgroup]
    let primaryCandidates: [AutoRelayCandidate]
    let backupCandidates: [AutoRelayCandidate]
    let candidateByInternalName: [String: AutoRelayCandidate]
    let subgroupMembersByName: [String: [String]]
}

/// 自动选点单节点探测的分类结果。
enum AutoDelayProbeOutcome: Equatable {
    case ok(delayMs: Int)
    case failed
    case unknown
}

/// 判断原始节点名是否命中保留名、内置动作或自动分组/内部代理前缀。
/// - Parameter name: 待检查的原始节点名
/// - Returns: 命中任意保留规则时返回 true
func isReservedRelayName(_ name: String) -> Bool {
    if builtInRouteNames.contains(name) {
        return true
    }

    if [staticExitName, relayGroupName, autoRelayChoice, autoPrimaryGroupBase, autoBackupGroupBase].contains(name) {
        return true
    }

    return name.hasPrefix(autoPrimaryGroupPrefix)
        || name.hasPrefix(autoBackupGroupPrefix)
        || name.hasPrefix(autoProxyPrefix)
}

/// 校验字符串是否为 36 位小写规范 UUID（与 Python str(uuid.UUID) 对齐）。
/// - Parameter value: 订阅 UID 字符串
/// - Returns: 严格小写规范 UUID 返回 true，大写或非规范格式返回 false
func isCanonicalLowercaseUUID(_ value: String) -> Bool {
    guard value.utf8.count == 36, let parsed = UUID(uuidString: value) else {
        return false
    }

    // Foundation 的 UUID.uuidString 输出大写，这里转小写比对以拒绝大写输入并保留小写值。
    return parsed.uuidString.lowercased() == value
}

/// 解析自动配置中的内部代理名 `__auto__:<36位小写UUID>:<原节点名>`。
/// - Parameter name: 内部代理名
/// - Returns: 合法时返回小写订阅 UID 与原始节点名，否则返回 nil
func parseAutoProxyName(_ name: String) -> (subscriptionUID: String, originalName: String)? {
    guard cleanString(name, max: 512, empty: false), name.hasPrefix(autoProxyPrefix) else {
        return nil
    }

    let rest = name.dropFirst(autoProxyPrefix.count)
    guard let separator = rest.firstIndex(of: ":") else {
        return nil
    }

    // 只按去前缀后的第一个冒号拆分，允许原节点名包含冒号、斜杠与 Unicode。
    let uid = String(rest[..<separator])
    let originalName = String(rest[rest.index(after: separator)...])
    guard isCanonicalLowercaseUUID(uid), !originalName.isEmpty, !isReservedRelayName(originalName) else {
        return nil
    }

    return (uid, originalName)
}

/// 将代理或组名按 UTF-8 字节编码为单个安全 URL 路径段。
/// - Parameter name: 原始代理名或组名
/// - Returns: 编码后的路径段，排除 `/`、`..`、`?`、`#` 等路由注入字符
func encodedProxyPathSegment(_ name: String) -> String {
    // 连点号也一并编码，防止 `..` 或路径分隔符改变控制接口路由。
    return name.utf8.map { byte -> String in
        if (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) || [45, 95, 126].contains(byte) {
            return String(UnicodeScalar(byte))
        }

        return String(format: "%%%02X", byte)
    }.joined()
}

/// 校验手动节点测速请求，只接受已运行手动配置中的真实机场节点。
/// - Parameters:
///   - request: 客户端发送的 `node_delays` 请求字典
///   - active: 服务当前正在运行的受限配置
/// - Returns: 通过白名单检查的节点名列表；不合法时抛出 `NetworkFailure`
func validatedNodeDelayNames(_ request: [String: Any], active: [String: Any]?) throws -> [String] {
    guard Set(request.keys) == Set(["op", "names"]), request["op"] as? String == "node_delays",
          let names = request["names"] as? [String], (1...nodeDelayMaxNames).contains(names.count),
          Set(names).count == names.count,
          names.allSatisfy({ cleanString($0, max: 512, empty: false) && !isReservedRelayName($0) }) else {
        throw policyFailure("延迟测试需要 1 至 \(nodeDelayMaxNames) 个不同的有效节点。")
    }

    guard let proxies = active?["proxies"] as? [[String: Any]] else {
        throw policyFailure("请先连接，再测试节点延迟。")
    }

    // 自动模式运行中由服务按需探测，禁止手动 node_delays 探测自动配置中的内部代理。
    let activeGroups = active?["proxy-groups"] as? [[String: Any]] ?? []
    if activeGroups.count > 1 {
        throw policyFailure("自动选择模式运行中不支持手动节点测速。")
    }

    let groups = Set(activeGroups.compactMap { $0["name"] as? String })
    let available = Set(proxies.compactMap { node -> String? in
        guard let name = node["name"] as? String, node["dialer-proxy"] == nil,
              !isReservedRelayName(name), !groups.contains(name) else { return nil }
        return name
    })

    guard names.allSatisfy(available.contains) else {
        throw policyFailure("只能测试当前连接订阅中的机场节点。")
    }

    return names
}

/// 构造单节点延迟探测控制路径。
/// - Parameter name: 代理名称
/// - Returns: 指向固定 204 测速 URL 和 5 秒超时的控制接口路径
func nodeDelayPath(_ name: String) -> String {
    return "/proxies/" + encodedProxyPathSegment(name)
        + "/delay?url=http%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204&timeout=\(nodeDelayTimeoutMilliseconds)"
}

/// 丢弃内核错误正文，为手动测速返回稳定状态；服务端原始错误可能含节点地址。
/// - Parameters:
///   - name: 节点名
///   - data: 控制器返回的响应体
///   - httpStatus: HTTP 状态码
///   - exitCode: curl 进程退出码
/// - Returns: 手动测速接口响应字典
func nodeDelayResult(name: String, data: Data, httpStatus: Int, exitCode: Int32) -> [String: Any] {
    if exitCode == 28 || httpStatus == 504 { return ["name": name, "status": "timeout"] }
    guard exitCode == 0, httpStatus == 200,
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let delay = integer(json["delay"], range: 1...nodeDelayTimeoutMilliseconds) else {
        return ["name": name, "status": "error"]
    }
    return ["name": name, "status": "ok", "delay_ms": delay]
}

/// 分类自动选点单节点探测结果，将 Mihomo 明确返回的 503/504 与本机控制异常区分开。
/// - Parameters:
///   - data: 控制器返回的响应体
///   - httpStatus: HTTP 状态码
///   - exitCode: curl 进程退出码
/// - Returns: 自动选点探测结果（可用毫秒数、明确节点失败或未知状态）
func classifyAutoDelayProbe(data: Data, httpStatus: Int, exitCode: Int32) -> AutoDelayProbeOutcome {
    // 非零退出码代表本机 curl 超时、控制器不可达或请求被取消，不能当成节点明确失败。
    guard exitCode == 0 else {
        return .unknown
    }

    // 实测内置 Mihomo v1.19.33 在连接拒绝/EOF/DNS失败/握手超时返回 503，握手后 HTTP 超时返回 504。
    if httpStatus == 503 || httpStatus == 504 {
        return .failed
    }

    guard httpStatus == 200,
          let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let delay = integer(json["delay"], range: 1...nodeDelayTimeoutMilliseconds) else {
        return .unknown
    }

    return .ok(delayMs: delay)
}

private func headers(_ value: Any, arrays: Bool) -> Bool {
    guard let values = value as? [String: Any], values.count <= 64 else { return false }
    let tokens = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+-.^_`|~")
    return values.allSatisfy { name, value in
        !name.isEmpty && name.utf8.count <= 256 && name.unicodeScalars.allSatisfy(tokens.contains) &&
        (cleanString(value) || (arrays && stringList(value, max: 16, itemMax: 8192)))
    }
}
private func validateTransport(_ key: String, _ value: Any) throws {
    let allowed: [String: Set<String>] = [
        "reality-opts": ["public-key", "short-id"], "ech-opts": ["enable", "config", "query-server-name"],
        "ws-opts": ["path", "headers", "max-early-data", "early-data-header-name", "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"],
        "grpc-opts": ["grpc-service-name"], "http-opts": ["method", "path", "headers"], "h2-opts": ["host", "path"]
    ]
    guard let values = value as? [String: Any], let keys = allowed[key], Set(values.keys).isSubset(of: keys) else { throw policyFailure("订阅节点的传输选项不受支持。") }
    for (field, value) in values {
        switch field {
        case "headers": guard headers(value, arrays: key == "http-opts") else { throw policyFailure() }
        case "host": guard stringList(value, max: 32) else { throw policyFailure() }
        case "path":
            guard cleanString(value) || (key == "http-opts" && stringList(value, max: 32, itemMax: 8192)) else { throw policyFailure() }
        case "enable", "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open": guard boolean(value) else { throw policyFailure() }
        case "max-early-data": guard integer(value, range: 0...65536) != nil else { throw policyFailure() }
        default: guard cleanString(value, max: 16384) else { throw policyFailure() }
        }
    }
}

/// 校验自动模式下的 proxy-groups 固定拓扑并提取服务侧选点计划。
/// - Parameters:
///   - groups: 输入的代理组数组（至少 2 组）
///   - parsedAutoProxies: 已通过节点白名单校验的内部代理名到 `(uid, originalName)` 映射
/// - Returns: 校验后的自动选点计划；拓扑或成员越界时抛出 `NetworkFailure`
private func validateAutoRelayTopology(
    groups: [[String: Any]],
    parsedAutoProxies: [String: (subscriptionUID: String, originalName: String)]
) throws -> AutoRelayPlan {
    guard (2...(1 + autoMaxGroupsPerPool * 2)).contains(groups.count) else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    let requiredKeys: Set<String> = ["name", "type", "proxies"]
    var parsedGroups: [(name: String, members: [String])] = []
    for group in groups {
        // 自动子组和外层组严格只允许 name/type/proxies，拒绝 url/interval/timeout/lazy 等周期探测参数。
        guard Set(group.keys) == requiredKeys,
              let name = group["name"] as? String, cleanString(name, max: 512, empty: false),
              group["type"] as? String == "select",
              let members = group["proxies"] as? [String], !members.isEmpty else {
            throw policyFailure("配置不符合静态出口服务的范围。")
        }

        parsedGroups.append((name, members))
    }

    guard let outer = parsedGroups.last, outer.name == relayGroupName else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    let rawSubgroups = Array(parsedGroups.dropLast())
    var primaryRaw: [(name: String, members: [String])] = []
    var backupRaw: [(name: String, members: [String])] = []
    var inBackupSection = false

    for item in rawSubgroups {
        if item.name.hasPrefix(autoPrimaryGroupPrefix) {
            guard !inBackupSection else {
                throw policyFailure("配置不符合静态出口服务的范围。")
            }

            primaryRaw.append(item)
            continue
        }

        if item.name.hasPrefix(autoBackupGroupPrefix) {
            inBackupSection = true
            backupRaw.append(item)
            continue
        }

        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    guard (1...autoMaxGroupsPerPool).contains(primaryRaw.count),
          (0...autoMaxGroupsPerPool).contains(backupRaw.count) else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    // 校验外层成员必须严格为 ["REJECT"] + 依次排列的主/备子组名。
    let expectedOuterMembers = ["REJECT"] + rawSubgroups.map { $0.name }
    guard outer.members == expectedOuterMembers else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    var seenMembers = Set<String>()
    var subgroups: [AutoRelaySubgroup] = []
    var subgroupMembersByName: [String: [String]] = [:]
    var primaryCandidates: [AutoRelayCandidate] = []
    var backupCandidates: [AutoRelayCandidate] = []
    var candidateByInternalName: [String: AutoRelayCandidate] = [:]
    var primaryUID = ""

    /// 按池校验连续子组命名、非末组满 90 约束与成员唯一性，并收集候选列表。
    func collectPool(
        _ rawGroups: [(name: String, members: [String])],
        prefix: String,
        isBackup: Bool
    ) throws -> [AutoRelayCandidate] {
        var collected: [AutoRelayCandidate] = []
        for (index, item) in rawGroups.enumerated() {
            let expectedName = prefix + String(index + 1)
            let isLast = index == rawGroups.count - 1
            // 非末组必须满 90 个，防止客户端构造碎片分组绕过容量结构约定。
            let sizeValid = isLast ? (1...autoGroupLimit).contains(item.members.count) : item.members.count == autoGroupLimit
            guard item.name == expectedName, sizeValid else {
                throw policyFailure("配置不符合静态出口服务的范围。")
            }

            for member in item.members {
                guard let parsed = parsedAutoProxies[member], seenMembers.insert(member).inserted else {
                    throw policyFailure("配置不符合静态出口服务的范围。")
                }

                if isBackup {
                    guard parsed.subscriptionUID != primaryUID else {
                        throw policyFailure("备用机场分组不能包含当前主机场的节点。")
                    }
                } else {
                    if primaryUID.isEmpty {
                        primaryUID = parsed.subscriptionUID
                    }
                    guard parsed.subscriptionUID == primaryUID else {
                        throw policyFailure("主机场分组只能包含同一订阅的节点。")
                    }
                }

                let candidate = AutoRelayCandidate(
                    internalName: member,
                    originalName: parsed.originalName,
                    subscriptionUID: parsed.subscriptionUID,
                    groupName: item.name,
                    isBackup: isBackup,
                    order: collected.count
                )
                collected.append(candidate)
                candidateByInternalName[member] = candidate
            }

            subgroups.append(AutoRelaySubgroup(name: item.name, isBackup: isBackup, members: item.members))
            subgroupMembersByName[item.name] = item.members
        }
        return collected
    }

    primaryCandidates = try collectPool(primaryRaw, prefix: autoPrimaryGroupPrefix, isBackup: false)
    guard (1...autoPoolLimit).contains(primaryCandidates.count), !primaryUID.isEmpty else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    backupCandidates = try collectPool(backupRaw, prefix: autoBackupGroupPrefix, isBackup: true)
    guard backupCandidates.count <= autoPoolLimit, seenMembers.count == parsedAutoProxies.count else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    return AutoRelayPlan(
        primarySubscriptionUID: primaryUID,
        outerGroupName: relayGroupName,
        outerMembers: expectedOuterMembers,
        subgroups: subgroups,
        primaryCandidates: primaryCandidates,
        backupCandidates: backupCandidates,
        candidateByInternalName: candidateByInternalName,
        subgroupMembersByName: subgroupMembersByName
    )
}

/// 校验并重建高权限服务可运行的受限内核配置，同时返回自动模式的只读拓扑计划。
/// - Parameter input: 客户端传入的原始配置字典
/// - Returns: 受限内核配置、自动选点计划和连接前需解析的 VPN 网关。
func restrictedConfigurationWithPlan(_ input: [String: Any]) throws -> (config: [String: Any], autoPlan: AutoRelayPlan?, gateways: [String]) {
    let allowed: Set<String> = ["mixed-port", "allow-lan", "bind-address", "external-controller", "secret", "mode", "ipv6", "log-level", "find-process-mode", "geodata-mode", "geo-auto-update", "tcp-concurrent", "unified-delay", "profile", "tun", "dns", "proxies", "proxy-groups", "rules"]
    let safeToken = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
    guard Set(input.keys).isSubset(of: allowed), let token = input["secret"] as? String,
          (32...128).contains(token.utf8.count), token.unicodeScalars.allSatisfy(safeToken.contains),
          let proxies = input["proxies"] as? [[String: Any]], (1...3000).contains(proxies.count),
          let rules = input["rules"] as? [String],
          rules.count <= staticExitRules.count + whitelistLimit + vpnGatewayLimit + relayOnlyTargetLimit + 1,
          let groups = input["proxy-groups"] as? [[String: Any]], !groups.isEmpty else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    let isAutoMode = groups.count > 1
    var manualChoice = ""
    if !isAutoMode {
        guard Set(groups[0].keys) == Set(["name", "type", "proxies"]),
              groups[0]["name"] as? String == relayGroupName,
              groups[0]["type"] as? String == "select",
              let choices = groups[0]["proxies"] as? [String], choices.count == 1 else {
            throw policyFailure("配置不符合静态出口服务的范围。")
        }

        manualChoice = choices[0]
    }

    // 先移除仅中转段，再按原来的三种模式检查网关、直连名单和基础规则。
    let (remaining, targets) = try splitRelayOnlyTargets(rules)
    let (baseRules, whitelist, whitelistDomains, gateways) = try splitWhitelist(remaining)
    let types: Set<String> = ["ss", "vmess", "vless", "trojan", "hysteria", "hysteria2", "tuic", "anytls", "socks5", "http"]
    let strings: Set<String> = ["name", "type", "server", "password", "username", "uuid", "cipher", "sni", "servername", "client-fingerprint", "fingerprint", "network", "flow", "encryption", "packet-encoding", "dialer-proxy", "obfs", "obfs-password", "auth", "auth-str", "ports", "mport", "congestion-controller", "udp-relay-mode"]
    let bools: Set<String> = ["udp", "tls", "skip-cert-verify", "disable-sni", "reduce-rtt"]
    let numbers: Set<String> = ["alterId", "heartbeat-interval", "hop-interval", "idle-session-check-interval", "idle-session-timeout", "min-idle-session"]
    let transports: Set<String> = ["ws-opts", "grpc-opts", "h2-opts", "http-opts", "reality-opts", "ech-opts"]
    let keys = strings.union(bools).union(numbers).union(transports).union(["port", "alpn", "up", "down", "ip-version"])

    var names = Set<String>()
    var parsedAutoProxies: [String: (subscriptionUID: String, originalName: String)] = [:]
    var normalized: [[String: Any]] = []

    for node in proxies {
        guard Set(node.keys).isSubset(of: keys), let name = node["name"] as? String,
              cleanString(name, max: 512, empty: false), names.insert(name).inserted,
              let type = node["type"] as? String, types.contains(type),
              let server = node["server"] as? String, cleanString(server, max: 253, empty: false),
              !server.contains(where: { $0.isWhitespace || "/@\\".contains($0) }),
              let port = integer(node["port"], range: 1...65535) else {
            throw policyFailure("订阅节点包含不支持的字段或无效地址。")
        }

        for (key, value) in node {
            if key == "ip-version" {
                guard let ipVersion = value as? String, allowedIPVersions.contains(ipVersion) else { throw policyFailure() }
                continue
            }

            if strings.contains(key) {
                guard cleanString(value) else { throw policyFailure() }
                continue
            }

            if bools.contains(key) {
                guard boolean(value) else { throw policyFailure() }
                continue
            }

            if numbers.contains(key) {
                guard integer(value, range: 0...Int(Int32.max)) != nil else { throw policyFailure() }
                continue
            }

            if transports.contains(key) {
                try validateTransport(key, value)
                continue
            }

            if key == "alpn" {
                guard stringList(value, itemMax: 256) else { throw policyFailure() }
                continue
            }

            if key == "up" || key == "down" {
                guard cleanString(value, max: 32) || integer(value, range: 0...Int(Int32.max)) != nil else { throw policyFailure() }
            }
        }

        var clean = node
        clean["port"] = port

        if name == staticExitName {
            guard ["socks5", "http"].contains(type), node["dialer-proxy"] as? String == relayGroupName else {
                throw policyFailure("静态出口必须通过选定机场中转。")
            }

            clean["udp"] = false
            normalized.append(clean)
            continue
        }

        if node["dialer-proxy"] != nil {
            throw policyFailure("中转节点不能再指定外部代理链。")
        }

        // 手动模式拒绝内部前缀与保留名；自动模式仅接受合法内部代理名。
        if isAutoMode {
            guard let parsed = parseAutoProxyName(name) else {
                throw policyFailure("自动模式中转节点名称不符合内部格式。")
            }

            parsedAutoProxies[name] = parsed
            normalized.append(clean)
            continue
        }

        guard !isReservedRelayName(name) else {
            throw policyFailure("订阅节点包含不支持的字段或无效地址。")
        }

        normalized.append(clean)
    }

    let relayOnly = baseRules == relayOnlyRules
    guard names.contains(staticExitName) != relayOnly else {
        throw policyFailure("配置不符合静态出口服务的范围。")
    }

    var autoPlan: AutoRelayPlan?
    if isAutoMode {
        autoPlan = try validateAutoRelayTopology(groups: groups, parsedAutoProxies: parsedAutoProxies)
    } else {
        guard manualChoice != staticExitName, !isReservedRelayName(manualChoice), names.contains(manualChoice) else {
            throw policyFailure("中转节点不存在。")
        }
    }

    let globalStatic = baseRules == globalStaticRules
    var dns: [String: Any] = [
        "enable": true, "listen": "127.0.0.1:17895", "ipv6": false,
        "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter": ["*.lan", "*.local", "localhost"] + gateways, "respect-rules": true,
        "default-nameserver": ["223.5.5.5"], "nameserver": ["https://1.1.1.1/dns-query"],
        "proxy-server-nameserver": ["https://223.5.5.5/dns-query#DIRECT"],
        "nameserver-policy": ["geosite:cn": ["https://223.5.5.5/dns-query#DIRECT"]]
    ]
    // 全局静态模式下国内域名也经静态出口解析，与出口地区保持一致。
    var policy: [String: Any] = globalStatic ? [:] : ["geosite:cn": ["https://223.5.5.5/dns-query#DIRECT"]]
    // 白名单域名用国内 DNS 直连解析，与直连出口一致。
    for domain in whitelistDomains { policy["+." + domain] = ["https://223.5.5.5/dns-query#DIRECT"] }
    for host in gateways { policy[host] = ["https://223.5.5.5/dns-query#DIRECT"] }
    dns["nameserver-policy"] = policy.isEmpty ? nil : policy
    // 仅采信经强校验重建的 route-exclude-address，其余 TUN 字段继续由特权服务硬编码锁死。
    let rawRouteExclude = (input["tun"] as? [String: Any])?["route-exclude-address"]
    let routeExclude = try validatedRouteExcludeAddresses(rawRouteExclude)
    // 白名单含应用时才按连接查找进程。
    let findProcess = whitelist.contains { whitelistAppPath($0) != nil } ? "strict" : "off"
    let finalConfig: [String: Any] = [
        "external-controller-unix": networkServiceRoot + "/runtime/controller.sock", "secret": token,
        "mixed-port": 17896, "allow-lan": false, "bind-address": "127.0.0.1", "mode": "rule",
        "ipv6": false, "find-process-mode": findProcess, "geo-auto-update": false, "geodata-mode": false, "tcp-concurrent": true, "unified-delay": true,
        "log-level": "silent", "profile": ["store-selected": false, "store-fake-ip": false],
        "tun": ["enable": true, "device": "utun78", "stack": "mixed", "auto-route": true,
                // macOS 默认不注册系统 DNS；显式使用临时 resolver，避免浏览器继续查询局域网 DNS。
                "auto-detect-interface": true, "strict-route": true, "dns-hijack": ["any:53", "tcp://any:53"], "dns-mode": "native",
                "route-exclude-address": routeExclude] as [String: Any],
        "dns": dns, "proxies": normalized, "proxy-groups": groups,
        "rules": {
            var output = relayOnly ? relayOnlyRules : (globalStatic ? globalStaticRules : staticExitRules)
            output.insert(contentsOf: whitelist, at: whitelistIndex)
            output.insert(contentsOf: targets, at: output.count - 1)
            return output
        }()
    ]

    return (finalConfig, autoPlan, gateways)
}

/// 高权限服务仅接受结构化节点数据；全部路由、DNS、监听和文件位置在此重建。
/// - Parameter input: 客户端传入的原始配置字典
/// - Returns: 规范化后的受限内核配置字典
func restrictedConfiguration(_ input: [String: Any]) throws -> [String: Any] {
    return try restrictedConfigurationWithPlan(input).config
}
