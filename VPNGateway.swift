// 管理当前连接使用的 VPN 网关，区分物理网络的 A 记录和应用实际可见的系统 DNS 应答。
// 只生成网关地址与核对结果，不直接改写系统 DNS、路由或其他 VPN 的状态。
import Foundation
import Darwin
import dnssd

/// 一轮物理接口 DNS 查询结果，路由和 DNS 应答共用同一份地址。
struct VPNGatewayAnswers {
    let addresses: [String: [String]]
    let refreshAfter: TimeInterval
}

/// 与内核运行配置同生效、同回滚。旧地址只用于保护本次连接内的既有隧道。
struct VPNGatewaySession {
    var addresses: [String: [String]] = [:]
    var retained: [String: [String]] = [:]
    var extraPrivateCIDRs: [String] = []
    var checkAt = TimeInterval.infinity
    var pending = false
    var verified = false
    var warning = ""
    /// 恢复或内部回滚后，后台首次复核需给 mDNSResponder 的 10 秒 hosts 缓存留出失效窗口。
    var waitForReloadCache = false
    var stalePrivateIPs = Set<String>()

    /// 普通重载复用已有网关，只有主动更新、增加域名或收回既有 100.64 放行段才重新解析。
    /// - Parameters:
    ///   - hosts: 已通过特权服务校验的域名列表。
    ///   - refresh: 用户是否显式要求轮换当前地址。
    ///   - extraPrivateCIDRs: 用户显式配置的 `100.64.0.0/10` 网关私网网段。
    ///   - resolve: 查询指定域名的物理网络解析器。
    /// - Returns: 尚未提交的候选会话，解析失败不修改当前会话。
    func preparing(_ hosts: [String], refresh: Bool, extraPrivateCIDRs: [String] = [],
                   resolve: ([String]) throws -> VPNGatewayAnswers) throws -> VPNGatewaySession {
        guard !hosts.isEmpty else { return VPNGatewaySession() }
        if !refresh && Set(hosts) == Set(addresses.keys) && extraPrivateCIDRs == self.extraPrivateCIDRs { return self }

        var next = VPNGatewaySession()
        next.extraPrivateCIDRs = extraPrivateCIDRs
        // 收缩 100.64 放行网段时，将已绑定到被收回私网段的域名一并重解析，避免复用旧地址被策略直接拒绝。
        let missing = refresh ? hosts : hosts.filter { host in
            guard let old = addresses[host] else { return true }

            return old.contains {
                isPrivateGatewayIPv4($0, extraPrivateCIDRs: self.extraPrivateCIDRs)
                    && !isPrivateGatewayIPv4($0, extraPrivateCIDRs: extraPrivateCIDRs)
            }
        }
        if !missing.isEmpty {
            let answers = try resolve(missing)
            next.addresses = answers.addresses
            next.checkAt = ProcessInfo.processInfo.systemUptime + answers.refreshAfter
        }

        // 按最近退出的优先顺序汇总旧公网地址，后续按 32 条上限裁剪，避免长期轮换后卡死。
        // 无论属于新还是旧的私网放行范围（含 100.64），均已由内置网段绕过，不放入公网 retained 路由。
        let isAnyPrivate: (String) -> Bool = { ip in
            isPrivateGatewayIPv4(ip, extraPrivateCIDRs: extraPrivateCIDRs)
                || isPrivateGatewayIPv4(ip, extraPrivateCIDRs: self.extraPrivateCIDRs)
        }
        var freshRetired: [String: [String]] = [:]
        var olderRetained: [String: [String]] = [:]
        for host in hosts {
            guard let old = addresses[host] else { continue }
            if next.addresses[host] == nil {
                next.addresses[host] = old
                next.checkAt = min(checkAt, next.checkAt)
            }

            let activeSet = Set(next.addresses[host, default: []])
            let newlyRetired = old.filter { !activeSet.contains($0) && !isAnyPrivate($0) }
            let newlyRetiredSet = Set(newlyRetired)
            let carryOver = retained[host, default: []].filter {
                !activeSet.contains($0) && !newlyRetiredSet.contains($0) && !isAnyPrivate($0)
            }

            if !newlyRetired.isEmpty { freshRetired[host] = newlyRetired }
            if !carryOver.isEmpty { olderRetained[host] = carryOver }
        }

        // 全局旧公网 IP 上限 32 个，优先保留本轮刚退出的地址，超限时淘汰最早的历史地址。
        var keptPool = Set<String>()
        for tier in [freshRetired, olderRetained] {
            for host in hosts {
                for ip in tier[host, default: []] where keptPool.count < routeExcludeCustomLimit {
                    keptPool.insert(ip)
                }
            }
        }

        for host in hosts {
            let ordered = (freshRetired[host, default: []] + olderRetained[host, default: []])
                .filter { keptPool.contains($0) }
            if !ordered.isEmpty {
                next.retained[host] = ordered
            }
        }

        if !refresh && (pending || !warning.isEmpty || extraPrivateCIDRs != self.extraPrivateCIDRs) {
            next.checkAt = 0
        }

        return next
    }

    /// 核对系统返回的 A 记录。允许返回当前集合的子集；若系统由企业 Split-DNS 返回合法私网地址
    /// 且不是刚淘汰的旧缓存地址，也允许放行并交由路由核对验证其绕过 `utun78`。
    /// - Parameters:
    ///   - resolved: 系统默认解析器的应答，不用于生成路由。
    ///   - allowExternalPrivate: 是否放行企业 Split-DNS 返回的合法私网地址。
    ///   - stalePrivateIPs: 热重载前 Mihomo 曾发布的旧私网地址，在缓存期内不直接放行。
    /// - Returns: 系统 DNS 实际返回的全部 IPv4 地址，供路由核对一并检查。
    /// - Throws: 任一域名无应答、返回 Fake-IP 或绑定范围外公网地址时抛出错误。
    @discardableResult
    func verifyDNS(_ resolved: [String: [String]], allowExternalPrivate: Bool = false,
                   stalePrivateIPs: Set<String> = []) throws -> Set<String> {
        var observed = Set<String>()

        for (host, expected) in addresses {
            guard let actual = resolved[host], !actual.isEmpty else {
                throw NetworkFailure.message("VPN 网关 \(host) 的系统 DNS 应答与当前网关地址不一致。")
            }

            let actualSet = Set(actual)
            if actualSet.isSubset(of: expected) {
                observed.formUnion(actualSet)
                continue
            }

            // EasyConnect 等企业 VPN 注册 SupplementalMatchDomains 后，系统默认解析器会返回企业私网地址。
            if allowExternalPrivate,
               actualSet.allSatisfy({
                   isPrivateGatewayIPv4($0, extraPrivateCIDRs: extraPrivateCIDRs) && !stalePrivateIPs.contains($0)
               }) {
                observed.formUnion(actualSet)
                continue
            }

            throw NetworkFailure.message("VPN 网关 \(host) 的系统 DNS 应答与当前网关地址不一致。")
        }

        return observed
    }

    /// 验证每个已发布地址、旧连接保留地址及系统 DNS 实际返回地址均绕过本应用。
    /// - Parameters:
    ///   - extraIPs: 系统 DNS 实际返回的额外地址（如企业 Split-DNS 返回的私网 IP）。
    ///   - route: 读取指定 IPv4 的实际出口接口，查不到时返回空字符串。
    /// - Throws: 找不到可用路由，或公网网关落入其他隧道时抛出错误。
    func verifyRoutes(including extraIPs: Set<String> = [], _ route: (String) -> String) throws {
        // 多个域名允许共用网关，单次核对中每个地址只查一次。内网可由其他企业 VPN 接管。
        let ips = Set(addresses.values.joined()).union(retained.values.joined()).union(extraIPs)

        for ip in ips {
            let name = route(ip)
            guard !name.isEmpty, name != "utun78", !name.hasPrefix("lo"),
                  !name.hasPrefix("utun") || isPrivateGatewayIPv4(ip, extraPrivateCIDRs: extraPrivateCIDRs) else {
                throw NetworkFailure.message("VPN 网关 \(ip) 未找到绕过本应用 TUN 的可用路由。")
            }
        }
    }
}

/// 每个网关保留独立的 DNS-SD 句柄，回调只在调用 DNSServiceProcessResult 的线程执行。
private final class GatewayLookup {
    let host: String
    var ref: DNSServiceRef?
    var addresses = Set<String>()
    var ttl: UInt32 = 3600
    var complete = false

    /// 发起限定物理接口的 IPv4 查询，使用绝对域名避免追加搜索后缀。
    /// - Parameters:
    ///   - host: 服务已校验的网关域名。
    ///   - interface: 物理网卡索引，0 仅用于核对系统 DNS 的实际应答。
    /// - Throws: 系统未接受解析请求时抛出网关错误。
    init(host: String, interface: UInt32) throws {
        self.host = host

        let code = DNSServiceGetAddrInfo(
            &ref, 0, interface, DNSServiceProtocol(kDNSServiceProtocol_IPv4), host + ".",
            { _, flags, _, error, _, address, ttl, context in
                guard let context else { return }
                let query = Unmanaged<GatewayLookup>.fromOpaque(context).takeUnretainedValue()

                guard error == 0, let address, address.pointee.sa_family == AF_INET else {
                    query.addresses.removeAll()
                    query.complete = true
                    return
                }

                // 同一批可能有多个 A 记录，最后一条返回后再发布整组；用 memcpy 满足 sockaddr_in 对齐要求。
                var sin = sockaddr_in()
                memcpy(&sin, address, MemoryLayout<sockaddr_in>.size)
                var ip = sin.sin_addr
                var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &ip, &buffer, socklen_t(buffer.count)) != nil {
                    let value = String(cString: buffer)
                    if flags & DNSServiceFlags(kDNSServiceFlagsAdd) == 0 {
                        query.addresses.remove(value)
                    } else {
                        query.addresses.insert(value)
                    }

                    query.ttl = min(query.ttl, ttl)
                }

                query.complete = flags & DNSServiceFlags(kDNSServiceFlagsMoreComing) == 0
            }, Unmanaged.passUnretained(self).toOpaque()
        )
        guard code == 0, ref != nil else { throw failure }
    }

    deinit {
        if let ref { DNSServiceRefDeallocate(ref) }
    }

    var failure: NetworkFailure {
        .message("无法解析 VPN 网关 \(host)，请检查域名和网络。")
    }
}

/// 在指定物理网卡上获取真实地址，不允许回查当前内核的 hosts。
/// - Parameters:
///   - hosts: 已去重的网关域名。
///   - interface: 当前物理默认路由的接口索引。
/// - Returns: 规范化的 A 记录及下一次复查间隔，最短一分钟。
func resolveVPNGateways(_ hosts: [String], interface: UInt32) throws -> VPNGatewayAnswers {
    guard interface != 0 else { throw NetworkFailure.message("找不到 VPN 网关可用的物理网卡。") }

    return try lookupGatewayIPv4(hosts, interface: interface)
}

/// 使用应用默认的解析路径核对网关，不向网关发起业务连接。
/// - Parameter hosts: 当前生效的域名列表。
/// - Returns: 系统可见的 IPv4 应答，仅用于与已绑定的地址比较。
func systemGatewayIPv4(_ hosts: [String]) throws -> [String: [String]] {
    let answers = try lookupGatewayIPv4(hosts, interface: 0)

    return answers.addresses
}

/// 并行查询全部域名并共用截止时间，任一失败时不提交部分结果。
/// - Parameters:
///   - hosts: 去重后的域名列表。
///   - interface: 物理网卡索引或系统默认解析范围。
/// - Returns: 本批 IPv4 应答及下一次复查间隔。
private func lookupGatewayIPv4(_ hosts: [String], interface: UInt32) throws -> VPNGatewayAnswers {
    let queries = try hosts.map { try GatewayLookup(host: $0, interface: interface) }
    let deadline = ProcessInfo.processInfo.systemUptime + 4
    var waiting = queries
    while !waiting.isEmpty {
        // 只等待尚未收齐的查询，避免单个无响应域名将等待时间放大到域名数倍。
        var descriptors: [pollfd] = []
        descriptors.reserveCapacity(waiting.count)
        for query in waiting {
            let fd = DNSServiceRefSockFD(query.ref)
            guard fd >= 0 else { throw query.failure }

            descriptors.append(pollfd(fd: fd, events: Int16(POLLIN), revents: 0))
        }

        let remaining = Int32((deadline - ProcessInfo.processInfo.systemUptime) * 1000)
        guard remaining > 0 else { throw waiting[0].failure }

        let count = poll(&descriptors, nfds_t(descriptors.count), remaining)
        if count < 0 && errno == EINTR { continue }
        guard count > 0 else { throw waiting[0].failure }

        for (query, descriptor) in zip(waiting, descriptors) where descriptor.revents != 0 {
            guard descriptor.revents & Int16(POLLIN) != 0, DNSServiceProcessResult(query.ref) == 0,
                  !query.complete || !query.addresses.isEmpty else {
                throw query.failure
            }
        }

        waiting.removeAll { $0.complete }
    }

    let addresses = Dictionary(uniqueKeysWithValues: queries.map { ($0.host, $0.addresses.sorted()) })
    let ttl = queries.map(\.ttl).min() ?? 3600
    return VPNGatewayAnswers(addresses: addresses, refreshAfter: TimeInterval(max(60, ttl)))
}
