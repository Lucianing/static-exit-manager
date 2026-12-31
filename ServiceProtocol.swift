import Foundation

let networkServiceName = "local.staticexit.network"
let networkServiceRoot = "/Library/Application Support/StaticExitManagerService"
// 特权服务向客户端广播网络变化的 Darwin 通知名，以及网络恢复与 TUN 路由排除能力标识。
let networkStateChangedNotification = "local.staticexit.network.stateChanged"
let networkRecoveryCapability = "network_recovery_v1"
let tunRouteExcludeCapability = "tun_route_exclude_v1"
let vpnGatewayCapability = "vpn_gateway_v2"
let relayOnlyTargetsCapability = "relay_only_targets_v1"
let autoRelayManualFastestCapability = "auto_relay_manual_fastest_v1"
let vpnGatewayLimit = 8

@objc protocol StaticExitNetworkProtocol {
    func request(_ payload: Data, withReply reply: @escaping (Data) -> Void)
}

func jsonData(_ value: [String: Any]) -> Data {
    (try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data("{}".utf8)
}
