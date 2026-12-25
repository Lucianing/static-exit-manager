import Foundation

let networkServiceName = "local.staticexit.network"
let networkServiceRoot = "/Library/Application Support/StaticExitManagerService"
// 特权服务向客户端广播网络变化的 Darwin 通知名，以及网络切换自动恢复能力标识。
let networkStateChangedNotification = "local.staticexit.network.stateChanged"
let networkRecoveryCapability = "network_recovery_v1"

@objc protocol StaticExitNetworkProtocol {
    func request(_ payload: Data, withReply reply: @escaping (Data) -> Void)
}

func jsonData(_ value: [String: Any]) -> Data {
    (try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])) ?? Data("{}".utf8)
}
