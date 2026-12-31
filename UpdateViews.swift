// 显示更新详情与工具栏入口。两处共用管理器的实时进度，窗口收起不持有或取消下载。
import SwiftUI

private extension Model {
    var updateTitle: String {
        switch updatePhase {
        case .idle: return "检查更新"
        case .available: return "发现新版本"
        case .connecting: return "正在连接下载源"
        case .downloading: return "正在下载更新"
        case .cancelling: return "正在取消…"
        case .verifying: return "正在校验更新包"
        case .ready: return "新版本已就绪"
        case .preparing: return "正在准备更新"
        case .stopping: return stateKnown && running ? "正在停止连接…" : "正在确认连接状态…"
        case .installing: return "正在重启应用"
        case .failed:
            switch updateFailure {
            case .interrupted: return "下载中断"
            case .verification: return "校验失败"
            case .installation(let stage, _): return stage
            default: return updateProgress.received > 0 ? "下载中断" : "下载失败"
            }
        }
    }

    var updateTag: String {
        if !updateBlockReason.isEmpty {
            return "更新暂不可用"
        }
        if checkingUpdate {
            return "检查中…"
        }

        switch updatePhase {
        case .idle: return latestReleaseConfirmed ? "已是最新版" : "检查更新"
        case .connecting: return "正在连接"
        case .downloading: return "下载中"
        case .verifying: return "校验中"
        case .ready: return "重启使用新版本"
        case .preparing, .stopping, .installing: return "正在重启"
        case .failed:
            switch updateFailure {
            case .interrupted: return "重新下载"
            case .verification: return "校验失败"
            case .installation: return "安装受阻"
            default: return "下载失败"
            }
        default: return updateTitle
        }
    }
}

private extension UpdateProgress {
    /// 格式化容量数字，合并显示时只在总量后附加 MiB。
    /// - Parameter bytes: 实际字节数。
    /// - Returns: 保留一位小数的二进制兆字节数。
    static func amount(_ bytes: Int64) -> String {
        String(format: "%.1f", Double(bytes) / 1_048_576)
    }

    var rateAndTime: String {
        guard let speed else {
            return waiting ? "等待数据…" : "正在估算…"
        }

        let rate = speed >= 1_048_576 ? String(format: "%.1f MiB/s", speed / 1_048_576)
            : String(format: speed >= 1024 ? "%.0f KiB/s" : "%.2f KiB/s", speed / 1024)
        guard let remaining else {
            return rate
        }

        let minutes = remaining / 60
        let seconds = remaining % 60
        let duration = [minutes > 0 ? "\(minutes) 分" : nil, seconds > 0 ? "\(seconds) 秒" : nil]
        return rate + "  ·  剩余约 " + duration.compactMap { $0 }.joined(separator: " ")
    }
}

struct UpdateToolbarButton: View {
    @ObservedObject var model: Model
    @ObservedObject private var progress: UpdateProgress
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    /// 观察同一任务的阶段和进度，主界面只观察阶段变化。
    /// - Parameter model: 管理器共享的业务状态。
    init(model: Model) {
        self.model = model
        progress = model.updateProgress
    }

    private var appearance: (Color, Color, String) {
        switch model.updatePhase {
        case .idle: return (Palette.text, Palette.surface, "arrow.down.circle")
        case .failed: return (Palette.danger, Palette.dangerSoft, "exclamationmark.circle")
        case .ready: return (Palette.success, Palette.successSoft, "checkmark.circle")
        case .verifying: return (Palette.accentText, Palette.accentSoft, "checkmark.shield")
        default: return (Palette.accentText, Palette.accentSoft, "arrow.down.circle")
        }
    }

    var body: some View {
        let (ink, background, icon) = appearance
        let downloading = model.updatePhase == .downloading
        let percent = downloading ? progress.percent : nil
        let waiting = model.updatePhase.transferring || model.checkingUpdate
        Button(action: model.showUpdate) {
            HStack(spacing: 7) {
                if downloading, let fraction = progress.fraction {
                    Circle().stroke(ink.opacity(0.2), lineWidth: 2.5)
                        .overlay(Circle().trim(from: 0, to: fraction)
                            .stroke(ink, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                            .rotationEffect(.degrees(-90)))
                        .frame(width: 15, height: 15)
                } else if waiting && !reduceMotion {
                    ProgressView().controlSize(.small)
                } else {
                    Image(systemName: icon).font(.system(size: 16))
                }
                Text(model.updateTag + (percent.map { " \($0)%" } ?? "")).monospacedDigit()
            }
            .font(.system(size: 13, weight: .medium)).foregroundStyle(ink)
            .padding(.horizontal, 5).fixedSize()
        }
        .buttonStyle(PanelButtonStyle(kind: .ghost, height: 38))
        .background(background, in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(model.updatePhase == .idle ? Palette.border : .clear))
        .disabled(model.checkingUpdate || model.registeringService || model.updatePhase.installingUpdate ||
                  !model.updateBlockReason.isEmpty)
        .help(tooltip)
        .accessibilityLabel(model.updateTag)
        .accessibilityValue(percent.map { "\($0)%" } ?? "")
        .onChange(of: model.updatePhase) { _, phase in
            // 工具栏收起详情后仍在。只播报阶段和原因，数值由用户按需读取。
            guard phase != .idle else {
                return
            }

            let reason = phase == .failed ? model.updateFailure.map { "。\($0.reason)" } ?? "" : ""
            AccessibilityNotification.Announcement(model.updateTitle + reason).post()
        }
        .onChange(of: model.updateToast) { _, text in
            if !text.isEmpty {
                AccessibilityNotification.Announcement(text).post()
            }
        }
        .onChange(of: model.updateNotice) { _, text in
            if !text.isEmpty {
                AccessibilityNotification.Announcement(text).post()
            }
        }
    }

    /// 不可操作时优先说明服务注册、更新目录占用或交接待核对的原因。
    private var tooltip: String {
        if model.registeringService {
            return "正在安装网络服务，请稍后检查更新"
        }

        if !model.updateBlockReason.isEmpty {
            return model.updateBlockReason
        }

        return model.updatePhase == .idle ? "当前版本 v\(UpdateSource.currentVersion)，从 GitHub Releases 检查新版本" : model.updateTitle
    }
}

/// 按系统 Markdown 解析结果展示发布说明，只有正文参与滚动。
private struct ReleaseNotesPreview: View, Equatable {
    let source: String
    let size: CGFloat

    var body: some View {
        let notes = Self.parse(source)
        let blocks = Array(notes.runs[\.presentationIntent])

        ScrollView(.vertical) {
            LazyVStack(alignment: .leading, spacing: 10) {
                ForEach(blocks.indices, id: \.self) { index in
                    let (intent, range) = blocks[index]
                    block(AttributedString(notes[range]), intent: intent)
                }
                Button { NSWorkspace.shared.open(UpdateSource.releasesPage) } label: {
                    Text("在 GitHub 查看发布说明").foregroundStyle(Palette.accentText)
                }.buttonStyle(.link)
            }
            .padding(.trailing, 10).padding(.bottom, 12)
            .font(.system(size: size)).lineSpacing(4).textSelection(.enabled)
        }
        .scrollBounceBehavior(.basedOnSize)
        .scrollIndicatorsFlash(onAppear: true)
        .frame(maxHeight: 248)
        .overlay(alignment: .bottom) {
            // 提示下方还有内容，底部留白让最后一项滚动到渐变区域之外。
            LinearGradient(colors: [Palette.surface.opacity(0), Palette.surface], startPoint: .top, endPoint: .bottom)
                .frame(height: 12).allowsHitTesting(false)
        }
        .id(source)
    }

    /// 解码发布正文的块级结构和行内样式，解析失败时保留原文。
    /// - Parameter source: GitHub 发布说明的 Markdown 原文。
    /// - Returns: 供本地预览的富文本。
    private static func parse(_ source: String) -> AttributedString {
        guard var result = try? AttributedString(markdown: source) else {
            return AttributedString(source)
        }

        // 保留链接文字和图片说明，外部跳转只使用应用固定的发布页入口。
        result.link = nil
        result.imageURL = nil
        return result
    }

    /// 依据 Markdown 块级语义排版，行内粗体、强调和代码交给 Text 渲染。
    /// - Parameters:
    ///   - text: 当前块的富文本。
    ///   - intent: 系统解析的段落类型及其所属列表。
    /// - Returns: 支持换行和选择的正文块。
    @ViewBuilder private func block(_ text: AttributedString, intent: PresentationIntent?) -> some View {
        let components = intent?.components ?? []
        let body = Text(text).fixedSize(horizontal: false, vertical: true)

        switch components.first?.kind {
        case .header(let level):
            body.font(.system(size: size + max(1, 5 - CGFloat(level)), weight: .semibold))
                .padding(.top, 4).accessibilityAddTraits(.isHeader)
        case .codeBlock:
            Text(verbatim: String(text.characters).trimmingCharacters(in: .newlines))
                .font(.system(size: size - 1, design: .monospaced)).fixedSize(horizontal: false, vertical: true)
                .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                .background(Palette.subtle, in: RoundedRectangle(cornerRadius: 6))
        default:
            // 系统按段落、列表项、父列表的顺序返回层级。标记与正文分列，换行后仍对齐。
            if let intent, components.count >= 3, case .listItem(let ordinal) = components[1].kind {
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    Text(components[2].kind == .orderedList ? "\(ordinal)." : "•")
                        .foregroundStyle(Palette.text2).monospacedDigit()
                    body
                }
                .padding(.leading, CGFloat(intent.indentationLevel - 1) * size * 1.5)
            } else if components.contains(where: { $0.kind == .blockQuote }) {
                body.foregroundStyle(Palette.text2).padding(.leading, 12)
                    .overlay(alignment: .leading) { Capsule().fill(Palette.track).frame(width: 3) }
            } else {
                body
            }
        }
    }
}

struct UpdateSheet: View {
    // ICNS 随应用打包，不属于资源目录中的图片集。计量刷新时复用同一份解码结果。
    private static let appIcon = Bundle.main.url(forResource: "AppIcon", withExtension: "icns")
        .flatMap { NSImage(contentsOf: $0) }
    private static let primaryFill = Palette.dynamic(0x2563EB, 0x2462DD)
    @ObservedObject var model: Model
    @ObservedObject private var progress: UpdateProgress
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @ScaledMetric(relativeTo: .body) private var size: CGFloat = 13
    @FocusState private var laterFocused: Bool

    /// 从共享管理器恢复详情，视图销毁不会结束传输。
    /// - Parameter model: 持有当前更新任务的业务状态。
    init(model: Model) {
        self.model = model
        progress = model.updateProgress
    }

    private var phase: UpdatePhase { model.updatePhase }
    private var version: String? {
        // 启动检查可能已取得下一版本，不能把新目标放在上一次失败的安装标题下。
        if case .installation = model.updateFailure {
            return model.updatePackage?.version
        }

        return model.updatePackage?.version ?? model.interruptedPackage?.version ?? model.updateInfo?.latest
    }
    private var ready: Bool { phase == .ready }
    private var partial: Bool {
        if case .download = model.updateFailure {
            return progress.received > 0
        }

        return phase == .downloading
    }
    private var fill: Color { ready ? Palette.success : (phase == .failed ? Palette.danger : Palette.accent) }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                header
                if phase == .available {
                    summary
                } else if phase != .failed || partial {
                    meter.padding(.top, 26)
                }
                if !notice.isEmpty {
                    noticeRow
                }
                if !model.updateNotice.isEmpty {
                    Label(model.updateNotice, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(Palette.warning).padding(.top, 12)
                }
            }
            .padding(.horizontal, 28).padding(.top, 27).padding(.bottom, 23)

            if !phase.installingUpdate && phase != .cancelling {
                Rectangle().fill(Palette.border).frame(height: 1)
                let layout = size > 20 ? AnyLayout(VStackLayout(alignment: .trailing, spacing: 10))
                    : AnyLayout(HStackLayout(spacing: 10))
                layout { actions }
                .frame(maxWidth: .infinity, alignment: .trailing)
                .padding(.horizontal, 27).padding(.vertical, 16).background(Palette.subtle)
            }
        }
        .font(.system(size: size)).foregroundStyle(Palette.text)
        .frame(maxWidth: 476).fixedSize(horizontal: false, vertical: true)
        .background(Palette.surface)
        .clipShape(RoundedRectangle(cornerRadius: 21))
        .overlay(RoundedRectangle(cornerRadius: 21).strokeBorder(Color.primary.opacity(0.08)))
        .shadow(color: .black.opacity(0.18), radius: 24, y: 14)
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isModal)
        .onExitCommand(perform: model.hideUpdate)
        .onChange(of: phase, initial: true) { _, next in
            laterFocused = next == .ready
        }
        .onChange(of: model.busy) { _, busy in
            // 忙碌结束只撤下提示，安装仍需用户再次授权。
            if !busy && phase == .ready {
                model.updateNotice = ""
            }
        }
    }

    private var header: some View {
        HStack(spacing: 15) {
            // 包内图标自带约 10% 的透明边距，保留其原有阴影。
            if let icon = Self.appIcon {
                Image(nsImage: icon).resizable().frame(width: 67, height: 67)
                    .frame(width: 54, height: 54).accessibilityHidden(true)
            } else {
                Image(systemName: "globe").font(.system(size: 32)).foregroundStyle(.white)
                    .frame(width: 54, height: 54).background(Palette.accent, in: RoundedRectangle(cornerRadius: 12))
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: 5) {
                Text(model.updateTitle).font(.system(size: size + 7, weight: .semibold))
                    .accessibilityAddTraits(.isHeader)
                HStack(spacing: 7) {
                    Text("v\(UpdateSource.currentVersion)").foregroundStyle(Palette.text2)
                    if let version {
                        Image(systemName: "arrow.right").foregroundStyle(Palette.text2).accessibilityLabel("更新至")
                        Text("v\(version)").fontWeight(.medium)
                    }
                }.monospacedDigit().accessibilityElement(children: .combine)
            }
            Spacer(minLength: 0)
            if partial, let percent = progress.percent {
                HStack(alignment: .firstTextBaseline, spacing: 1) {
                    Text("\(percent)").font(.system(size: size + 20, weight: .semibold)).monospacedDigit()
                    Text("%").font(.system(size: size + 6, weight: .semibold))
                }
                .fixedSize().foregroundStyle(phase == .failed ? Palette.danger : Palette.accentText)
                .accessibilityHidden(true)
            } else if ready || phase == .failed {
                Image(systemName: ready ? "checkmark.circle" : "exclamationmark.circle")
                    .font(.system(size: 28, weight: .medium)).foregroundStyle(fill).accessibilityHidden(true)
            }
        }
    }

    @ViewBuilder private var summary: some View {
        if let notes = model.updateInfo?.notes, !notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            // 连接状态刷新时复用同一份正文，切换到另一份发布说明时才重新排版。
            ReleaseNotesPreview(source: notes, size: size + 1).equatable().padding(.top, 22)
        }
    }

    private var detail: String {
        switch phase {
        case .connecting: return "正在等待服务器响应…"
        case .downloading: return progress.rateAndTime
        case .verifying: return "正在比对 SHA-256…"
        case .ready: return "SHA-256 校验通过"
        case .preparing: return "正在检查安装条件…"
        case .installing: return "正在准备替换应用并重启…"
        case .failed: return connection
        default: return ""
        }
    }

    private var meter: some View {
        let fraction = phase == .ready ? 1 : (partial ? progress.fraction : nil)
        let received = UpdateProgress.amount(progress.received)
        let total = progress.total.map { " / \(UpdateProgress.amount($0))" } ?? ""
        let volume = Text("\(Text(received).fontWeight(.semibold).foregroundColor(Palette.text))\(total) MiB")
        let percent = partial ? progress.percent.map { "\($0)%，" } ?? "" : ""

        return VStack(spacing: 10) {
            if phase != .failed || fraction != nil {
                GeometryReader { proxy in
                    Capsule().fill(Palette.track.opacity(0.48))
                    if let fraction {
                        Capsule().fill(fill).frame(width: proxy.size.width * fraction)
                    } else if reduceMotion {
                        Capsule().fill(fill).frame(width: proxy.size.width * 0.34).offset(x: proxy.size.width * 0.33)
                    } else {
                        Capsule().fill(fill).frame(width: proxy.size.width * 0.34)
                            .phaseAnimator([false, true]) { bar, end in
                                bar.offset(x: proxy.size.width * (end ? 1 : -0.34))
                            } animation: { end in end ? .easeInOut(duration: 1.45) : nil }
                    }
                }.frame(height: 9).clipShape(Capsule())
            }
            if !phase.installingUpdate {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) {
                        volume.fixedSize()
                        Spacer(minLength: 0)
                        Text(detail).fixedSize()
                    }
                    VStack(alignment: .leading, spacing: 5) {
                        volume
                        Text(detail)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
            } else if !detail.isEmpty {
                Text(detail).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .monospacedDigit().foregroundStyle(Palette.text2)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(model.updateTitle)
        .accessibilityValue(phase.installingUpdate ? detail : "\(percent)\(received)\(total) MiB，\(detail)")
    }

    private var connection: String {
        guard model.stateKnown else {
            return "连接状态未确认"
        }

        return model.running ? "当前已连接" : "当前连接已停止"
    }

    private var notice: String {
        switch phase {
        case .available:
            let amount = model.updateInfo?.size.map { "更新包大小为 \(UpdateProgress.amount($0)) MiB。" } ?? ""
            return amount + "重启前会再次询问。"
        case .connecting, .downloading, .verifying:
            guard model.stateKnown else {
                return "连接状态未确认。下载和校验不会操作网络服务。"
            }

            return model.running ? "下载和校验期间不会断开当前连接。" : "下载和校验不会启动网络服务。"
        case .ready:
            guard model.stateKnown else {
                return "重启前会先确认并断开现有连接，随后切换至新版本。"
            }

            return model.running ? "重启将断开当前连接，并切换至新版本。" : "重启后即可使用新版本。"
        case .installing: return "当前连接已停止，即将重新打开新版本。"
        case .failed:
            let reason = model.updateFailure?.reason ?? ""
            if case .installation = model.updateFailure {
                return reason + "\n当前版本 v\(UpdateSource.currentVersion)，\(connection)。"
            }

            return reason
        default: return ""
        }
    }

    private var noticeRow: some View {
        let failed = phase == .failed
        let safe = phase.transferring && model.stateKnown
        return HStack(alignment: .top, spacing: 7) {
            Image(systemName: failed ? "exclamationmark.circle" : (safe ? "checkmark.shield" : "info.circle"))
                .font(.system(size: size + 2)).accessibilityHidden(true)
                .foregroundStyle(failed ? Palette.danger : (safe ? Palette.success : Palette.accentText))
            Text(notice).foregroundStyle(failed ? Palette.danger : Palette.text2)
                .fixedSize(horizontal: false, vertical: true).lineSpacing(4)
        }.padding(.top, 23)
    }

    @ViewBuilder private var actions: some View {
        switch phase {
        case .available:
            action("稍后提醒", perform: model.hideUpdate).keyboardShortcut(.cancelAction)
            if let info = model.updateInfo {
                action("立即更新", primary: true) { model.startUpdate(info) }
                    .disabled(model.registeringService)
            }
        case .connecting, .downloading:
            action("取消下载", perform: model.cancelDownload)
            action("后台下载", primary: true, perform: model.hideUpdate).keyboardShortcut(.cancelAction)
        case .verifying:
            action("在后台校验", primary: true, perform: model.hideUpdate).keyboardShortcut(.cancelAction)
        case .ready:
            // 默认回车、Esc 与初始焦点都只会收起窗口，断网重启需要另行明确选择。
            action("稍后重启", perform: model.hideUpdate)
                .keyboardShortcut(.defaultAction).focused($laterFocused)
                .background {
                    Button("", action: model.hideUpdate)
                        .keyboardShortcut(.cancelAction)
                        .opacity(0).frame(width: 0, height: 0)
                        .allowsHitTesting(false).accessibilityHidden(true)
                }
            action("重启使用新版本", primary: true, perform: model.confirmInstall)
                .disabled(model.registeringService)
        case .failed:
            action("关闭", perform: model.hideUpdate).keyboardShortcut(.cancelAction)
            switch model.updateFailure {
            case .installation(_, .manualInstall):
                action("前往发布页", primary: true) { NSWorkspace.shared.open(UpdateSource.releasesPage) }
            case .installation(_, .retry):
                action("重试安装", primary: true, perform: model.retryUpdate)
            default:
                action("重新下载", primary: true, perform: model.retryUpdate)
            }
        default:
            EmptyView()
        }
    }

    /// 主次操作使用相同的可缩放字号，保留应用现有的按钮样式。
    /// - Parameters:
    ///   - title: 按钮文案。
    ///   - primary: 是否突出显示本阶段的主要操作。
    ///   - perform: 用户主动点击或通过键盘激活时的动作。
    /// - Returns: 更新窗口底部的操作按钮。
    private func action(_ title: String, primary: Bool = false, perform: @escaping () -> Void) -> some View {
        Button(action: perform) {
            Text(title).font(.system(size: size + 1, weight: primary ? .semibold : .medium))
                .padding(.horizontal, primary ? 0 : 5).fixedSize()
        }
        .buttonStyle(PanelButtonStyle(kind: primary ? .primary : .secondary, height: max(38, size + 20),
                                      radius: 9, primaryFill: Self.primaryFill))
    }
}
