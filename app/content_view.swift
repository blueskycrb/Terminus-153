import SwiftUI
import UIKit

@main
struct TerminusApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

enum RunMode {
    case krw
    case remoteCall
    case root
}

struct ContentView: View {
    @State private var running = false
    @State private var status = "READY"
    @State private var logs: [String] = []
    @State private var copied = false
    @AppStorage("rootScript") private var script: String = ContentView.defaultScript
    private let build: String = (Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String) ?? "?"
    private let version: String = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "?"

    static let defaultScript = """
    # KRW script console: edit or paste a script, then RUN SCRIPT.
    # 0x... absolute, @0x... adds slide, $name = value stored by set.
    note === layout ===
    layout
    note === metal device / buffer / queue ===
    ma 1 65536
    mq
    note === open AGX user client type 1 ===
    agx
    note === agx vtable ports after open ===
    agxports 0x800
    note === pointer-vtable ports after open ===
    vtports 0x800
    """

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 10) {
                Text("Terminus \(version) · build \(build)")
                    .font(.system(size: 20, weight: .bold, design: .monospaced))
                Text("KRW script console").font(.system(size: 12, design: .monospaced))
                Text(status).font(.system(size: 12, design: .monospaced))
                HStack(spacing: 10) {
                    runButton("KRW POC") { run(mode: .krw) }
                    runButton("REMOTECALL") { run(mode: .remoteCall) }
                }
                TextEditor(text: $script)
                    .font(.system(size: 11, design: .monospaced))
                    .autocorrectionDisabled(true)
                    .textInputAutocapitalization(.never)
                    .scrollContentBackground(.hidden)
                    .frame(height: 104)
                    .padding(4)
                    .background(Color.white.opacity(0.08))
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.white.opacity(0.25)))
                runButton("RUN SCRIPT") { run(mode: .root) }
                Button(copied ? "COPIED" : "COPY LOGS") {
                    UIPasteboard.general.string = logs.joined(separator: "\n")
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { copied = false }
                }
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .foregroundStyle(Color.black)
                .frame(maxWidth: .infinity, minHeight: 36)
                .background(Color.white)
                .opacity(copied ? 0.7 : 1)
                .disabled(logs.isEmpty)
                ScrollView {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(logs.enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.system(size: 10, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .frame(maxHeight: .infinity)
            }
            .foregroundStyle(Color.white)
            .padding(20)
        }
        .preferredColorScheme(.dark)
        .onAppear {
            if automatic("--krw-only") { run(mode: .krw) }
            else if automatic("--auto-run") { run(mode: .remoteCall) }
            else if automatic("--root") { run(mode: .root) }
        }
    }
    private func automatic(_ argument: String) -> Bool { CommandLine.arguments.contains(argument) }
    private func runButton(_ title: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .font(.system(size: 13, weight: .semibold, design: .monospaced))
            .foregroundStyle(Color.black)
            .frame(maxWidth: .infinity, minHeight: 40)
            .background(Color.white)
            .disabled(running)
            .opacity(running ? 0.55 : 1)
    }
    private func run(mode: RunMode) {
        guard !running else { return }
        running = true
        switch mode {
        case .krw: status = "STARTING KRW"
        case .remoteCall: status = "RUNNING REMOTECALL"
        case .root: status = "RUNNING SCRIPT"
        }
        UIApplication.shared.isIdleTimerDisabled = true
        let finish: (Bool) -> Void = { success in
            DispatchQueue.main.async {
                running = false
                UIApplication.shared.isIdleTimerDisabled = false
                switch mode {
                case .krw: status = success ? "KRW PASS" : "FAILED"
                case .remoteCall: status = success ? "REMOTECALL COMPLETE" : "FAILED"
                case .root: status = success ? "SCRIPT OK" : "FAILED"
                }
                let automaticRun = automatic("--auto-run") || automatic("--krw-only") || automatic("--root")
                if !success { if automaticRun { exit(1) }; return }
                if mode == .krw { if automatic("--krw-only") { exit(0) }; return }
                if mode == .root { if automatic("--root") { exit(0) }; return }
                // The overlay belongs to SpringBoard, so it remains after this app exits.
                DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                    UIApplication.shared.perform(NSSelectorFromString("suspend"))
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { exit(0) }
                }
            }
        }
        if mode == .root {
            let text: String? = script.isEmpty ? nil : script
            RootRunScript(text, { line in
                DispatchQueue.main.async { appendLog(line) }
            }, finish)
        } else {
            DemoRun(mode == .remoteCall, finish)
        }
    }
    private func appendLog(_ line: String) {
        logs.append(line)
        if logs.count > 600 { logs.removeFirst(logs.count - 600) }
    }
}
