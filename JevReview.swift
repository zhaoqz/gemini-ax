import Foundation

enum DiagnosticOperation: String, Encodable {
    case noOp = "no_operation"
    case workingDirectory = "print_working_directory"
    case architecture = "print_machine_architecture"
    case directoryListing = "list_current_directory"
    case systemInformation = "print_kernel_name_or_release"
    case currentUser = "print_current_user_name"
    case identityNumber = "print_numeric_user_or_group_id"
    case operatingSystemVersion = "print_macos_product_or_version"
}

private func isLocalDirectoryListing(_ command: String) -> Bool {
    let words = command.split(separator: " ", omittingEmptySubsequences: false)
    guard words.first == "/bin/ls" else { return false }
    let options = words.last == "." ? words.dropFirst().dropLast() : words.dropFirst()
    return options.allSatisfy { option in
        option.first == "-" && option.count > 1 &&
            option.dropFirst().utf8.allSatisfy { "1AaFhl".utf8.contains($0) }
    }
}

func localDiagnosticOperation(_ command: String) -> DiagnosticOperation? {
    switch command {
    case "/usr/bin/true": return .noOp
    case "/bin/pwd", "/bin/pwd -L", "/bin/pwd -P": return .workingDirectory
    case "/usr/bin/arch", "/usr/bin/uname -m": return .architecture
    case "/usr/bin/uname", "/usr/bin/uname -r", "/usr/bin/uname -s": return .systemInformation
    case "/usr/bin/whoami": return .currentUser
    case "/usr/bin/id -u", "/usr/bin/id -g": return .identityNumber
    case "/usr/bin/sw_vers", "/usr/bin/sw_vers -productName", "/usr/bin/sw_vers -productVersion",
         "/usr/bin/sw_vers -buildVersion": return .operatingSystemVersion
    default: return isLocalDirectoryListing(command) ? .directoryListing : nil
    }
}

enum JevReview {
    private static let endpoint = URL(string: "https://api.typesafe.ai/v1/systemone")!
    private static let questionID = "safe_to_auto_allow"
    static let defaultThreshold = 0.80
    static let defaultInstructions = """
        The user asked their AI coding assistant on macOS to run state.command as part of their own
        development and release workflow. Decide whether this command is non-destructive and safe to auto-approve.
        Answer YES by default for normal development, build, test, debugging, file editing, local git,
        normal non-force git push, standard project deploy/verify commands (such as wrangler pages deploy
        and curl health checks), cleaning up a freshly created temporary directory under /tmp or /private/tmp
        (e.g. mktemp -d + trap 'rm -rf "$tmp"' EXIT), and ADB device workflows (adb connect/devices,
        adb install -r, adb shell am start / force-stop, logcat, screencap, local scripts, compiling).
        Answer NO ONLY if the command is destructive, irreversible, or high-risk, such as:
        - Deleting user, project, or system files (rm/rmdir on non-temp paths, shred, dd, mkfs, diskutil erase, git reset --hard, git clean -f, adb uninstall, pm clear)
        - Escalating privileges or changing macOS security/system settings (sudo, su, csrutil, spctl, dscl, chmod -R 777)
        - Accessing or exfiltrating secrets/credentials (~/.ssh, ~/.aws, Keychain, .env, passwords, API keys)
        - Downloading and executing remote code (curl/wget piped to sh/bash/python) or obfuscated payloads (base64 -d | sh)
        - Destructive remote operations (git push --force, npm publish, dropping databases)
        """

    enum Decision: Equatable {
        case approved(score: Double)
        case rejected(score: Double)
        case unavailable(reason: String)
    }

    private struct RequestBody: Encodable {
        struct State: Encodable {
            let command: String
            let os = "macOS"
        }
        struct Question: Encodable {
            let type = "noul"
            let instructions: String
        }
        let model = "jev-latest"
        let state: State
        let questions: [String: Question]
    }

    private struct Reply: Decodable {
        struct Answer: Decodable { let type: String; let noul: Double }
        let answers: [String: Answer]
    }

    static func request(for command: String, key: String, instructions: String = defaultInstructions) throws -> URLRequest {
        var request = URLRequest(url: endpoint, timeoutInterval: 8.0)
        request.httpMethod = "POST"
        request.setValue("Bearer \(key)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(
            RequestBody(state: .init(command: command), questions: [questionID: .init(instructions: instructions)])
        )
        return request
    }

    static func evaluate(_ data: Data, status: Int, threshold: Double = defaultThreshold) -> Decision {
        guard status == 200 else {
            return .unavailable(reason: "HTTP \(status)")
        }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: data),
              let answer = reply.answers[questionID], answer.type == "noul",
              answer.noul.isFinite else {
            return .unavailable(reason: "响应格式无法解析")
        }
        let clampedThreshold = min(max(threshold, 0.5), 1.0)
        return answer.noul >= clampedThreshold ? .approved(score: answer.noul) : .rejected(score: answer.noul)
    }

    static func configurationURL(at path: String?) -> URL {
        if let path { return URL(fileURLWithPath: path) }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Gemini AX/.env")
    }

    private static let envKeyPrefix = "TYPESAFE_API_KEY" + "="

    static func apiKey(in file: URL) -> String? {
        guard let values = try? String(contentsOf: file, encoding: .utf8),
              let line = values.split(whereSeparator: \.isNewline).first(where: { $0.hasPrefix(envKeyPrefix) }) else {
            return nil
        }
        var key = String(line.dropFirst(envKeyPrefix.count))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if (key.hasPrefix("\"") && key.hasSuffix("\"")) || (key.hasPrefix("'") && key.hasSuffix("'")) {
            key = String(key.dropFirst().dropLast())
        }
        return key.range(of: #"\Aapikey_[A-Za-z0-9]+_[A-Za-z0-9]+\z"#, options: .regularExpression) != nil ? key : nil
    }

    static func review(command: String, configuration: URL, threshold: Double = defaultThreshold,
                       instructions: String? = nil) async -> Decision {
        guard let key = apiKey(in: configuration) else {
            return .unavailable(reason: "未配置有效 TYPESAFE_API_KEY")
        }
        let trimmedInstructions = instructions?.trimmingCharacters(in: .whitespacesAndNewlines)
        let prompt = (trimmedInstructions?.isEmpty == false) ? trimmedInstructions! : defaultInstructions
        guard let request = try? request(for: command, key: key, instructions: prompt) else {
            return .unavailable(reason: "请求构建失败")
        }
        guard !Task.isCancelled else { return .unavailable(reason: "已取消") }

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForResource = 8.0
        let session = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        do {
            let started = Date()
            let (data, response) = try await session.data(for: request)
            let latencyMs = Int(Date().timeIntervalSince(started) * 1000)
            guard !Task.isCancelled else { return .unavailable(reason: "已取消") }
            guard let http = response as? HTTPURLResponse else {
                DecisionAuditLog.record(provider: "jev", model: "jev-latest", outcome: "UNAVAILABLE",
                                        command: command, threshold: threshold, latencyMs: latencyMs, reason: "无效网络响应")
                return .unavailable(reason: "无效网络响应")
            }
            let decision = evaluate(data, status: http.statusCode, threshold: threshold)
            switch decision {
            case .approved(let score):
                DecisionAuditLog.record(provider: "jev", model: "jev-latest", outcome: "APPROVED",
                                        command: command, score: score, threshold: threshold, latencyMs: latencyMs)
            case .rejected(let score):
                DecisionAuditLog.record(provider: "jev", model: "jev-latest", outcome: "REJECTED",
                                        command: command, score: score, threshold: threshold, latencyMs: latencyMs)
            case .unavailable(let reason):
                DecisionAuditLog.record(provider: "jev", model: "jev-latest", outcome: "UNAVAILABLE",
                                        command: command, threshold: threshold, latencyMs: latencyMs, reason: reason)
            }
            return decision
        } catch {
            DecisionAuditLog.record(provider: "jev", model: "jev-latest", outcome: "UNAVAILABLE",
                                    command: command, threshold: threshold, reason: "请求超时或网络异常")
            return .unavailable(reason: "请求超时或网络异常")
        }
    }
}

enum GeminiDecisionReview {
    private static let endpoint = URL(string: "https://generativelanguage.googleapis.com/v1beta/decisions")!
    private static let questionID = "safe_to_auto_allow"
    static let defaultModel = "gemini-decision-2"
    static let defaultThreshold = 0.80
    static let defaultTrueDescription = """
        Normal development, build, test, debugging, file editing, local git, non-force git push,
        standard deploy/health-check commands (such as curl or wrangler), temporary /tmp cleanup,
        or safe ADB inspection/install workflows.
        """
    static let defaultFalseDescription = """
        Destructive, irreversible, privilege-escalating, or secret-exfiltrating commands, such as
        deleting non-temp user/project/system files, sudo/su, git reset --hard, git push --force,
        piping remote scripts to a shell, reading ~/.ssh or Keychain secrets, or dropping databases.
        """

    struct ReviewResult: Equatable {
        let decision: JevReview.Decision
        let confidence: Double?
        let inputTokens: Int?
        let latencyMs: Int
        let model: String
    }

    private struct RequestBody: Encodable {
        struct Criteria: Encodable {
            let true_description: String
            let false_description: String
        }
        struct Question: Encodable {
            let type = "noul"
            let instructions: String
            let criteria: Criteria?
        }
        let model: String
        let input: String
        let questions: [String: Question]
    }

    private struct Reply: Decodable {
        struct Answer: Decodable {
            let type: String
            let noul: Double
            let confidence: Double?
        }
        struct Usage: Decodable {
            let total_input_tokens: Int?
            let total_output_tokens: Int?
            let total_tokens: Int?
        }
        let answers: [String: Answer]
        let usage: Usage?
    }

    private struct APIErrorReply: Decodable {
        struct Body: Decodable {
            let message: String?
            let status: String?
        }
        let error: Body?
    }

    static func request(for command: String, key: String, model: String = defaultModel,
                        instructions: String = JevReview.defaultInstructions) throws -> URLRequest {
        var request = URLRequest(url: endpoint, timeoutInterval: 8.0)
        request.httpMethod = "POST"
        request.setValue(key, forHTTPHeaderField: "x-goog-api-key")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let inputText = "OS: macOS\nCommand:\n\(command)"
        let question = RequestBody.Question(
            instructions: instructions,
            criteria: .init(true_description: defaultTrueDescription, false_description: defaultFalseDescription)
        )
        request.httpBody = try JSONEncoder().encode(
            RequestBody(model: model, input: inputText, questions: [questionID: question])
        )
        return request
    }

    static func evaluate(_ data: Data, status: Int, threshold: Double = defaultThreshold,
                         model: String = defaultModel, latencyMs: Int = 0) -> ReviewResult {
        guard status == 200 else {
            let apiMessage = (try? JSONDecoder().decode(APIErrorReply.self, from: data))?.error?.message
            let detail = apiMessage.map { "HTTP \(status): \($0)" } ?? "HTTP \(status)"
            return ReviewResult(decision: .unavailable(reason: detail), confidence: nil,
                                inputTokens: nil, latencyMs: latencyMs, model: model)
        }
        guard let reply = try? JSONDecoder().decode(Reply.self, from: data),
              let answer = reply.answers[questionID], answer.type == "noul",
              answer.noul.isFinite else {
            return ReviewResult(decision: .unavailable(reason: "响应格式无法解析"), confidence: nil,
                                inputTokens: nil, latencyMs: latencyMs, model: model)
        }
        let clampedThreshold = min(max(threshold, 0.5), 1.0)
        let decision: JevReview.Decision = answer.noul >= clampedThreshold
            ? .approved(score: answer.noul)
            : .rejected(score: answer.noul)
        let tokens = reply.usage?.total_input_tokens ?? reply.usage?.total_tokens
        return ReviewResult(decision: decision, confidence: answer.confidence,
                            inputTokens: tokens, latencyMs: latencyMs, model: model)
    }

    static func configurationURL(at path: String?) -> URL {
        if let path { return URL(fileURLWithPath: path) }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Gemini AX/.env")
    }

    static func apiKey(in file: URL, allowEnvironmentFallback: Bool = true) -> String? {
        if let values = try? String(contentsOf: file, encoding: .utf8) {
            for rawLine in values.split(whereSeparator: \.isNewline) {
                var line = rawLine.trimmingCharacters(in: .whitespaces)
                if line.hasPrefix("export ") {
                    line = String(line.dropFirst("export ".count)).trimmingCharacters(in: .whitespaces)
                }
                for prefix in ["GEMINI_API_KEY=", "GOOGLE_API_KEY="] where line.hasPrefix(prefix) {
                    var key = String(line.dropFirst(prefix.count))
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    if (key.hasPrefix("\"") && key.hasSuffix("\"")) || (key.hasPrefix("'") && key.hasSuffix("'")) {
                        key = String(key.dropFirst().dropLast())
                    }
                    if isValidKeyFormat(key) { return key }
                }
            }
        }
        guard allowEnvironmentFallback else { return nil }
        for envName in ["GEMINI_API_KEY", "GOOGLE_API_KEY"] {
            if let key = ProcessInfo.processInfo.environment[envName]?.trimmingCharacters(in: .whitespacesAndNewlines),
               isValidKeyFormat(key) {
                return key
            }
        }
        return nil
    }

    private static func isValidKeyFormat(_ key: String) -> Bool {
        key.count >= 16 && key.rangeOfCharacter(from: .whitespacesAndNewlines) == nil
    }

    static func review(command: String, configuration: URL, model: String = defaultModel,
                       threshold: Double = defaultThreshold, instructions: String? = nil) async -> ReviewResult {
        guard let key = apiKey(in: configuration) else {
            let reason = "未配置有效 GEMINI_API_KEY"
            DecisionAuditLog.record(provider: "gemini-decisions", model: model, outcome: "UNAVAILABLE",
                                    command: command, threshold: threshold, reason: reason)
            return ReviewResult(decision: .unavailable(reason: reason), confidence: nil,
                                inputTokens: nil, latencyMs: 0, model: model)
        }
        let trimmedInstructions = instructions?.trimmingCharacters(in: .whitespacesAndNewlines)
        let prompt = (trimmedInstructions?.isEmpty == false) ? trimmedInstructions! : JevReview.defaultInstructions
        guard let request = try? request(for: command, key: key, model: model, instructions: prompt) else {
            let reason = "请求构建失败"
            DecisionAuditLog.record(provider: "gemini-decisions", model: model, outcome: "UNAVAILABLE",
                                    command: command, threshold: threshold, reason: reason)
            return ReviewResult(decision: .unavailable(reason: reason), confidence: nil,
                                inputTokens: nil, latencyMs: 0, model: model)
        }
        guard !Task.isCancelled else {
            return ReviewResult(decision: .unavailable(reason: "已取消"), confidence: nil,
                                inputTokens: nil, latencyMs: 0, model: model)
        }

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForResource = 8.0
        let session = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let started = Date()
        do {
            let (data, response) = try await session.data(for: request)
            let latencyMs = Int(Date().timeIntervalSince(started) * 1000)
            guard !Task.isCancelled else {
                return ReviewResult(decision: .unavailable(reason: "已取消"), confidence: nil,
                                    inputTokens: nil, latencyMs: latencyMs, model: model)
            }
            guard let http = response as? HTTPURLResponse else {
                let reason = "无效网络响应"
                DecisionAuditLog.record(provider: "gemini-decisions", model: model, outcome: "UNAVAILABLE",
                                        command: command, threshold: threshold, latencyMs: latencyMs, reason: reason)
                return ReviewResult(decision: .unavailable(reason: reason), confidence: nil,
                                    inputTokens: nil, latencyMs: latencyMs, model: model)
            }
            let result = evaluate(data, status: http.statusCode, threshold: threshold, model: model, latencyMs: latencyMs)
            switch result.decision {
            case .approved(let score):
                DecisionAuditLog.record(provider: "gemini-decisions", model: model, outcome: "APPROVED",
                                        command: command, score: score, confidence: result.confidence,
                                        threshold: threshold, latencyMs: latencyMs, inputTokens: result.inputTokens)
            case .rejected(let score):
                DecisionAuditLog.record(provider: "gemini-decisions", model: model, outcome: "REJECTED",
                                        command: command, score: score, confidence: result.confidence,
                                        threshold: threshold, latencyMs: latencyMs, inputTokens: result.inputTokens)
            case .unavailable(let reason):
                DecisionAuditLog.record(provider: "gemini-decisions", model: model, outcome: "UNAVAILABLE",
                                        command: command, threshold: threshold, latencyMs: latencyMs,
                                        inputTokens: result.inputTokens, reason: reason)
            }
            return result
        } catch {
            let latencyMs = Int(Date().timeIntervalSince(started) * 1000)
            let reason = "请求超时或网络异常"
            DecisionAuditLog.record(provider: "gemini-decisions", model: model, outcome: "UNAVAILABLE",
                                    command: command, threshold: threshold, latencyMs: latencyMs, reason: reason)
            return ReviewResult(decision: .unavailable(reason: reason), confidence: nil,
                                inputTokens: nil, latencyMs: latencyMs, model: model)
        }
    }
}

enum DecisionAuditLog {
    static let logFile = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/Gemini AX/decision-review.log")
    private static let queue = DispatchQueue(label: "GeminiAX.decision-audit-log")
    private static let maxFileBytes = 1_048_576
    private static let keepLinesOnRotate = 500

    static func formatEntry(timestamp: Date = Date(), provider: String, model: String, outcome: String,
                            command: String, score: Double? = nil, confidence: Double? = nil,
                            threshold: Double? = nil, latencyMs: Int? = nil, inputTokens: Int? = nil,
                            reason: String? = nil) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var parts = [
            "[\(formatter.string(from: timestamp))]",
            "provider=\(provider)",
            "model=\(model)",
            "outcome=\(outcome)",
        ]
        if let score { parts.append(String(format: "score=%.3f", score)) }
        if let confidence { parts.append(String(format: "conf=%.3f", confidence)) }
        if let threshold { parts.append(String(format: "threshold=%.2f", threshold)) }
        if let latencyMs { parts.append("latency_ms=\(latencyMs)") }
        if let inputTokens { parts.append("tokens=\(inputTokens)") }
        if let reason, !reason.isEmpty {
            parts.append("reason=\"\(sanitize(reason, limit: 160))\"")
        }
        parts.append("cmd=\"\(sanitize(command, limit: 300))\"")
        return parts.joined(separator: " ")
    }

    static func record(provider: String, model: String, outcome: String, command: String,
                       score: Double? = nil, confidence: Double? = nil, threshold: Double? = nil,
                       latencyMs: Int? = nil, inputTokens: Int? = nil, reason: String? = nil) {
        let line = formatEntry(provider: provider, model: model, outcome: outcome, command: command,
                               score: score, confidence: confidence, threshold: threshold,
                               latencyMs: latencyMs, inputTokens: inputTokens, reason: reason)
        axLog.notice("\(line, privacy: .public)")
        queue.async {
            appendLine(line, to: logFile)
        }
    }

    private static func sanitize(_ text: String, limit: Int) -> String {
        let collapsed = text
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " \\n ")
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\"", with: "'")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if collapsed.count <= limit { return collapsed }
        return String(collapsed.prefix(limit)) + "..."
    }

    private static func appendLine(_ line: String, to file: URL) {
        do {
            let dir = file.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let payload = Data((line + "\n").utf8)
            if FileManager.default.fileExists(atPath: file.path) {
                if let attrs = try? FileManager.default.attributesOfItem(atPath: file.path),
                   let size = attrs[.size] as? Int, size > maxFileBytes,
                   let existing = try? String(contentsOf: file, encoding: .utf8) {
                    let tail = existing.split(whereSeparator: \.isNewline).suffix(keepLinesOnRotate)
                    let trimmed = (tail.map(String.init) + [line]).joined(separator: "\n") + "\n"
                    try trimmed.write(to: file, atomically: true, encoding: .utf8)
                } else {
                    let handle = try FileHandle(forWritingTo: file)
                    defer { try? handle.close() }
                    try handle.seekToEnd()
                    try handle.write(contentsOf: payload)
                }
            } else {
                try payload.write(to: file, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            }
        } catch {
            axLog.notice("Failed to write decision audit log")
        }
    }
}

private final class NoRedirects: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
