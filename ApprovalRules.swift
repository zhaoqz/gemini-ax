import Foundation

struct ApprovalRules: Codable, Equatable {
    var version = 1
    var autoAllowBuiltInDiagnostics = true
    var allowedDiagnostics = readOnlyCommands
    var allowedCommands: [String] = []
    var trustedADBHosts: [String] = []
    var adbSDKRoots = defaultADBSDKRoots.sorted()
    var reviewCommands: [String] = []
    var approvalHistory: [String]?
    var jevEnabled = false
    var jevConfigurationPath: String?
    var jevThreshold: Double?
    var jevInstructions: String?
    var geminiDecisionEnabled: Bool?
    var geminiDecisionConfigurationPath: String?
    var geminiDecisionModel: String?
    var geminiDecisionThreshold: Double?
    var geminiDecisionInstructions: String?
    var autoRunMarkedScripts: Bool?
    var autoAllowSafeByDefault: Bool?

    static let file = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/Gemini AX/rules.json")
    private static let migrationKey = "hasCreatedApprovalRules"

    var builtIns: Set<String> {
        autoAllowBuiltInDiagnostics ? defaultReadOnlyCommands.intersection(allowedDiagnostics) : []
    }

    var sdkRoots: Set<String> { Set(adbSDKRoots.filter(Self.isSDKRoot)) }

    var effectiveJevThreshold: Double {
        guard let jevThreshold, jevThreshold.isFinite else { return JevReview.defaultThreshold }
        return min(max(jevThreshold, 0.5), 1.0)
    }

    var isGeminiDecisionEnabled: Bool {
        geminiDecisionEnabled ?? false
    }

    var effectiveGeminiDecisionModel: String {
        let trimmed = geminiDecisionModel?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? GeminiDecisionReview.defaultModel : trimmed
    }

    var effectiveGeminiDecisionThreshold: Double {
        guard let geminiDecisionThreshold, geminiDecisionThreshold.isFinite else {
            return GeminiDecisionReview.defaultThreshold
        }
        return min(max(geminiDecisionThreshold, 0.5), 1.0)
    }

    var markedScriptsEnabled: Bool {
        autoRunMarkedScripts ?? true
    }

    var safeByDefaultEnabled: Bool {
        autoAllowSafeByDefault ?? true
    }

    func requiresReview(_ command: String) -> Bool {
        guard !reviewCommands.isEmpty else { return false }
        if requiresReviewOfPart(command) ||
            diagnosticCommandParts(command).contains(where: reviewCommands.contains) { return true }
        return approvalCommandParts(command, sdkRoots: sdkRoots).contains(where: requiresReviewOfPart)
    }

    private func requiresReviewOfPart(_ command: String) -> Bool {
        if reviewCommands.contains(command) { return true }
        if let listing = adbDeviceListCommand(command, sdkRoots: sdkRoots) {
            return reviewCommands.contains(listing)
        }
        return adbConnection(command, sdkRoots: sdkRoots)?.commands.contains(where: reviewCommands.contains) == true
    }

    func allows(_ command: String) -> Bool {
        guard !requiresReview(command) else { return false }
        let builtIns = self.builtIns
        let remembered = Set(allowedCommands)
        let hosts = Set(trustedADBHosts)
        let roots = sdkRoots
        func allowsPart(_ part: String) -> Bool {
            return allowsReadOnlyCommand(part, allowed: builtIns) ||
                isRememberedCommand(part, remembered: remembered, builtIns: builtIns) ||
                isTrustedADBConnection(part, hosts: hosts, sdkRoots: roots)
        }
        if allowsPart(command) { return true }
        let parts = approvalCommandParts(command, sdkRoots: roots)
        return parts.count > 1 && parts.allSatisfy(allowsPart)
    }

    func shouldReviewWithJev(_ command: String) -> Bool {
        jevEnabled && !requiresReview(command) && !allows(command)
    }

    func shouldReviewWithGeminiDecision(_ command: String) -> Bool {
        isGeminiDecisionEnabled && !requiresReview(command) && !allows(command) && highRiskReason(for: command) == nil
    }

    func highRiskReason(for command: String) -> String? {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "空命令" }

        let rules: [(pattern: String, reason: String, caseInsensitive: Bool)] = [
            (#"(^|[;&|\s])sudo(\s|$)"#, "提权命令 (sudo)", false),
            (#"(^|[;&|\s])su(\s+-|\s+root|\s*$)"#, "切换超级用户 (su)", false),
            (#"(^|[;&|\s])(csrutil|spctl|dscl|diskutil\s+erase\w*|mkfs\S*|shred|srm)(\s|$)"#, "系统安全或磁盘破坏性命令", false),
            (#"(^|[;&|\s])dd\s+[^;&|\n]*\bof="#, "底层磁盘写入 (dd of=)", false),
            (#"(^|[;&|\s])chmod\s+-R\s+777(\s|$)"#, "递归开放全局权限 (chmod -R 777)", false),
            (#"(^|[;&|\s])git\s+reset\s+--hard(\s|$)"#, "破坏性 Git 重置 (git reset --hard)", false),
            (#"(^|[;&|\s])git\s+clean\s+-[a-zA-Z]*f"#, "强制清理未跟踪文件 (git clean -f)", false),
            (#"(^|[;&|\s])git\s+push\b[^;&|\n]*(\s--force(\s|$)|\s-f(\s|$)|\s--force-with-lease(\s|$))"#, "强制推送 (git push --force)", false),
            (#"(curl|wget)\b[^;&\n]*\|\s*(sh|bash|zsh|python3?|node|perl|ruby)\b"#, "远端脚本管道执行", true),
            (#"base64\s+(-d|-D|--decode)\b[^;&\n]*\|\s*(sh|bash|zsh)\b"#, "混淆命令解码执行", true),
            (#"(~\/\.ssh|\$HOME\/\.ssh|\/\.ssh\/|~\/\.aws|\$HOME\/\.aws|\/\.aws\/|\bid_rsa\b|\bid_ed25519\b)"#, "访问 SSH/AWS 敏感密钥路径", false),
            (#"security\s+find-(generic|internet)-password"#, "读取 macOS 钥匙串密码", false),
            (#"\b(DROP\s+(DATABASE|TABLE|SCHEMA)|TRUNCATE\s+TABLE)\b"#, "破坏性数据库操作", true),
            (#"(^|[;&|\s])npm\s+publish(\s|$)"#, "发布公开 npm 包", false),
        ]

        let range = NSRange(trimmed.startIndex..., in: trimmed)
        for rule in rules {
            let options: NSRegularExpression.Options = rule.caseInsensitive ? [.caseInsensitive] : []
            if let regex = try? NSRegularExpression(pattern: rule.pattern, options: options),
               regex.firstMatch(in: trimmed, range: range) != nil {
                return rule.reason
            }
        }

        if hasNonTempDestructiveRm(trimmed) {
            return "非临时目录的删除命令 (rm)"
        }
        return nil
    }

    private func hasNonTempDestructiveRm(_ command: String) -> Bool {
        let pattern = #"(?:^|[;&|]\s*)rm\s+([^\n;&|]+)"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return false }
        let range = NSRange(command.startIndex..., in: command)
        for match in regex.matches(in: command, range: range) {
            guard let argsRange = Range(match.range(at: 1), in: command) else { continue }
            let tokens = command[argsRange].split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            let hasRecursiveOrForce = tokens.contains { token in
                token.hasPrefix("-") && !token.hasPrefix("--") && (token.contains("r") || token.contains("R") || token.contains("f"))
                    || token == "--recursive" || token == "--force"
            }
            guard hasRecursiveOrForce else { continue }
            let paths = tokens.filter { !$0.hasPrefix("-") }
            if paths.isEmpty { return true }
            let allTemp = paths.allSatisfy { raw in
                let p = raw.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                return p.hasPrefix("/tmp/") || p.hasPrefix("/private/tmp/") || p.hasPrefix("$TMPDIR/") || p == "$tmp" || p == "${tmp}"
            }
            if !allTemp { return true }
        }
        return false
    }

    func allowsByLocalBlacklist(_ command: String) -> Bool {
        guard safeByDefaultEnabled, !requiresReview(command) else { return false }
        return highRiskReason(for: command) == nil
    }

    mutating func recordManualApproval(_ command: String, remember: Bool) {
        if approvalHistory == nil { approvalHistory = [] }
        approvalHistory?.append(command)
        guard remember, !requiresReview(command) else { return }
        if let host = adbConnectionHost(command, sdkRoots: sdkRoots) {
            trustedADBHosts = Set(trustedADBHosts).union([host]).sorted()
        } else if let parts = rememberableParts(in: command) {
            allowedCommands = Set(allowedCommands).union(parts).sorted()
        }
    }

    func rememberableParts(in command: String) -> [String]? {
        guard !requiresReview(command) else { return nil }
        let hosts = Set(trustedADBHosts)
        let roots = sdkRoots
        var commands: [String] = []
        for part in approvalCommandParts(command, sdkRoots: roots) {
            if isTrustedADBConnection(part, hosts: hosts, sdkRoots: roots) { continue }
            guard let supported = rememberableCommandParts(part) else { return nil }
            commands.append(contentsOf: supported)
        }
        return commands.isEmpty ? nil : commands
    }

    static func load(from file: URL = file) throws -> Self {
        let rules = try JSONDecoder().decode(Self.self, from: Data(contentsOf: file))
        guard rules.version == 1 else { throw CocoaError(.fileReadCorruptFile) }
        return rules
    }

    static func loadOrMigrate() throws -> Self {
        let preferences = UserDefaults.standard
        if FileManager.default.fileExists(atPath: file.path) {
            let existing = try load()
            preferences.set(true, forKey: migrationKey)
            return existing
        }
        if preferences.bool(forKey: migrationKey) { throw CocoaError(.fileNoSuchFile) }

        var rules = Self()
        if let previous = preferences.object(forKey: "autoAllowBuiltInDiagnostics") as? Bool {
            rules.autoAllowBuiltInDiagnostics = previous
        }
        rules.allowedCommands = (preferences.stringArray(forKey: "approvedCommands") ?? [])
            .filter(canRememberCommand).sorted()
        rules.trustedADBHosts = (preferences.stringArray(forKey: "trustedADBHosts") ?? []).sorted()
        rules.jevEnabled = preferences.bool(forKey: "jevDiagnosticReview")
        rules.jevConfigurationPath = preferences.string(forKey: "jevConfigurationPath")
        try rules.save()
        preferences.set(true, forKey: migrationKey)
        return rules
    }

    func save(to file: URL = file) throws {
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        var data = try encoder.encode(self)
        data.append(0x0A)
        try data.write(to: file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    private static func isSDKRoot(_ path: String) -> Bool {
        path.range(of: #"\A[A-Za-z0-9_. -]+(?:/[A-Za-z0-9_. -]+)*\z"#, options: .regularExpression) != nil &&
            !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
    }
}
