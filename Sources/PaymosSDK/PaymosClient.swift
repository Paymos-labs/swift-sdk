import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public enum PaymosError: Error, Equatable {
    case invalidConfiguration(String)
    case invalidInput(String)
    case httpError(statusCode: Int, body: String)
    case invalidResponse(String)
}

public struct PaymosCreateInvoiceRequest: Encodable, Equatable {
    public let projectId: String
    public let amount: String
    public let currency: String
    public let externalOrderId: String
    public let network: String?
    public let clientId: String?

    enum CodingKeys: String, CodingKey {
        case projectId = "project_id"
        case amount
        case currency
        case externalOrderId = "external_order_id"
        case network
        case clientId = "client_id"
    }

    public init(
        projectId: String,
        amount: String,
        currency: String = "USDT",
        externalOrderId: String,
        network: String? = nil,
        clientId: String? = nil
    ) {
        self.projectId = projectId
        self.amount = amount
        self.currency = currency.uppercased()
        self.externalOrderId = externalOrderId
        self.network = network?.uppercased()
        self.clientId = clientId
    }
}

public struct PaymosInvoice: Decodable, Equatable {
    public let invoiceId: String
    public let paymentUrl: String
    public let status: String

    enum CodingKeys: String, CodingKey {
        case invoiceId = "invoice_id"
        case paymentUrl = "payment_url"
        case status
    }
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Official Swift client for the Paymos Merchant API (https://paymos.io/docs/server-sdks).
public final class PaymosClient {
    public static let defaultBaseURL = "https://api.paymos.io"

    public static let supportedNetworks: Set<String> = [
        "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM",
        "OPTIMISM", "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    ]

    private static let noRedirectDelegate = NoRedirectDelegate()

    internal static let defaultSession: URLSession = URLSession(
        configuration: .ephemeral,
        delegate: noRedirectDelegate,
        delegateQueue: nil
    )

    public let apiKey: String
    public let baseURL: String
    private let apiSecret: String
    internal let session: URLSession

    public init(
        apiKey: String,
        apiSecret: String,
        baseURL: String = PaymosClient.defaultBaseURL,
        session: URLSession? = nil
    ) throws {
        guard !Self.containsControlOrNewline(apiKey), !Self.containsControlOrNewline(apiSecret) else {
            throw PaymosError.invalidConfiguration("PaymosClient apiKey and apiSecret must not contain CR, LF, or NUL characters.")
        }
        let trimmedKey = apiKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSecret = apiSecret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKey.isEmpty, !trimmedSecret.isEmpty else {
            throw PaymosError.invalidConfiguration("PaymosClient requires non-empty apiKey and apiSecret.")
        }
        self.apiKey = trimmedKey
        self.apiSecret = trimmedSecret
        self.baseURL = try Self.validateBaseURL(baseURL)
        self.session = session ?? Self.defaultSession
    }

    internal static func evaluateDefaultRedirect(
        task: URLSessionTask,
        response: HTTPURLResponse,
        newRequest: URLRequest
    ) async -> URLRequest? {
        await withCheckedContinuation { continuation in
            noRedirectDelegate.urlSession(
                defaultSession,
                task: task,
                willPerformHTTPRedirection: response,
                newRequest: newRequest
            ) { redirected in
                continuation.resume(returning: redirected)
            }
        }
    }

    public static func buildStringToSign(
        timestamp: Int64,
        method: String,
        path: String,
        query: String = "",
        body: String = ""
    ) -> String {
        let bodyHash = body.isEmpty ? "" : PaymosCrypto.hexString(PaymosCrypto.sha256(Data(body.utf8)))
        return "\(timestamp)\n\(method.uppercased())\n\(path)\n\(query)\n\(bodyHash)"
    }

    public func authorizationHeader(
        timestamp: Int64,
        method: String,
        path: String,
        query: String = "",
        body: String = ""
    ) -> String {
        let msg = Self.buildStringToSign(timestamp: timestamp, method: method, path: path, query: query, body: body)
        let sig = PaymosCrypto.hmacSHA256(key: Data(apiSecret.utf8), message: Data(msg.utf8)).base64EncodedString()
        return "HMAC-SHA256 \(apiKey):\(sig)"
    }

    public static func verifyWebhookSignature(
        secret: String,
        signatureHeader: String,
        rawBody: String,
        toleranceSeconds: Int64 = 300,
        nowUnix: Int64? = nil
    ) -> Bool {
        guard toleranceSeconds >= 0 else {
            return false
        }
        let cleanSecret = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanSecret.isEmpty, !signatureHeader.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return false
        }

        var timestamp: Int64?
        var candidates: [String] = []

        for part in signatureHeader.split(separator: ",") {
            let kv = part.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: "=", maxSplits: 1)
            guard kv.count == 2 else { continue }
            let key = String(kv[0]).trimmingCharacters(in: .whitespacesAndNewlines)
            let val = String(kv[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            if key == "t" {
                if timestamp != nil {
                    return false
                }
                guard let parsed = Self.parseStrictTimestamp(val) else {
                    return false
                }
                timestamp = parsed
            } else if key == "v1", Self.isHex64(val) {
                guard candidates.count < 16 else { return false }
                candidates.append(val.lowercased())
            }
        }

        guard let ts = timestamp, !candidates.isEmpty else { return false }
        let current = nowUnix ?? Int64(Date().timeIntervalSince1970)
        let (diff, overflow) = current.subtractingReportingOverflow(ts)
        guard !overflow, diff != Int64.min else { return false }
        let age = diff < 0 ? -diff : diff
        guard age <= toleranceSeconds else { return false }

        let expected = PaymosCrypto.hexString(
            PaymosCrypto.hmacSHA256(key: Data(cleanSecret.utf8), message: Data("\(ts).\(rawBody)".utf8))
        )
        return candidates.contains { PaymosCrypto.constantTimeEqual(expected, $0) }
    }

    public func createInvoice(_ request: PaymosCreateInvoiceRequest) async throws -> PaymosInvoice {
        if let net = request.network, !Self.supportedNetworks.contains(net) {
            throw PaymosError.invalidInput("Unsupported Paymos network: \(net)")
        }
        let bodyData = try JSONEncoder().encode(request)
        let bodyString = String(data: bodyData, encoding: .utf8) ?? ""
        return try await send(method: "POST", path: "/v1/invoices", body: bodyString)
    }

    public func getInvoice(invoiceId: String) async throws -> PaymosInvoice {
        let trimmed = invoiceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isSafePathSegment(trimmed) else {
            throw PaymosError.invalidInput("invoiceId is invalid.")
        }
        return try await send(method: "GET", path: "/v1/invoices/\(trimmed)", body: "")
    }

    private static func containsControlOrNewline(_ value: String) -> Bool {
        value.utf8.contains { $0 == 0x0A || $0 == 0x0D || $0 == 0x00 }
    }

    private static func isNumericOrHexLabel(_ label: Substring) -> Bool {
        guard !label.isEmpty else { return false }
        if label.count > 2 && label.hasPrefix("0x") {
            return label.dropFirst(2).utf8.allSatisfy { b in
                (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66)
            }
        }
        return label.utf8.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    }

    private static func isNonPublicOrNonCanonicalIPv4(_ host: String) -> Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return true }
        guard labels.allSatisfy({ isNumericOrHexLabel($0) }) else { return false }
        guard labels.count == 4 else { return true }
        var octets: [UInt8] = []
        octets.reserveCapacity(4)
        for part in labels {
            if part.isEmpty || part.count > 3 || (part.count > 1 && part.first == "0") {
                return true
            }
            guard let value = UInt16(part), value <= 255 else { return true }
            octets.append(UInt8(value))
        }
        let b0 = octets[0]
        let b1 = octets[1]
        return b0 == 0
            || b0 == 10
            || (b0 == 100 && (b1 & 0xC0) == 64)
            || b0 == 127
            || (b0 == 169 && b1 == 254)
            || (b0 == 172 && b1 >= 16 && b1 <= 31)
            || (b0 == 192 && b1 == 168)
            || (b0 == 198 && (b1 == 18 || b1 == 19))
            || b0 >= 224
    }

    private static func parseIPv6Groups(_ rawHost: String) -> [UInt16]? {
        guard !rawHost.isEmpty, !rawHost.contains("."), !rawHost.contains("%") else { return nil }
        func parsePart(_ part: Substring) -> [UInt16]? {
            if part.isEmpty { return [] }
            let segs = part.split(separator: ":", omittingEmptySubsequences: false)
            var out: [UInt16] = []
            out.reserveCapacity(segs.count)
            for seg in segs {
                guard (1...4).contains(seg.count),
                      seg.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }),
                      let val = UInt16(seg, radix: 16) else { return nil }
                out.append(val)
            }
            return out
        }
        if let range = rawHost.range(of: "::") {
            let after = rawHost[range.upperBound...]
            if after.contains("::") { return nil }
            guard let left = parsePart(rawHost[..<range.lowerBound]),
                  let right = parsePart(after),
                  left.count + right.count < 8 else { return nil }
            return left + Array(repeating: UInt16(0), count: 8 - left.count - right.count) + right
        } else {
            guard let groups = parsePart(rawHost[...]), groups.count == 8 else { return nil }
            return groups
        }
    }

    private static func isNonPublicIPv6Groups(_ g: [UInt16]) -> Bool {
        let first4Zero = g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0
        if first4Zero && g[4] == 0 && (g[5] == 0 || g[5] == 0xFFFF) { return true }
        if first4Zero && g[4] == 0xFFFF && g[5] == 0 { return true }
        if g[0] == 0x0064 && g[1] == 0xFF9B { return true }
        if (g[0] & 0xFFC0) == 0xFE80 || (g[0] & 0xFFC0) == 0xFEC0 { return true }
        if (g[0] & 0xFE00) == 0xFC00 || (g[0] & 0xFF00) == 0xFF00 { return true }
        if g[0] == 0x2001 && g[1] == 0x0DB8 { return true }
        if g[0] == 0x0100 && g[1] == 0 && g[2] == 0 && g[3] == 0 { return true }
        return false
    }

    private static func validateBaseURL(_ raw: String) throws -> String {
        guard !containsControlOrNewline(raw) else {
            throw PaymosError.invalidConfiguration("PaymosClient baseURL must not contain CR, LF, or NUL characters.")
        }
        guard !raw.utf8.contains(0x25) else {
            throw PaymosError.invalidConfiguration("PaymosClient baseURL must not contain percent-encoding ('%').")
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return Self.defaultBaseURL
        }
        let hasDisallowedByte = trimmed.utf8.contains { byte in
            byte <= 0x20 || byte == 0x7F || byte == 0x3F || byte == 0x23 || byte == 0x40 || byte == 0x5C
        }
        guard !hasDisallowedByte else {
            throw PaymosError.invalidConfiguration("PaymosClient baseURL must not contain whitespace, control characters, userinfo, query, fragment, or backslashes.")
        }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "https",
              let rawHost = components.host,
              !rawHost.isEmpty,
              components.user == nil,
              components.password == nil,
              components.query == nil,
              components.fragment == nil else {
            throw PaymosError.invalidConfiguration("PaymosClient baseURL must use the https:// scheme with a non-empty host.")
        }
        guard components.path.isEmpty || components.path == "/" else {
            throw PaymosError.invalidConfiguration("PaymosClient baseURL must not include a path.")
        }
        let normalized = trimmed.hasSuffix("/") ? String(trimmed.dropLast()) : trimmed
        if let port = components.port, !(1...65535).contains(port) {
            throw PaymosError.invalidConfiguration("PaymosClient baseURL port must be in range 1..65535.")
        }
        var host = rawHost.lowercased()
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        if host.contains(":") {
            guard let groups = parseIPv6Groups(host), !isNonPublicIPv6Groups(groups) else {
                throw PaymosError.invalidConfiguration("PaymosClient baseURL must not target malformed, loopback, link-local, unique-local, multicast, or reserved IPv6 addresses.")
            }
        } else {
            while host.hasSuffix(".") {
                host.removeLast()
            }
            guard !host.isEmpty else {
                throw PaymosError.invalidConfiguration("PaymosClient baseURL must include a non-empty host.")
            }
            if host == "localhost"
                || host == "metadata"
                || host == "metadata.google.internal"
                || host.hasSuffix(".localhost")
                || host.hasSuffix(".local")
                || host.hasSuffix(".localdomain")
                || host.hasSuffix(".internal") {
                throw PaymosError.invalidConfiguration("PaymosClient baseURL must not target localhost or internal host names.")
            }
            if isNonPublicOrNonCanonicalIPv4(host) {
                throw PaymosError.invalidConfiguration("PaymosClient baseURL must not target loopback, private, link-local, non-canonical, or reserved IPv4 addresses.")
            }
        }
        return normalized
    }

    private static func parseStrictTimestamp(_ raw: String) -> Int64? {
        let utf8 = raw.utf8
        guard (1...12).contains(utf8.count) else { return nil }
        if utf8.count > 1, utf8.first == 0x30 {
            return nil
        }
        var value: Int64 = 0
        for byte in utf8 {
            guard byte >= 0x30 && byte <= 0x39 else { return nil }
            value = value * 10 + Int64(byte - 0x30)
        }
        return value
    }

    private static func isHex64(_ value: String) -> Bool {
        let utf8 = value.utf8
        guard utf8.count == 64 else { return false }
        for byte in utf8 {
            let isDigit = byte >= 0x30 && byte <= 0x39
            let isLowerHex = byte >= 0x61 && byte <= 0x66
            let isUpperHex = byte >= 0x41 && byte <= 0x46
            if !(isDigit || isLowerHex || isUpperHex) {
                return false
            }
        }
        return true
    }

    private static func isSafePathSegment(_ value: String) -> Bool {
        let utf8 = value.utf8
        guard !utf8.isEmpty && utf8.count <= 128 else { return false }
        for byte in utf8 {
            let isAlphaNum = (byte >= 0x30 && byte <= 0x39)
                || (byte >= 0x41 && byte <= 0x5A)
                || (byte >= 0x61 && byte <= 0x7A)
            let isSafePunct = byte == 0x2D || byte == 0x5F
            if !(isAlphaNum || isSafePunct) {
                return false
            }
        }
        return true
    }

    private func send<T: Decodable>(method: String, path: String, body: String) async throws -> T {
        guard let url = URL(string: baseURL + path) else {
            throw PaymosError.invalidConfiguration("Invalid URL: \(baseURL + path)")
        }
        let ts = Int64(Date().timeIntervalSince1970)
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue(authorizationHeader(timestamp: ts, method: method, path: path, body: body), forHTTPHeaderField: "Authorization")
        req.setValue(String(ts), forHTTPHeaderField: "X-Request-Timestamp")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if !body.isEmpty {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = Data(body.utf8)
        }
        let (data, response): (Data, URLResponse) = try await withCheckedThrowingContinuation { continuation in
            let task = session.dataTask(with: req) { data, response, error in
                if let error = error {
                    continuation.resume(throwing: error)
                    return
                }
                guard let data = data, let response = response else {
                    continuation.resume(throwing: PaymosError.invalidResponse("Empty HTTP response"))
                    return
                }
                continuation.resume(returning: (data, response))
            }
            task.resume()
        }
        guard let http = response as? HTTPURLResponse else {
            throw PaymosError.invalidResponse("Non-HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            let responseBody = String(data: data, encoding: .utf8) ?? ""
            throw PaymosError.httpError(
                statusCode: http.statusCode,
                body: responseBody.isEmpty ? "HTTP redirects are not allowed (\(http.statusCode))." : responseBody
            )
        }
        guard (200...299).contains(http.statusCode) else {
            throw PaymosError.httpError(statusCode: http.statusCode, body: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
