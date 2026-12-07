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

/// Official Swift client for the Paymos Merchant API (https://paymos.io/docs/server-sdks).
public final class PaymosClient {
    public static let defaultBaseURL = "https://api.paymos.io"

    public static let supportedNetworks: Set<String> = [
        "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM",
        "OPTIMISM", "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    ]

    public let apiKey: String
    public let baseURL: String
    private let apiSecret: String
    private let session: URLSession

    public init(
        apiKey: String,
        apiSecret: String,
        baseURL: String = PaymosClient.defaultBaseURL,
        session: URLSession = .shared
    ) throws {
        let trimmedKey = apiKey.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedSecret = apiSecret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKey.isEmpty, !trimmedSecret.isEmpty else {
            throw PaymosError.invalidConfiguration("PaymosClient requires non-empty apiKey and apiSecret.")
        }
        self.apiKey = trimmedKey
        self.apiSecret = trimmedSecret
        let trimmedURL = baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
        self.baseURL = trimmedURL.hasSuffix("/") ? String(trimmedURL.dropLast()) : (trimmedURL.isEmpty ? Self.defaultBaseURL : trimmedURL)
        self.session = session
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
            if key == "t", let parsed = Int64(val) {
                timestamp = parsed
            } else if key == "v1", !val.isEmpty {
                candidates.append(val.lowercased())
            }
        }

        guard let ts = timestamp, !candidates.isEmpty else { return false }
        let current = nowUnix ?? Int64(Date().timeIntervalSince1970)
        guard abs(current - ts) <= toleranceSeconds else { return false }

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
        guard !trimmed.isEmpty else {
            throw PaymosError.invalidInput("invoiceId is required.")
        }
        return try await send(method: "GET", path: "/v1/invoices/\(trimmed)", body: "")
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
        guard (200...299).contains(http.statusCode) else {
            throw PaymosError.httpError(statusCode: http.statusCode, body: String(data: data, encoding: .utf8) ?? "")
        }
        return try JSONDecoder().decode(T.self, from: data)
    }
}
