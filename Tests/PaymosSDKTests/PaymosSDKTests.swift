import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import XCTest
@testable import PaymosSDK

private final class RedirectStubURLProtocol: URLProtocol {
    static var statusCode: Int = 307
    static var requestCount: Int = 0

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        Self.requestCount += 1
        guard let url = request.url else {
            client?.urlProtocol(self, didFailWithError: PaymosError.invalidResponse("Missing request URL"))
            return
        }
        guard let response = HTTPURLResponse(
            url: url,
            statusCode: Self.statusCode,
            httpVersion: "HTTP/1.1",
            headerFields: ["Location": "https://evil.example/steal"]
        ) else {
            client?.urlProtocol(self, didFailWithError: PaymosError.invalidResponse("Unable to build stub redirect response"))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data())
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class PaymosSDKTests: XCTestCase {
    func testCanonicalSigningConformanceVectors() throws {
        // Canonical Paymos SDK conformance vectors (plugins/sdk-conformance/contract.json)
        let client = try PaymosClient(apiKey: "pk_test_key", apiSecret: "sk_test_secret")

        let postSig = client.authorizationHeader(
            timestamp: 1700000000,
            method: "POST",
            path: "/v1/invoices",
            query: "",
            body: #"{"amount":"10.00"}"#
        )
        XCTAssertEqual(postSig, "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")

        let emptyPostSig = client.authorizationHeader(
            timestamp: 1700000000,
            method: "POST",
            path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
            query: "",
            body: ""
        )
        XCTAssertEqual(emptyPostSig, "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=")

        let getQuerySig = client.authorizationHeader(
            timestamp: 1700000000,
            method: "GET",
            path: "/v1/invoices",
            query: "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
            body: ""
        )
        XCTAssertEqual(getQuerySig, "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=")
    }

    func testInvoiceDecodingCanonicalWireFields() throws {
        let json = """
        {"invoice_id":"inv_swift_1","payment_url":"https://pay.paymos.io/i/inv_swift_1","status":"awaiting_client"}
        """
        let invoice = try JSONDecoder().decode(PaymosInvoice.self, from: Data(json.utf8))
        XCTAssertEqual(invoice.invoiceId, "inv_swift_1")
        XCTAssertEqual(invoice.paymentUrl, "https://pay.paymos.io/i/inv_swift_1")
        XCTAssertEqual(invoice.status, "awaiting_client")
    }

    func testWebhookVerificationCanonicalDualV1Vector() {
        let secret = "whsec_test_secret"
        let ts: Int64 = 1700000000
        let rawBody = #"{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}"#
        let header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"

        XCTAssertTrue(PaymosClient.verifyWebhookSignature(secret: secret, signatureHeader: header, rawBody: rawBody, toleranceSeconds: 300, nowUnix: ts))
        XCTAssertFalse(PaymosClient.verifyWebhookSignature(secret: secret, signatureHeader: header, rawBody: rawBody + " ", toleranceSeconds: 300, nowUnix: ts))
        XCTAssertFalse(PaymosClient.verifyWebhookSignature(secret: secret, signatureHeader: header, rawBody: rawBody, toleranceSeconds: 300, nowUnix: ts + 600))
    }

    func testRejectsEmptyCredentials() {
        XCTAssertThrowsError(try PaymosClient(apiKey: "", apiSecret: "sec"))
    }

    func testDefaultSessionDisablesRedirects() async throws {
        let client = try PaymosClient(apiKey: "pk_test_key", apiSecret: "sk_test_secret")
        XCTAssertTrue(client.session !== URLSession.shared)
        XCTAssertTrue(client.session.delegate is URLSessionTaskDelegate)

        let sourceURL = try XCTUnwrap(URL(string: "https://api.paymos.io/v1/invoices/inv_1"))
        let targetURL = try XCTUnwrap(URL(string: "https://evil.example/steal"))
        let task = client.session.dataTask(with: sourceURL)
        defer { task.cancel() }

        let redirectResponse = try XCTUnwrap(
            HTTPURLResponse(
                url: sourceURL,
                statusCode: 307,
                httpVersion: "HTTP/1.1",
                headerFields: ["Location": targetURL.absoluteString]
            )
        )
        let redirectedRequest = URLRequest(url: targetURL)
        let decision = await PaymosClient.evaluateDefaultRedirect(
            task: task,
            response: redirectResponse,
            newRequest: redirectedRequest
        )
        XCTAssertNil(decision)
    }

    func testSendFailsClosedOn3xxRedirectResponse() async throws {
        RedirectStubURLProtocol.statusCode = 307
        RedirectStubURLProtocol.requestCount = 0

        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [RedirectStubURLProtocol.self]
        let stubSession = URLSession(configuration: configuration)
        defer { stubSession.invalidateAndCancel() }

        let client = try PaymosClient(
            apiKey: "pk_test_key",
            apiSecret: "sk_test_secret",
            session: stubSession
        )

        do {
            _ = try await client.getInvoice(invoiceId: "inv_1")
            XCTFail("Expected 3xx redirect response to throw PaymosError.httpError")
        } catch PaymosError.httpError(let statusCode, _) {
            XCTAssertEqual(statusCode, 307)
        } catch {
            XCTFail("Expected PaymosError.httpError(307), got: \(error)")
        }
        XCTAssertEqual(RedirectStubURLProtocol.requestCount, 1)
    }

    func testValidateBaseURLRejectsNonRootPathAndPercentEncoding() throws {
        let invalidBaseURLs = [
            "https://api.paymos.io//",
            "https://api.paymos.io/v1",
            "https://api.paymos.io/v1/",
            "https://api.paymos.io/prefix/sub",
            "https://api.paymos.io/..",
            "https://api.paymos.io/%2e%2e",
            "https://api.paymos.io%2Fevil.example",
            "https://api.paymos.io%00.example"
        ]
        for badURL in invalidBaseURLs {
            XCTAssertThrowsError(
                try PaymosClient(apiKey: "pk_test_key", apiSecret: "sk_test_secret", baseURL: badURL),
                "Expected baseURL rejection for \(badURL)"
            ) { error in
                guard case PaymosError.invalidConfiguration = error else {
                    XCTFail("Expected PaymosError.invalidConfiguration for \(badURL), got \(error)")
                    return
                }
            }
        }

        let bare = try PaymosClient(apiKey: "pk_test_key", apiSecret: "sk_test_secret", baseURL: "https://api.paymos.io")
        XCTAssertEqual(bare.baseURL, "https://api.paymos.io")

        let trailingSlash = try PaymosClient(apiKey: "pk_test_key", apiSecret: "sk_test_secret", baseURL: "https://api.paymos.io/")
        XCTAssertEqual(trailingSlash.baseURL, "https://api.paymos.io")
    }
}
