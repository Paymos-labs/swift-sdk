import XCTest
@testable import PaymosSDK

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
}
