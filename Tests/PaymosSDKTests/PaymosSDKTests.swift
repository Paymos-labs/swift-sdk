import XCTest
@testable import PaymosSDK

final class PaymosSDKTests: XCTestCase {
    func testAuthorizationHeaderSigning() throws {
        let client = try PaymosClient(apiKey: "pk_test_swift", apiSecret: "sk_test_swift")
        let header = client.authorizationHeader(timestamp: 1700000000, method: "GET", path: "/v1/system/time")
        XCTAssertTrue(header.hasPrefix("Paymos pk_test_swift:"))
        XCTAssertGreaterThan(header.count, "Paymos pk_test_swift:".count + 20)
    }

    func testInvoiceDecodingCanonicalWireFields() throws {
        let json = """
        {"invoice_id":"inv_swift_1","payment_url":"https://checkout.paymos.io/inv_swift_1","status":"awaiting_client"}
        """
        let invoice = try JSONDecoder().decode(PaymosInvoice.self, from: Data(json.utf8))
        XCTAssertEqual(invoice.invoiceId, "inv_swift_1")
        XCTAssertEqual(invoice.paymentUrl, "https://checkout.paymos.io/inv_swift_1")
        XCTAssertEqual(invoice.status, "awaiting_client")
    }

    func testWebhookVerificationWithDualV1Rotation() {
        let secret = "whsec_swift_sdk_test"
        let ts: Int64 = 1765000000
        let rawBody = #"{"event_id":"evt_1","event_type":"invoice.paid","data":{"invoice_id":"inv_swift_1"}}"#
        let expected = PaymosCrypto.hexString(
            PaymosCrypto.hmacSHA256(key: Data(secret.utf8), message: Data("\(ts).\(rawBody)".utf8))
        )
        let header = "t=\(ts),v1=\(String(repeating: "0", count: 64)),v1=\(expected)"

        XCTAssertTrue(PaymosClient.verifyWebhookSignature(secret: secret, signatureHeader: header, rawBody: rawBody, toleranceSeconds: 300, nowUnix: ts))
        XCTAssertFalse(PaymosClient.verifyWebhookSignature(secret: secret, signatureHeader: header, rawBody: rawBody + " ", toleranceSeconds: 300, nowUnix: ts))
        XCTAssertFalse(PaymosClient.verifyWebhookSignature(secret: secret, signatureHeader: header, rawBody: rawBody, toleranceSeconds: 300, nowUnix: ts + 600))
    }

    func testRejectsEmptyCredentials() {
        XCTAssertThrowsError(try PaymosClient(apiKey: "", apiSecret: "sec"))
    }
}
