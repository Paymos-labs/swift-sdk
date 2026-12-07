# PaymosSDK (Server-Side Swift)

Official [Paymos](https://paymos.io) Merchant API SDK for **server-side Swift** (Linux and macOS).

Accept 4 stablecoins (**USDT, USDC, USD1, DAI**) and **gold-backed XAUT** across **13 mainnet networks** for deposits (11 networks for withdrawals; NEAR and Sui are deposit-only) into a unified merchant balance per asset, with no forced conversion, no rolling reserves, and canonical HMAC-SHA256 signed requests and webhooks.

> **Security note:** Never embed Merchant API keys (`pk_live_*` / `pk_test_*`) or API secrets inside mobile or browser clients. Use `PaymosSDK` strictly on your backend server.

- Website: [paymos.io](https://paymos.io)
- Server SDK Docs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)

## Installation (Swift Package Manager)

Add `PaymosSDK` to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/Paymos-labs/swift-sdk.git", from: "1.0.2")
]
```

## Quick Start

```swift
import PaymosSDK

// Sandbox (pk_test_...) and Production (pk_live_...) share https://api.paymos.io
let client = try PaymosClient(apiKey: "pk_live_...", apiSecret: "sk_live_...")
let invoice = try await client.createInvoice(
    PaymosCreateInvoiceRequest(
        projectId: "prj_001",
        amount: "49.50",
        currency: "USDT",
        externalOrderId: "order-1001",
        network: "TRC20"
    )
)
print(invoice.paymentUrl)
```

## Webhook Verification

```swift
let ok = PaymosClient.verifyWebhookSignature(
    secret: webhookSecret,
    signatureHeader: signatureHeader,
    rawBody: rawBody
)
```

## License

MIT — © 2026 Paymos Labs
