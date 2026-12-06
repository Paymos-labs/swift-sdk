# PaymosSDK (Swift)

Official [Paymos](https://paymos.io) Merchant API SDK for **Swift** (iOS, macOS, tvOS, watchOS, and Linux server-side Swift).

Accept non-custodial **USDT, USDC, USD1, DAI, and gold-backed XAUT** across **13 blockchain networks** (TRON, Ethereum, Polygon, Arbitrum, Optimism, Base, BNB Smart Chain, Avalanche, Solana, TON, NEAR, Sui, Plasma) with 0% chargeback risk and HMAC-SHA256 verified webhooks.

- Website: [paymos.io](https://paymos.io)
- Server SDK Docs: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)

## Installation (Swift Package Manager)

Add `PaymosSDK` to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/Paymos-labs/swift-sdk.git", from: "1.0.0")
]
```

## Quick Start

```swift
import PaymosSDK

let client = try PaymosClient(apiKey: "pm_live_...", apiSecret: "secret_...")
let invoice = try await client.createInvoice(
    PaymosCreateInvoiceRequest(
        projectId: "proj_001",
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
