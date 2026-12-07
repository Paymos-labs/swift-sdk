Pod::Spec.new do |s|
  s.name              = 'PaymosSDK'
  s.version           = '1.0.2'
  s.summary           = 'Official Server-Side Swift SDK for the Paymos crypto payment gateway API.'
  s.description       = <<-DESC
Official Server-Side Swift SDK for Paymos — accept 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet networks into a unified merchant balance per asset, with canonical HMAC-SHA256 request signing and X-Webhook-Signature verification with dual-secret rotation.
  DESC
  s.homepage          = 'https://paymos.io'
  s.documentation_url = 'https://paymos.io/docs/server-sdks'
  s.license           = { :type => 'MIT', :file => 'LICENSE' }
  s.author            = { 'Paymos Labs' => 'support@paymos.io' }
  s.source            = { :git => 'https://github.com/Paymos-labs/swift-sdk.git', :tag => s.version.to_s }
  s.swift_versions    = ['5.9', '5.10', '6.0']
  s.osx.deployment_target = '12.0'
  s.source_files      = 'Sources/PaymosSDK/**/*.swift'
end
