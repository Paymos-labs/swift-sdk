Pod::Spec.new do |s|
  s.name              = 'PaymosSDK'
  s.version           = '1.0.1'
  s.summary           = 'Official Swift SDK for the Paymos non-custodial stablecoin payment API.'
  s.description       = <<-DESC
Official Swift SDK for Paymos — accept USDT, USDC, USD1, DAI, and gold-backed XAUT across 13 blockchain networks with non-custodial merchant settlement, hosted checkout invoices, and HMAC-SHA256 webhook verification with dual-secret rotation.
  DESC
  s.homepage          = 'https://paymos.io'
  s.documentation_url = 'https://paymos.io/docs/server-sdks'
  s.license           = { :type => 'MIT', :file => 'LICENSE' }
  s.author            = { 'Paymos Labs' => 'support@paymos.io' }
  s.source            = { :git => 'https://github.com/Paymos-labs/swift-sdk.git', :tag => s.version.to_s }
  s.swift_versions    = ['5.9', '5.10', '6.0']
  s.ios.deployment_target   = '15.0'
  s.osx.deployment_target   = '12.0'
  s.tvos.deployment_target  = '15.0'
  s.watchos.deployment_target = '8.0'
  s.source_files      = 'Sources/PaymosSDK/**/*.swift'
end
