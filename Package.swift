// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PaymosSDK",
    platforms: [
        .macOS(.v13),
        .iOS(.v15),
        .tvOS(.v15),
        .watchOS(.v8)
    ],
    products: [
        .library(
            name: "PaymosSDK",
            targets: ["PaymosSDK"]
        )
    ],
    targets: [
        .target(
            name: "PaymosSDK"
        ),
        .testTarget(
            name: "PaymosSDKTests",
            dependencies: ["PaymosSDK"]
        )
    ]
)
