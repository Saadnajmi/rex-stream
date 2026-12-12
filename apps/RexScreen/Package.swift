// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "RexScreen",
    platforms: [
        .macOS(.v14),
    ],
    products: [
        .executable(name: "RexScreen", targets: ["RexScreenApp"]),
    ],
    targets: [
        .executableTarget(
            name: "RexScreenApp",
            path: "Sources/RexScreenApp",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("AVFoundation"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("Network"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("VideoToolbox"),
            ]
        ),
    ]
)
