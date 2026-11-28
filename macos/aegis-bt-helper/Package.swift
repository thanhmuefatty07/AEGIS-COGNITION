// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AegisBtHelper",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(name: "aegis-bt-helper", targets: ["AegisBtHelper"])
    ],
    targets: [
        .executableTarget(
            name: "AegisBtHelper",
            path: "Sources/AegisBtHelper",
            swiftSettings: [
                .swiftLanguageMode(.v6)
            ],
            linkerSettings: [
                .linkedFramework("CoreBluetooth"),
                .linkedFramework("IOBluetooth"),
                .linkedFramework("AppKit"),
                .unsafeFlags([
                    "-Xlinker", "-sectcreate",
                    "-Xlinker", "__TEXT",
                    "-Xlinker", "__info_plist",
                    "-Xlinker", "Info.plist"
                ])
            ]
        )
    ]
)
