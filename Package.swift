// swift-tools-version: 6.0
// DataIntegrity — W3C Verifiable Credential Data Integrity verification & selective
// disclosure (ecdsa-sd-2023, ecdsa-rdfc-2019/jcs-2019, eddsa-rdfc-2022/jcs-2022,
// Ed25519Signature2020) for Swift / iOS, with a small async String API that
// embeds in any iOS/macOS app or bridges to React Native.
import PackageDescription

let package = Package(
    name: "data-integrity-ios",
    platforms: [
        .iOS(.v14),
        .macOS(.v13),
    ],
    products: [
        .library(name: "DataIntegrity", targets: ["DataIntegrity"]),
    ],
    dependencies: [
        // The ONLY external dependency. JSON-LD (the vendored `JSONLD` target) and
        // RDFC-1.0 canonicalization (the vendored `RDFCLabels` sources inside the
        // DataIntegrity target) are in-tree, so nothing here pins swift-crypto to a
        // narrow range. Allow the full 1.x–4.x line: swift-crypto is API-compatible
        // across it, and this package only uses stable primitives (SHA-256/384,
        // P-256/P-384 ECDSA, Ed25519, HMAC). This lets a host app also depend on
        // packages that cap swift-crypto below 4.0.0.
        .package(url: "https://github.com/apple/swift-crypto.git", "1.0.0"..<"5.0.0"),
        // CBOR is decoded by a tiny built-in decoder (Suites/Sd/CBORDecode.swift)
        // and encoded by CanonicalCBOR — no third-party CBOR dependency.
    ],
    targets: [
        // Vendored JSON-LD 1.1 (expand / toRDF / fromRDF / compact / frame). A
        // verbatim copy of Kingpin-Apps/swift-jsonld (MIT) minus its
        // rdf-canonize-backed `canonize` convenience, which this package doesn't
        // use. No external dependencies. See Sources/JSONLD/NOTICE.md.
        .target(
            name: "JSONLD",
            exclude: ["LICENSE", "NOTICE.md"]
        ),
        .target(
            name: "DataIntegrity",
            dependencies: [
                "JSONLD",
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            exclude: [
                "Vendor/RDFCLabels/LICENSE",
                "Vendor/RDFCLabels/NOTICE.md",
            ],
            resources: [
                .copy("Resources/contexts"),
            ]
        ),
        .testTarget(
            name: "DataIntegrityTests",
            dependencies: [
                "DataIntegrity",
            ],
            resources: [
                .copy("Vectors"),
            ]
        ),
    ]
)
