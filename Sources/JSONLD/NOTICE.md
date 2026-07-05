# Vendored: JSONLD (swift-jsonld)

The Swift files in this directory are a **derived copy** of
[`Kingpin-Apps/swift-jsonld`](https://github.com/Kingpin-Apps/swift-jsonld)
(MIT — see `LICENSE` here), vendored so this package's dependency graph carries
**no external `swift-rdf-canonize` / `swift-crypto` version constraint**. (Upstream
swift-jsonld depends on swift-rdf-canonize, which pins `swift-crypto` to a narrow
4.5+ range — incompatible with consumers that need swift-crypto 3.x.)

Changes from upstream:

1. Removed `JSONLD+Canonize.swift` — the **only** file that depended on
   `swift-rdf-canonize`. It provided the `JSONLD.canonize(_:)` convenience, which
   this package does not use: it canonicalizes via its own vendored `RDFCLabels`
   (see `../DataIntegrity/Vendor/RDFCLabels`), driving it from `JSONLD.toRDF`.
2. Removed the `JSONLD.docc` catalog (upstream documentation, not needed here).

Everything else — JSON-LD 1.1 expansion, `toRDF` / `fromRDF`, compaction, framing,
the JSON model — is upstream **verbatim**. This target has no external dependencies.

To re-sync with a newer swift-jsonld, re-copy `Sources/JSONLD/*` and re-apply the
two removals above.
