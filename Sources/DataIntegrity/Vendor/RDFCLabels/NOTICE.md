# Vendored: RDFCLabels

The Swift files in this directory are a **derived copy** of
[`Kingpin-Apps/swift-rdf-canonize`](https://github.com/Kingpin-Apps/swift-rdf-canonize)
(MIT, © 2026 Kingpin Apps — see `LICENSE` here), with two changes:

1. the namespace is renamed `RDFCanonize` → `RDFCLabels`, and
2. a `canonicalizeWithLabels(quads:)` function is added to surface the canonical
   blank-node label map (`input → c14n`), which the ecdsa-sd-2023 **derive** path
   requires. Upstream computes this map internally but does not expose it.

## Keeping it in sync with upstream

This vendored copy is used by verification, standalone canonicalization, and the
`ecdsa-sd-2023` paths. It is a frozen snapshot of upstream **0.2.2** and does
**not** update automatically. When
upstream ships a relevant fix or version bump, re-sync it:

1. Copy the updated `Sources/RDFCanonize/*.swift` from the new upstream tag into
   this directory.
2. Re-apply the two local changes: rename the `RDFCanonize` namespace to
   `RDFCLabels`, and re-add `canonicalizeWithLabels(quads:)`.
3. Record the new upstream tag in this notice and run the full conformance suite.

If upstream adds a public accessor for the canonical id map, this vendored copy
can be deleted and the dependency used directly for derive too — then a single
version bump fixes every path at once.
