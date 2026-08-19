import XCTest
import RDFCanonize
@testable import DataIntegrity

/// Conformance against the **W3C RDF Dataset Canonicalization** (RDFC-1.0 /
/// URDNA2015) test suite — the canonicalization engine this library is built on
/// and exposes via `canonicalize(jsonLd:)`. Each `testNNN-in.nq` is canonicalized
/// and compared byte-for-byte to the expected `testNNN-rdfc10.nq`.
///
/// Vectors: <https://github.com/w3c/rdf-canon> (`tests/rdfc10`), bundled under
/// `Vectors/rdf-canon/` (positive tests only). See `Vectors/ATTRIBUTION.md`.
final class ConformanceRdfcTests: XCTestCase {
    /// RDFC-1.0 hashes with **SHA-256** by default. The rdf-canon manifest marks
    /// exactly one vector as using the alternative **SHA-384** (RDFC-1.0 §6):
    /// `test075` ("blank node — diamond", a copy of test020 that uses SHA-384).
    /// It must be canonicalized with SHA-384 or its blank-node labels won't match
    /// — this is a property of the vector (per the manifest's `hashAlgorithm`
    /// column), not a canonicalizer bug.
    private let sha384Vectors: Set<String> = ["test075"]

    func testRdfc10TestSuite() throws {
        let inputs = (Bundle.module.urls(forResourcesWithExtension: "nq", subdirectory: "Vectors/rdf-canon") ?? [])
            .map { $0 as URL }
            .filter { $0.lastPathComponent.hasSuffix("-in.nq") }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        try XCTSkipIf(inputs.isEmpty, "rdf-canon vectors not bundled")

        var passed = 0
        var failures: [String] = []
        for inputURL in inputs {
            let name = inputURL.lastPathComponent.replacingOccurrences(of: "-in.nq", with: "")
            let expectedURL = inputURL.deletingLastPathComponent().appendingPathComponent("\(name)-rdfc10.nq")
            guard let expected = try? String(contentsOf: expectedURL, encoding: .utf8) else { continue }
            let input = try String(contentsOf: inputURL, encoding: .utf8)

            let usesSha384 = sha384Vectors.contains(name)
            do {
                let output = try RDFCanonize.canonicalize(
                    nquads: input,
                    hashAlgorithm: usesSha384 ? .sha384 : .sha256,
                    workFactor: 1_000_000)
                if trimTrailingNewlines(output) == trimTrailingNewlines(expected) { passed += 1 }
                else { failures.append("\(name): canonical output mismatch\(usesSha384 ? " (SHA-384)" : "")") }
            } catch {
                failures.append("\(name): canonicalization threw \(error)")
            }
        }
        print("[rdf-canon RDFC-1.0] \(passed)/\(passed + failures.count) vectors passed (SHA-256 + test075/SHA-384)")
        XCTAssertTrue(
            failures.isEmpty,
            "RDFC-1.0 conformance failures (\(failures.count)):\n" + failures.prefix(12).joined(separator: "\n"))
        XCTAssertGreaterThan(passed, 60, "expected the full rdf-canon positive suite to be bundled")
    }

    private func trimTrailingNewlines(_ s: String) -> String {
        var s = s
        while s.hasSuffix("\n") || s.hasSuffix("\r") { s.removeLast() }
        return s
    }
}
