#include "EvidenceSnapshot.h"
#include "TlsAnalysis.h"

#include <algorithm>
#include <cassert>
#include <filesystem>
#include <stdexcept>

int main(int argc, char* argv[]) {
    if (argc != 2) return 1;
    const std::filesystem::path path(argv[1]);
    const EvidenceSnapshot sessionSnapshot((path / "ssl.tsv").string());
    const EvidenceSnapshot certificateSnapshot((path / "x509.tsv").string());
    TlsAnalysis input;
    input.hasSessions = input.hasCertificates = true;
    input.sessions = readTlsSnapshot(sessionSnapshot);
    input.certificates = readX509Snapshot(certificateSnapshot);
    for (auto& cert : input.certificates) cert.ref.source = 1;

    const auto result = analyzeTls(input, {"same", "same"});
    assert(result.sessions.size() == 25 && result.certificates.size() == 5);
    assert(result.sessionStates.at("unsuccessful") == 5 && result.sessionStates.at("unknown") == 1);
    assert(result.resumption.at("resumed") == 1 && result.issuers.at("CN=Lab CA") == 4);
    assert(result.sessions.front().uid == "CBefore");
    const auto count = [](const TlsAnalysis& report, const char* rule) {
        return std::count_if(report.findings.begin(), report.findings.end(),
            [&](const auto& finding) { return finding.rule == rule; });
    };
    assert(count(result, "deprecated_version") == 1);
    assert(count(result, "certificate_outside_validity") == 2);
    assert(count(result, "reported_validation_failure") == 1);
    assert(count(result, "certificate_reuse") == 1);
    assert(count(result, "unsuccessful_sessions") == 1);
    assert(count(result, "rare_client_fingerprint") == 1);
    for (const auto& finding : result.findings) {
        assert(!finding.references.empty() && !finding.benign.empty() && !finding.limitation.empty());
        if (finding.rule == "certificate_outside_validity") {
            assert(finding.value == 1 && finding.references.size() == 2 && finding.references.back().source == 1);
        }
    }
    assert(std::count_if(result.links.begin(), result.links.end(), [](const auto& link) {
        return link.confidence == "ambiguous" && link.candidates == 2;
    }) == 1);
    auto isolated = analyzeTls(input, {"one", "two"});
    assert(isolated.links.empty() && count(isolated, "certificate_outside_validity") == 0);
    input.settings.validityGrace = 1;
    input.settings.baseline = 100;
    input.settings.failedSessions = 6;
    const auto conservative = analyzeTls(std::move(input), {"same", "same"});
    assert(count(conservative, "certificate_outside_validity") == 0);
    assert(count(conservative, "rare_client_fingerprint") == 0);
    assert(count(conservative, "unsuccessful_sessions") == 0);

    const EvidenceSnapshot minimal((path / "minimal-ssl.tsv").string());
    const auto optional = readTlsSnapshot(minimal);
    assert(optional.size() == 1 && !optional[0].established && optional[0].origin.empty() && optional[0].ja3.empty());
    const EvidenceSnapshot modern((path / "modern-x509.tsv").string());
    assert(readX509Snapshot(modern)[0].keyLength == 256);
    for (const auto* malformed : {"invalid-ssl.tsv", "invalid-x509.tsv"}) {
        bool rejected = false;
        try {
            const EvidenceSnapshot snapshot((path / malformed).string());
            if (std::string(malformed) == "invalid-ssl.tsv") readTlsSnapshot(snapshot);
            else readX509Snapshot(snapshot);
        } catch (const std::runtime_error& error) {
            rejected = std::string(error.what()).find("line 6") != std::string::npos;
        }
        assert(rejected);
    }
}
