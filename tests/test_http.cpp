#include "EvidenceSnapshot.h"
#include "HttpAnalysis.h"

#include <algorithm>
#include <cassert>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <utility>

namespace {
const HttpFinding* finding(const HttpAnalysis& result, const char* id, const char* source) {
    const auto it = std::find_if(result.findings.begin(), result.findings.end(), [&](const auto& item) {
        return item.rule == id && item.source == source;
    });
    return it == result.findings.end() ? nullptr : &*it;
}
}

int main(int argc, char* argv[]) {
    if (argc != 2) return 1;
    const std::filesystem::path directory(argv[1]);
    const EvidenceSnapshot snapshot((directory / "synthetic.tsv").string());
    const auto rows = readHttpSnapshot(snapshot);
    const auto result = analyzeHttp(rows);
    assert(rows.size() == 110 && result.observations.front().line == 7);
    assert(result.methods.at("GET") == 109 && result.methods.at("POST") == 1);
    assert(result.statuses.at("503") == 10 && result.statuses.at("Unavailable") == 1);
    assert(result.hosts.at("192.0.2.10") == 100 && result.minutes.size() == 4);
    assert(result.domains.at("shop.example.test") == 100 && result.uris.at("/api/ping") == 80);
    assert(result.request.bytes == 2097152 && result.request.zero == 108 && result.request.missing == 1);
    assert(result.response.zero == 1 && result.response.missing == 1);
    assert(finding(result, "high_request_rate", "192.0.2.10")->value == 100);
    assert(finding(result, "repeated_http_errors", "192.0.2.10")->value == 10);
    assert(finding(result, "repeated_resource", "192.0.2.10")->value == 80);
    assert(finding(result, "distinct_uri_paths", "192.0.2.10")->value == 21);
    const auto* periodic = finding(result, "periodic_requests", "192.0.2.20");
    assert(periodic && periodic->value == 5 && periodic->lines == (std::vector<std::size_t>{108, 109, 110, 111, 107}));
    assert(formatUtcTimestamp(periodic->last) == "2026-01-01T00:01:00Z");
    const auto* agent = finding(result, "rare_user_agent", "192.0.2.40");
    assert(agent && agent->value == 1 && agent->comparison == "at_most");
    assert(!finding(result, "rare_user_agent", "192.0.2.20"));
    assert(finding(result, "large_request_body", "192.0.2.40")->value == 2097152);
    assert(result.observations[108].requestMime.size() == 2);
    assert(result.observations[108].uid == "CHttp109");
    for (const auto& item : result.findings) {
        assert(!item.lines.empty() && !item.benign.empty() && !item.limitation.empty());
    }

    HttpSettings settings;
    settings.window = 1;
    settings.rate = 2;
    settings.agentBaseline = 1000;
    const auto boundary = analyzeHttp(rows, settings);
    const auto* rate = finding(boundary, "high_request_rate", "192.0.2.30");
    assert(rate && rate->value == 2 && rate->lines == (std::vector<std::size_t>{113, 114}));
    assert(!finding(boundary, "periodic_requests", "192.0.2.20"));
    assert(!finding(boundary, "rare_user_agent", "192.0.2.40"));

    const EvidenceSnapshot minimal((directory / "minimal.tsv").string());
    const auto partial = analyzeHttp(readHttpSnapshot(minimal));
    assert(partial.observations[0].requestBytes == 0 && !partial.observations[1].requestBytes);
    assert(!partial.observations[0].status && partial.observations[0].uid.empty());
    assert(partial.minutes.begin()->first.seconds == -60);
    assert(partial.findings.empty());
    for (const auto& [filename, field] : {
        std::pair{"invalid-bytes.tsv", "request_body_len"}, std::pair{"invalid-port.tsv", "id.orig_p"},
        std::pair{"invalid-status.tsv", "status_code"}
    }) {
        bool rejected = false;
        try {
            const EvidenceSnapshot invalid((directory / filename).string());
            readHttpSnapshot(invalid);
        } catch (const std::runtime_error& error) {
            const std::string message(error.what());
            rejected = message.find("line 7") != std::string::npos && message.find(field) != std::string::npos;
        }
        assert(rejected);
    }
}
