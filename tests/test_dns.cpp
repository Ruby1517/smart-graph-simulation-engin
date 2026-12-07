#include "DnsAnalysis.h"
#include "EvidenceSnapshot.h"

#include <algorithm>
#include <cassert>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
const DnsFinding* find(const DnsAnalysis& result, const std::string& rule, const std::string& source) {
    const auto match = std::find_if(result.findings.begin(), result.findings.end(), [&](const auto& finding) {
        return finding.rule == rule && finding.source == source;
    });
    return match == result.findings.end() ? nullptr : &*match;
}
}

int main(int argc, char* argv[]) {
    if (argc != 2) return 1;
    const std::filesystem::path fixtures(argv[1]);
    const EvidenceSnapshot source((fixtures / "synthetic.tsv").string());
    const auto records = readDnsSnapshot(source);
    const auto result = analyzeDns(records);
    assert(records.size() == 111);
    assert(result.responses.at("NO_RESPONSE_CODE") == 1);
    assert(result.hosts.at("192.0.2.40") == 3);
    assert(result.observations.front().line == 6);
    assert(result.findings.size() == 6);
    const auto rate = find(result, "high_query_rate", "192.0.2.10");
    assert(rate && rate->value == 100 && rate->lines.size() == 8 && rate->lines.front() == 6);
    assert(find(result, "repeated_failures", "192.0.2.10")->value == 10);
    assert(find(result, "distinct_subdomains", "192.0.2.10")->domain == "branch.test");
    assert(find(result, "unusual_txt_activity", "192.0.2.10")->value == 10);
    assert(find(result, "dga_like_name", "192.0.2.20")->domain == "q7m2y4z6rt8vj1p2k9.example");
    const auto flux = find(result, "low_ttl_answer_rotation", "2001:db8::20");
    assert(flux && flux->value == 4 && flux->resolver == "192.0.2.53");
    assert(!find(result, "low_ttl_answer_rotation", "2001:db8::21"));
    assert(!find(result, "unusual_txt_activity", "192.0.2.40"));
    const auto lastTxt = std::find_if(result.observations.begin(), result.observations.end(), [](const auto& record) {
        return record.source == "192.0.2.40" && record.type == "TXT";
    });
    assert(lastTxt != result.observations.end() && lastTxt->answers == std::vector<std::string>{"test\\x2cvalue"});

    DnsSettings settings;
    settings.window = 1;
    settings.failures = 2;
    auto boundary = analyzeDns(records, settings);
    const auto failure = find(boundary, "repeated_failures", "192.0.2.30");
    assert(failure && failure->value == 2 && failure->lines == (std::vector<std::size_t>{112, 113}));
    assert(formatUtcTimestamp(failure->last) == "2026-01-01T00:01:01.25Z");
    settings.failures = 3;
    settings.lowTtl = 29;
    const auto stricter = analyzeDns(records, settings);
    assert(!find(stricter, "repeated_failures", "192.0.2.30"));
    assert(!find(stricter, "low_ttl_answer_rotation", "2001:db8::20"));

    for (const auto& [filename, line] : {
        std::pair{"malformed.tsv", "line 7"}, std::pair{"invalid-ttl.tsv", "line 6"}
    }) {
        bool rejected = false;
        try {
            const EvidenceSnapshot malformed((fixtures / filename).string());
            readDnsSnapshot(malformed);
        } catch (const std::runtime_error& error) {
            rejected = std::string(error.what()).find(line) != std::string::npos;
        }
        assert(rejected);
    }
    std::cout << "DNS parser and analysis tests passed.\n";
}
