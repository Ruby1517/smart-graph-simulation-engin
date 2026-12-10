#include "CorrelationEngine.h"

#include <charconv>
#include <chrono>
#include <iostream>
#include <string>
#include <string_view>

int main(int argc, char* argv[]) {
    unsigned groups = 20000;
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << "Usage: correlation_benchmark [--groups N] (five observations per group)\n";
        return 0;
    }
    if (argc != 1) {
        if (argc != 3 || std::string_view(argv[1]) != "--groups") return 2;
        const std::string_view value = argv[2];
        const auto result = std::from_chars(value.data(), value.data() + value.size(), groups);
        if (result.ec != std::errc{} || result.ptr != value.data() + value.size() || groups == 0 || groups > 100000) return 2;
    }
    using Format = CorrelationFormat;
    std::vector<CorrelationSource> sources{
        {Format::Connection, "benchmark", "generated", "conn.log"},
        {Format::Dns, "benchmark", "generated", "dns.log"},
        {Format::Http, "benchmark", "generated", "http.log"},
    };
    std::vector<CorrelationEvent> events;
    events.reserve(groups * 5u);
    for (unsigned i = 0; i < groups; ++i) {
        const auto time = static_cast<std::int64_t>(i) * 3;
        const auto suffix = std::to_string(i);
        const std::string origin = "192.0.2.1", resolver = "192.0.2.53", server = "198.51.100.1";
        const auto append = [&](std::size_t source, const char* type, std::int64_t seconds,
                                const std::string& uid, const std::string& responder) -> CorrelationEvent& {
            auto& row = events.emplace_back();
            row.source = source;
            row.line = i + 1 + events.size();
            row.time = {seconds, 0};
            row.type = type;
            row.uid = uid;
            row.origin = origin;
            row.responder = responder;
            return row;
        };
        append(2, "http_request", time + 2, "W" + suffix, server);
        append(0, "connection", time, "D" + suffix, resolver);
        append(0, "connection", time + 2, "W" + suffix, server);
        auto& dns = append(1, "dns_query", time + 1, "D" + suffix, resolver);
        dns.domain = "benchmark.example.test";
        dns.detail = "NOERROR";
        dns.answers = {server};
        dns.ttls = {"1"};
        append(2, "http_request", time + 3, "W" + suffix, server);
    }
    const auto start = std::chrono::steady_clock::now();
    const auto result = correlate(std::move(events), std::move(sources), 60);
    const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::size_t exact = 0, inferred = 0;
    for (const auto& link : result.links) {
        exact += link.confidence == "exact";
        inferred += link.confidence == "inferred";
    }
    std::cout << result.events.size() << " observations, " << exact << " exact, " << inferred << " inferred, "
              << elapsed << " seconds, " << result.events.size() / elapsed << " observations/s\n";
    return exact == groups * 3u && inferred == groups ? 0 : 1;
}
