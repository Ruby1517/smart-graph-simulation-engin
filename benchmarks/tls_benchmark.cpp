#include "TlsAnalysis.h"

#include <charconv>
#include <chrono>
#include <iostream>
#include <string_view>

int main(int argc, char* argv[]) {
    unsigned count = 100000;
    if (argc != 1) {
        if (argc != 3 || std::string_view(argv[1]) != "--sessions") {
            std::cerr << "Usage: tls_benchmark [--sessions N]\n";
            return 2;
        }
        const std::string_view value(argv[2]);
        const auto parsed = std::from_chars(value.data(), value.data() + value.size(), count);
        if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || !count || count > 500000) return 2;
    }
    TlsAnalysis input;
    input.hasSessions = input.hasCertificates = true;
    input.sessions.reserve(count);
    constexpr unsigned certificates = 100;
    for (unsigned i = 0; i < certificates; ++i) {
        TlsCertificate cert;
        cert.ref = {1, i + 1};
        cert.fuid = "F" + std::to_string(i);
        cert.issuer = "CN=Benchmark CA";
        cert.before = UtcInstant{0, 0};
        cert.after = UtcInstant{10000000, 0};
        input.certificates.push_back(std::move(cert));
    }
    for (unsigned i = 0; i < count; ++i) {
        TlsSession row;
        row.ref = {0, i + 1};
        row.time = {100 + i, 0};
        row.origin = "192.0.2.1";
        row.responder = "198.51.100.1";
        row.version = "TLSv13";
        row.cipher = "TLS_AES_128_GCM_SHA256";
        row.established = true;
        row.serverNameKey = "service" + std::to_string(i % certificates) + ".example.test";
        row.fuids = {"F" + std::to_string(i % certificates)};
        input.sessions.push_back(std::move(row));
    }
    const auto start = std::chrono::steady_clock::now();
    const auto result = analyzeTls(std::move(input), {"benchmark", "benchmark"});
    const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::cout << result.sessions.size() << " sessions, " << result.links.size() << " certificate links, "
              << seconds << " seconds, " << count / seconds << " sessions/s\n";
    return result.links.size() == count && result.findings.empty() ? 0 : 1;
}
