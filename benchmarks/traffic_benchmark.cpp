#include "EvidenceSnapshot.h"
#include "GeoAnalyzer.h"
#include "InvestigationReport.h"
#include "NetworkAnalyzer.h"
#include "PortScanDetector.h"
#include "TrafficCSVReader.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <unistd.h>
#if defined(__APPLE__) || defined(__linux__)
#include <sys/resource.h>
#endif

namespace {

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

constexpr std::size_t scanPorts = 5;
constexpr int scanWindow = 60;
constexpr std::size_t maxHosts = 256 * 256 * 254;
constexpr std::array<unsigned int, 8> commonPorts = {443, 80, 53, 22, 123, 3389, 8080, 25};

struct Options {
    std::size_t records = 10000;
    std::size_t hosts = 256;
    std::size_t ports = 32;
    std::size_t scanPatterns = 20;
    std::string_view scanMode = "mixed";
    std::size_t seed = 37;
};

void printUsage() {
    std::cout << "Usage: traffic_benchmark [--records N] [--hosts N] [--ports N]\n"
                 "       [--scan-patterns N] [--scan-mode fast|slow|mixed] [--seed N]\n"
                 "Defaults: 10000 records, 256 hosts, 32 ports, 20 mixed patterns, seed 37.\n"
                 "Suggested record counts: 10000, 100000, 1000000.\n";
}

std::size_t parseCount(std::string_view name, std::string_view value) {
    std::size_t result = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, result);
    if (parsed.ec != std::errc{} || parsed.ptr != end) {
        throw std::invalid_argument("Expected a nonnegative integer for " + std::string(name));
    }
    return result;
}

Options parseOptions(int argc, char* argv[]) {
    Options options;
    for (int i = 1; i < argc; i += 2) {
        const std::string_view name = argv[i];
        if (i + 1 == argc) {
            throw std::invalid_argument("Missing value for " + std::string(name));
        }
        const std::string_view value = argv[i + 1];
        if (name == "--records") {
            options.records = parseCount(name, value);
        } else if (name == "--hosts") {
            options.hosts = parseCount(name, value);
        } else if (name == "--ports") {
            options.ports = parseCount(name, value);
        } else if (name == "--scan-patterns") {
            options.scanPatterns = parseCount(name, value);
        } else if (name == "--scan-mode") {
            options.scanMode = value;
        } else if (name == "--seed") {
            options.seed = parseCount(name, value);
        } else {
            throw std::invalid_argument("Unknown option: " + std::string(name));
        }
    }

    if (options.hosts < 2 || options.hosts > maxHosts ||
        options.ports == 0 || options.ports > 65535 ||
        options.seed > std::numeric_limits<std::uint32_t>::max()) {
        throw std::invalid_argument("Use 2-16646144 hosts, 1-65535 ports, and a 32-bit seed");
    }
    if (options.scanMode != "fast" && options.scanMode != "slow" && options.scanMode != "mixed") {
        throw std::invalid_argument("Scan mode must be fast, slow, or mixed");
    }
    if (options.scanPatterns > static_cast<std::uint64_t>(options.hosts) * (options.hosts - 1) ||
        (options.scanPatterns != 0 && options.ports < scanPorts)) {
        throw std::invalid_argument("Scan patterns require distinct directed host pairs and at least five ports");
    }
    const auto coverageRows = std::max(options.hosts, options.ports);
    if (options.records < coverageRows ||
        options.scanPatterns > (options.records - coverageRows) / scanPorts) {
        throw std::invalid_argument("Need at least max(hosts, ports) + 5 * scan-patterns records");
    }
    return options;
}

class Workspace {
public:
    Workspace()
        : directory_((fs::temp_directory_path() / "graph-benchmark-XXXXXX").string()) {
        if (!::mkdtemp(directory_.data())) {
            throw std::runtime_error("Cannot create private benchmark workspace");
        }
    }

    ~Workspace() {
        std::error_code error;
        fs::remove_all(directory_, error);
    }

    Workspace(const Workspace&) = delete;
    Workspace& operator=(const Workspace&) = delete;

    fs::path path() const { return directory_; }

private:
    std::string directory_;
};

std::vector<std::string> hostAddresses(std::size_t count) {
    std::vector<std::string> hosts;
    hosts.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        hosts.push_back("10." + std::to_string(i / 254 / 256) + "." +
                        std::to_string(i / 254 % 256) + "." +
                        std::to_string(1 + i % 254));
    }
    return hosts;
}

std::vector<unsigned int> destinationPorts(std::size_t count) {
    const auto popularCount = std::min(count, commonPorts.size());
    std::vector<unsigned int> ports(commonPorts.begin(), commonPorts.begin() + popularCount);
    ports.reserve(count);
    for (unsigned int port = 1; ports.size() < count; ++port) {
        if (std::find(commonPorts.begin(), commonPorts.end(), port) == commonPorts.end()) {
            ports.push_back(port);
        }
    }
    return ports;
}

std::size_t generateCSV(
    const fs::path& path, const Options& options, const std::vector<std::string>& hosts
) {
    std::ofstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Cannot create benchmark CSV");
    }
    file << "timestamp,sourceIP,destinationIP,sourcePort,destinationPort,protocol,bytesTransferred\n";

    const auto ports = destinationPorts(options.ports);
    std::mt19937 random(static_cast<std::uint32_t>(options.seed));
    // Use raw engine output so the same seed generates identical CSV across standard libraries.
    std::time_t timestamp = 1767225600; // 2026-01-01 00:00:00 UTC
    auto writeRow = [&](std::size_t source, std::size_t destination, unsigned int port, int step) {
        std::tm utc{};
        char formatted[32];
        if (!::gmtime_r(&timestamp, &utc) ||
            std::strftime(formatted, sizeof(formatted), "%Y-%m-%d %H:%M:%S", &utc) != 19 ||
            timestamp > std::numeric_limits<std::time_t>::max() - step) {
            throw std::runtime_error("Benchmark timestamp is outside the supported range");
        }
        const auto sourcePort = 49152 + random() % 16384;
        const auto byteRange = random() % 10 == 0 ? 65536 : 1440;
        const auto bytes = 64 + random() % byteRange;
        file << formatted << ',' << hosts[source] << ',' << hosts[destination] << ','
             << sourcePort << ',' << port << ',' << (port == 53 || port == 123 ? "UDP" : "TCP")
             << ',' << bytes << '\n';
        timestamp += step;
    };

    // Sparse initial rows guarantee the configured host and port cardinalities.
    const auto coverageRows = std::max(options.hosts, options.ports);
    for (std::size_t i = 0; i < coverageRows; ++i) {
        writeRow(i % options.hosts, (i + 1) % options.hosts, ports[i % ports.size()], scanWindow + 1);
    }

    const auto backgroundEnd = options.records - scanPorts * options.scanPatterns;
    const auto popularPorts = std::min(ports.size(), commonPorts.size());
    const auto hubCount = std::max<std::size_t>(1, options.hosts / 16);
    for (std::size_t i = coverageRows; i < backgroundEnd; ++i) {
        const auto source = random() % options.hosts;
        const auto poolSize = random() % 10 < 7 ? hubCount : options.hosts;
        auto destination = random() % poolSize;
        if (destination == source) {
            destination = (destination + 1) % options.hosts;
        }
        // Keep a directed pair on one service port to avoid accidental background alerts.
        const std::uint64_t pairKey = source * 73856093ULL + destination * 19349663ULL;
        const auto portPool = pairKey % 10 < 8 ? popularPorts : ports.size();
        writeRow(source, destination, ports[(pairKey / 10) % portPool], 1);
    }

    std::size_t expectedAlerts = 0;
    for (std::size_t pattern = 0; pattern < options.scanPatterns; ++pattern) {
        const auto source = pattern % options.hosts;
        const auto destination = (source + 1 + pattern / options.hosts) % options.hosts;
        const bool fast = options.scanMode == "fast" ||
                          (options.scanMode == "mixed" && pattern % 2 == 0);
        expectedAlerts += fast;
        timestamp += scanWindow + 1;
        for (std::size_t port = 0; port < scanPorts; ++port) {
            writeRow(source, destination, ports[port], fast ? 1 : scanWindow + 15);
        }
    }

    file.close();
    if (!file) {
        throw std::runtime_error("Cannot write benchmark CSV");
    }
    return expectedAlerts;
}

std::optional<double> peakMemoryMiB() {
#if defined(__APPLE__) || defined(__linux__)
    struct rusage usage {};
    if (::getrusage(RUSAGE_SELF, &usage) == 0 && usage.ru_maxrss > 0) {
#if defined(__APPLE__)
        return usage.ru_maxrss / (1024.0 * 1024.0);
#else
        return usage.ru_maxrss / 1024.0;
#endif
    }
#endif
    return std::nullopt;
}

class Measurements {
public:
    explicit Measurements(std::size_t records) : records_(records) {}

    template <typename Operation>
    auto run(std::string_view stage, Operation operation) {
        const auto start = Clock::now();
        if constexpr (std::is_void_v<std::invoke_result_t<Operation>>) {
            operation();
            finish(stage, start);
        } else {
            auto result = operation();
            finish(stage, start);
            return result;
        }
    }

    void printTotal() const { print("Total measured stages", seconds_); }

private:
    void finish(std::string_view stage, Clock::time_point start) {
        const auto elapsed = std::chrono::duration<double>(Clock::now() - start).count();
        seconds_ += elapsed;
        print(stage, elapsed);
    }

    void print(std::string_view stage, double seconds) const {
        const auto peak = peakMemoryMiB();
        std::cout << std::left << std::setw(24) << stage << std::right
                  << std::setw(12) << std::fixed << std::setprecision(6) << seconds;
        if (seconds > 0) {
            std::cout << std::setw(16) << std::setprecision(0) << records_ / seconds;
        } else {
            std::cout << std::setw(16) << "unavailable";
        }
        if (peak) {
            std::cout << std::setw(20) << std::setprecision(2) << *peak;
        } else {
            std::cout << std::setw(20) << "unavailable";
        }
        std::cout << '\n' << std::flush;
    }

    std::size_t records_;
    double seconds_ = 0.0;
};

void runBenchmark(const Options& options) {
    const Workspace workspace;
    const auto csv = workspace.path() / "synthetic.csv";
    const auto hosts = hostAddresses(options.hosts);
    const auto expectedAlerts = generateCSV(csv, options, hosts);

    GeoAnalyzer geo;
    for (std::size_t i = 0; i < hosts.size(); ++i) {
        if (i % 4 != 3) {
            geo.addLocation({hosts[i], "", "", 30.0 + (i % 2000) / 100.0,
                             -120.0 + (i % 4000) / 100.0, true});
        }
    }

    std::cout << "records=" << options.records << " hosts=" << options.hosts
              << " ports=" << options.ports << " scan_patterns=" << options.scanPatterns
              << " scan_mode=" << options.scanMode << " seed=" << options.seed << '\n'
              << "Peak RSS is cumulative for this process, including setup.\n"
              << std::left << std::setw(24) << "Stage" << std::right
              << std::setw(12) << "Seconds" << std::setw(16) << "Records/s"
              << std::setw(20) << "Peak RSS (MiB)" << '\n';

    Measurements measurements(options.records);
    NetworkAnalyzer analyzer;
    std::vector<EvidenceRecord> evidence;
    {
        const auto snapshot = measurements.run("Evidence snapshot", [&] {
            return std::make_unique<EvidenceSnapshot>(csv.string());
        });
        auto records = measurements.run("CSV parsing", [&] {
            return TrafficCSVReader{}.readSnapshot(*snapshot);
        });
        const auto count = records.size();
        if (count != options.records) {
            throw std::runtime_error("Imported record count did not match the generated dataset");
        }
        measurements.run("Graph construction", [&] {
            analyzer.addConnections(std::move(records));
        });
        evidence.push_back({snapshot->filename(), snapshot->sha256(), count, snapshot->metadata()});
    }

    const auto alerts = measurements.run("Port-scan detection", [&] {
        return PortScanDetector(scanPorts, scanWindow).detect(analyzer.getConnections());
    });
    if (alerts.size() != expectedAlerts) {
        throw std::runtime_error("Detected alert count did not match the generated scan patterns");
    }
    const auto geographicPairs = measurements.run("GIS aggregation", [&] {
        return geo.aggregateTraffic(analyzer.getConnections());
    }).size();

    const InvestigationReport report;
    const auto text = workspace.path() / "investigation.txt";
    const auto json = workspace.path() / "investigation.json";
    measurements.run("Text report", [&] {
        report.exportText(text.string(), analyzer, alerts, geo, evidence);
    });
    measurements.run("JSON report", [&] {
        report.exportJSON(json.string(), analyzer, alerts, geo, evidence);
    });
    measurements.printTotal();

    std::cout << "CSV bytes: " << evidence.front().snapshot->sizeBytes
              << " | SHA-256: " << evidence.front().sha256 << '\n'
              << "Alerts: " << alerts.size() << " | geographic pairs: " << geographicPairs
              << " | text report bytes: " << fs::file_size(text)
              << " | JSON report bytes: " << fs::file_size(json) << '\n';
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        printUsage();
        return 0;
    }
    try {
        runBenchmark(parseOptions(argc, argv));
    } catch (const std::exception& error) {
        std::cerr << "Benchmark failed: " << error.what() << '\n';
        return 1;
    }
}
