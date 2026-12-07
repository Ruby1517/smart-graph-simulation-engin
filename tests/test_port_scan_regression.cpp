#include "NetworkAnalyzer.h"
#include "PortScanDetector.h"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {

// Reference implementation using the original per-start scan.
std::vector<PortScanAlert> referenceDetect(
    const std::vector<NetworkConnection>& records, std::size_t threshold, int window
) {
    struct Event {
        UtcInstant time;
        std::uint16_t port;
        std::string timestamp;
    };
    std::map<std::pair<std::string, std::string>, std::vector<Event>> groups;
    for (const auto& record : records) {
        groups[{record.sourceIP, record.destinationIP}].push_back({
            parseCsvTimestamp(record.timestamp), record.destinationPort, record.timestamp
        });
    }
    std::vector<PortScanAlert> alerts;
    for (auto& [pair, events] : groups) {
        std::stable_sort(events.begin(), events.end(), [](const Event& a, const Event& b) {
            return a.time < b.time;
        });
        for (std::size_t first = 0; first < events.size(); ++first) {
            std::set<std::uint16_t> ports;
            for (std::size_t last = first; last < events.size(); ++last) {
                auto elapsedSeconds = events[last].time.seconds - events[first].time.seconds;
                auto elapsedNanos = events[last].time.nanoseconds - events[first].time.nanoseconds;
                if (elapsedNanos < 0) {
                    --elapsedSeconds;
                    elapsedNanos += 1'000'000'000;
                }
                if (elapsedSeconds > window || (elapsedSeconds == window && elapsedNanos > 0)) break;
                ports.insert(events[last].port);
                if (ports.size() >= threshold) {
                    alerts.push_back({
                        pair.first, pair.second, ports.size(),
                        events[first].timestamp, events[last].timestamp,
                        formatUtcTimestamp(events[first].time), formatUtcTimestamp(events[last].time)
                    });
                    break;
                }
            }
            if (!alerts.empty() && alerts.back().sourceIP == pair.first &&
                alerts.back().destinationIP == pair.second) {
                break;
            }
        }
    }
    return alerts;
}

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<PortScanAlert> check(
    const std::vector<NetworkConnection>& records, std::size_t threshold, int window
) {
    const auto expected = referenceDetect(records, threshold, window);
    const auto actual = PortScanDetector(threshold, window).detect(records);
    require(actual.size() == expected.size(), "Alert count differs from reference");
    const auto fields = [](const PortScanAlert& alert) {
        return std::tie(alert.sourceIP, alert.destinationIP, alert.uniquePorts,
                        alert.firstSeen, alert.lastSeen, alert.firstSeenUtc, alert.lastSeenUtc);
    };
    for (std::size_t i = 0; i < expected.size(); ++i) {
        require(fields(actual[i]) == fields(expected[i]), "Alert fields or ordering differ");
    }
    return actual;
}

NetworkConnection event(
    std::string timestamp, std::uint16_t port, std::string source = "A", std::string target = "B"
) {
    return {std::move(timestamp), std::move(source), std::move(target), 1234, port, "TCP", 64};
}

void checkBoundaries() {
    const std::vector<NetworkConnection> records = {
        event("2024-03-01 00:00:01", 3),
        event("2024-02-29T23:59:01Z", 0),
        event("2024-03-01 00:00:00", 1),
        event("2024-02-29 23:59:02", 0)
    };
    const auto alerts = check(records, 3, 60);
    require(alerts.size() == 1 && alerts[0].firstSeen == "2024-02-29T23:59:01Z" &&
            alerts[0].lastSeen == "2024-03-01 00:00:01",
            "Inclusive boundary or earliest qualifying start changed");
    const auto shifted = check(records, 3, 59);
    require(shifted.size() == 1 && shifted[0].firstSeen == "2024-02-29 23:59:02",
            "Expired first occurrence displaced an in-window duplicate");
    require(check(records, 3, 58).empty(), "An out-of-window record counted");
    require(check(records, 4, 60).empty(), "Duplicate ports counted as distinct");
    require(check(records, 1, 1).size() == 1, "Threshold of one should work");
    require(check({}, 5, 60).empty(), "Empty input returned alerts");
    require(check(records, std::numeric_limits<std::size_t>::max(), 60).empty(),
            "Impossible threshold should yield no alerts");

    check({
        event("2026-03-08 03:00:01", 3),
        event("2026-03-08 01:59:59", 1),
        event("2026-03-08T02:00:00Z", 2),
        event("2026-03-08 03:00:00", 4)
    }, 3, 60);

    std::vector<NetworkConnection> dense;
    for (std::size_t i = 0; i < 160; ++i) {
        dense.push_back(event(i % 2 ? "2026-01-01 00:00:01" : "2025-12-31T19:00:01-05:00", i % 4));
    }
    check(dense, 4, 60);
    require(check(dense, 5, 60).empty(), "Dense same-time duplicates should not alert");
}

void checkGeneratedRecords() {
    std::mt19937 random(39);
    for (int batch = 0; batch < 12; ++batch) {
        std::vector<NetworkConnection> records;
        for (int row = 0; row < 160; ++row) {
            const auto time = random() % 360;
            const char* source = random() % 2 ? "A" : "C";
            const char* destination = random() % 2 ? "B" : "D";
            const auto port = static_cast<std::uint16_t>(random() % 12);
            std::ostringstream timestamp;
            timestamp << "2026-01-31 00:" << std::setfill('0') << std::setw(2) << time / 60
                      << ':' << std::setw(2) << time % 60;
            if (row % 3 == 0) {
                timestamp << ".000000001Z";
            }
            records.push_back(event(timestamp.str(), port, source, destination));
        }
        for (const auto threshold : {1, 2, 5, 12, 16}) {
            for (const auto window : {1, 10, 60}) {
                check(records, threshold, window);
            }
        }
    }
}

void checkInvalidTimestamps() {
    const auto rejection = [](auto detector, const std::vector<NetworkConnection>& records) {
        try {
            detector(records);
        } catch (const std::invalid_argument& error) {
            return std::string(error.what());
        }
        throw std::runtime_error("Expected invalid timestamp to be rejected");
    };
    for (const auto timestamp : {"2026-13-01 10:00:00", "2026-01-01 10:00:00 PST", "invalid"}) {
        const std::vector<NetworkConnection> records = {event(timestamp, 1)};
        const auto expected = rejection(
            [](const auto& input) { referenceDetect(input, 65537, 60); }, records
        );
        require(rejection(
            [](const auto& input) { PortScanDetector(65537, 60).detect(input); }, records
        ) == expected, "Timestamp error differs from reference");
    }
}

void checkBatchImport() {
    std::vector<NetworkConnection> records = {
        event("2026-01-01 00:00:00", 443),
        event("2026-01-01 00:00:01", 53, "B", "A"),
        event("2026-01-01 00:00:02", 22, "A", "A"),
        event("2026-01-01 00:00:03", 443, "A", "C")
    };
    records[0].protocol = "tcp";
    records[1].protocol = "udp";
    records[1].originatorBytes = 40;
    records[1].responderBytes = 24;
    records[1].connectionState = "SF";

    NetworkAnalyzer singles;
    for (const auto& record : records) {
        singles.addConnection(record);
    }
    NetworkAnalyzer batches;
    batches.addConnections({records.begin(), records.begin() + 2});
    batches.addConnections({records.begin() + 2, records.end()});

    const auto fields = [](const NetworkConnection& record) {
        return std::tie(record.timestamp, record.sourceIP, record.destinationIP,
                        record.sourcePort, record.destinationPort, record.protocol,
                        record.bytesTransferred, record.originatorBytes,
                        record.responderBytes, record.connectionState);
    };
    require(batches.connectionCount() == singles.connectionCount(),
            "Batch import changed record count");
    for (std::size_t i = 0; i < records.size(); ++i) {
        require(fields(batches.getConnections()[i]) == fields(singles.getConnections()[i]),
                "Batch import changed records or their order");
    }
}

} // namespace

int main() {
    try {
        checkBoundaries();
        checkGeneratedRecords();
        checkInvalidTimestamps();
        checkBatchImport();
    } catch (const std::exception& error) {
        std::cerr << "Port-scan regression failed: " << error.what() << '\n';
        return 1;
    }
}
