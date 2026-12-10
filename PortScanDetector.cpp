
#include "PortScanDetector.h"

#include <algorithm>
#include <functional>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace {

bool outsideWindow(UtcInstant start, UtcInstant end, int windowSeconds) {
    const auto seconds = end.seconds - start.seconds;
    return seconds > windowSeconds ||
           (seconds == windowSeconds && end.nanoseconds > start.nanoseconds);
}

struct TimedPort {
    UtcInstant timestamp;
    const NetworkConnection* connection;
};

using HostPair = std::pair<std::string_view, std::string_view>;

struct HostPairHash {
    std::size_t operator()(const HostPair& pair) const noexcept {
        const std::hash<std::string_view> hash;
        const auto source = hash(pair.first);
        return source ^ (hash(pair.second) + 0x9e3779b9U + (source << 6) + (source >> 2));
    }
};

} // namespace

PortScanDetector::PortScanDetector(
    std::size_t threshold,
    int window
) : portThreshold(threshold), windowSeconds(window) {

    if (threshold == 0 || window <= 0) {
        throw std::invalid_argument(
            "Threshold and time window must be positive"
        );
    }
}

std::vector<PortScanAlert> PortScanDetector::detect(
    const std::vector<NetworkConnection>& connections, bool includeSourceLines
) const {

    std::unordered_map<HostPair, std::vector<TimedPort>, HostPairHash> groups;

    // Group traffic by source and destination
    for (const auto& connection : connections) {
        groups[{connection.sourceIP, connection.destinationIP}]
            .push_back({
                connection.timestampUtc ? *connection.timestampUtc
                                        : parseCsvTimestamp(connection.timestamp),
                &connection
            });
    }

    std::vector<PortScanAlert> alerts;
    constexpr auto portCount = std::size_t{1} + std::numeric_limits<std::uint16_t>::max();
    if (portThreshold > portCount || connections.size() < portThreshold) {
        return alerts;
    }
    std::vector<std::size_t> occurrences(portCount);

    for (auto& [pair, events] : groups) {
        if (events.size() < portThreshold) {
            continue;
        }

        std::sort(
            events.begin(),
            events.end(),
            [](const TimedPort& a, const TimedPort& b) {
                // Both pointers refer to this input vector; use record order for tied instants.
                if (a.timestamp == b.timestamp) return a.connection < b.connection;
                return a.timestamp < b.timestamp;
            }
        );

        std::size_t first = 0;
        std::size_t next = 0;
        std::size_t distinctPorts = 0;
        while (next < events.size()) {
            const auto& event = events[next];
            while (first < next &&
                   outsideWindow(events[first].timestamp, event.timestamp, windowSeconds)) {
                const auto expiredPort = events[first++].connection->destinationPort;
                distinctPorts -= --occurrences[expiredPort] == 0;
            }
            distinctPorts += occurrences[event.connection->destinationPort]++ == 0;
            ++next;
            if (distinctPorts == portThreshold) {
                // The earliest qualifying end also contains the earliest qualifying start.
                alerts.push_back({
                    std::string(pair.first),
                    std::string(pair.second),
                    distinctPorts,
                    events[first].connection->timestamp,
                    event.connection->timestamp,
                    formatUtcTimestamp(events[first].timestamp),
                    formatUtcTimestamp(event.timestamp)
                });
                if (includeSourceLines) {
                    auto& lines = alerts.back().sourceLines;
                    for (auto i = first; i < next && lines.size() < 7; ++i) {
                        if (events[i].connection->sourceLine) lines.push_back(events[i].connection->sourceLine);
                    }
                    if (next - first > 7 && events[next - 1].connection->sourceLine) {
                        lines.push_back(events[next - 1].connection->sourceLine);
                    }
                }
                break;
            }
        }
        // Reset only the counters still in use before processing the next pair.
        for (; first < next; ++first) {
            --occurrences[events[first].connection->destinationPort];
        }
    }

    // Emit the same lexicographic pair order as the original ordered groups.
    std::sort(alerts.begin(), alerts.end(), [](const PortScanAlert& a, const PortScanAlert& b) {
        return std::tie(a.sourceIP, a.destinationIP) < std::tie(b.sourceIP, b.destinationIP);
    });
    return alerts;
}
