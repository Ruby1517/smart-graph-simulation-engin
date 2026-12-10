#pragma once

#include "Timestamp.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <limits>
#include <optional>
#include <string>
#include <vector>

class EvidenceSnapshot;

struct HttpObservation {
    std::size_t line;
    UtcInstant time;
    std::string timestamp, uid, source, destination, method, host, domain, uri, referrer, userAgent;
    std::optional<unsigned> sourcePort, destinationPort, status;
    std::optional<std::uint64_t> requestBytes, responseBytes;
    std::vector<std::string> requestMime, responseMime;
};

struct HttpSettings {
    int window = 60;
    int rate = 100;
    int errors = 10;
    int rareAgent = 1;
    int agentBaseline = 20;
    int repeat = 20;
    int periodic = 5;
    int toleranceMs = 100;
    int largeBody = 1048576;
    int distinctPaths = 20;
};

struct HttpBodyStats {
    std::uint64_t bytes = 0;
    std::size_t known = 0, missing = 0, zero = 0;
};

struct HttpFinding {
    std::string rule, source, target, uri, agent, metric, comparison, limitation, benign;
    std::uint64_t value, threshold;
    UtcInstant first, last;
    std::vector<std::size_t> lines;
};

struct HttpAnalysis {
    HttpSettings settings;
    std::vector<HttpObservation> observations;
    std::vector<HttpFinding> findings;
    std::map<std::string, std::size_t> methods, statuses, agents, domains, uris, hosts;
    std::map<UtcInstant, std::size_t> minutes;
    HttpBodyStats request, response;
};

inline constexpr auto httpLimitations =
    "Indicators describe observed metadata. Capture gaps, proxies, shared hosts, and encrypted traffic can affect interpretation.";

std::vector<HttpObservation> readHttpSnapshot(const EvidenceSnapshot& snapshot,
    std::size_t maximumRecords = std::numeric_limits<std::size_t>::max());
HttpAnalysis analyzeHttp(std::vector<HttpObservation> observations, HttpSettings settings = {});
