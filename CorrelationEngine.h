#pragma once

#include "Timestamp.h"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

enum class CorrelationFormat { Connection, Dns, Http, Tls, X509 };

struct CorrelationSource {
    CorrelationFormat format;
    std::string sensor, capture;
    std::filesystem::path path;
};

inline constexpr std::size_t maxCorrelationSources = 9;
inline constexpr std::uintmax_t maxCorrelationFileBytes = 32 * 1024 * 1024;
inline constexpr std::uintmax_t maxCorrelationTotalBytes = 64 * 1024 * 1024;
inline constexpr std::size_t maxCorrelationRecords = 100000;
inline constexpr std::size_t maxCorrelationCandidates = 8;

struct CorrelationEvent {
    std::size_t source = 0, line = 0;
    UtcInstant time{};
    std::string type, timestamp, uid, origin, responder, protocol, transport, domain, detail;
    std::optional<unsigned> originPort, responderPort;
    std::optional<UtcInstant> answerTime;
    std::vector<std::string> answers, ttls;
    std::vector<std::size_t> supportingLines;
    std::string lastUtc, limitation, benign;
};

struct CorrelationLink {
    std::size_t anchor;
    std::string method, confidence, limitation;
    std::vector<std::size_t> candidates;
    std::size_t candidateCount;
    std::string role{};
};

struct CorrelationResult {
    int window = 60;
    std::vector<CorrelationSource> sources;
    // Numeric event references are zero-based positions in this chronological vector.
    std::vector<CorrelationEvent> events;
    std::vector<CorrelationLink> links;
    std::vector<std::string> warnings;
};

const char* correlationFormatName(CorrelationFormat format);
bool validCaptureIdentifier(const std::string& value);
CorrelationResult correlate(std::vector<CorrelationEvent> events,
                            std::vector<CorrelationSource> sources, int window);
