
#pragma once

#include "Timestamp.h"

#include <cstddef>
#include <optional>
#include <string>
#include <cstdint>

struct NetworkConnection {
    std::string timestamp; // Original timestamp field from the evidence.

    std::string sourceIP;
    std::string destinationIP;

    std::uint16_t sourcePort;
    std::uint16_t destinationPort;

    std::string protocol;
    std::uint64_t bytesTransferred;

    // Additional Zeek metadata
    std::uint64_t originatorBytes = 0;
    std::uint64_t responderBytes = 0;
    std::string connectionState;

    // Readers set this during validation. Programmatic records may leave it unset.
    std::optional<UtcInstant> timestampUtc = std::nullopt;
    std::string zeekUid{};
    std::size_t sourceLine = 0;
};
