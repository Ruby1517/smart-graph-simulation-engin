
#pragma once

#include "NetworkConnection.h"

#include <iosfwd>
#include <string>
#include <vector>
#include <limits>

class EvidenceSnapshot;

class ZeekLogReader {
public:
    std::vector<NetworkConnection> readFile(
        const std::string& filename
    ) const;
    std::vector<NetworkConnection> readSnapshot(const EvidenceSnapshot& snapshot,
        std::size_t maximumRecords = std::numeric_limits<std::size_t>::max()) const;

private:
    static std::vector<NetworkConnection> readStream(std::istream& file,
        std::size_t maximumRecords = std::numeric_limits<std::size_t>::max());
};
