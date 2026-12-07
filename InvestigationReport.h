
#pragma once

#include "NetworkAnalyzer.h"
#include "PortScanDetector.h"
#include "GeoAnalyzer.h"
#include "EvidenceRecord.h"
#include "DnsAnalysis.h"

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

struct PortScanSettings {
    std::size_t portThreshold;
    int windowSeconds;
};

enum class ReportGeography { Synthetic, Unknown };

struct InvestigationReportOptions {
    ReportGeography geography = ReportGeography::Synthetic;
    std::optional<PortScanSettings> scanSettings;
    const DnsAnalysis* dns = nullptr;
};

class InvestigationReport {
public:
    void exportText(
        const std::string& filename,
        const NetworkAnalyzer& analyzer,
        const std::vector<PortScanAlert>& alerts,
        const GeoAnalyzer& geoAnalyzer,
        const std::vector<EvidenceRecord>& evidenceRecords,
        const InvestigationReportOptions& options = {}
    ) const;

    void exportJSON(
        const std::string& filename,
        const NetworkAnalyzer& analyzer,
        const std::vector<PortScanAlert>& alerts,
        const GeoAnalyzer& geoAnalyzer,
        const std::vector<EvidenceRecord>& evidenceRecords,
        const InvestigationReportOptions& options = {}
    ) const;
};
