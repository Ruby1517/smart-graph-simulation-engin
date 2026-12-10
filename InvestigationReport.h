
#pragma once

#include "NetworkAnalyzer.h"
#include "PortScanDetector.h"
#include "GeoAnalyzer.h"
#include "EvidenceRecord.h"
#include "DnsAnalysis.h"
#include "HttpAnalysis.h"
#include "CorrelationEngine.h"
#include "TlsAnalysis.h"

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
    const HttpAnalysis* http = nullptr;
    const CorrelationResult* correlation = nullptr;
    std::size_t correlatedProtocolRecords = 0;
    const TlsAnalysis* tls = nullptr;

    std::size_t protocolRecords() const {
        return correlatedProtocolRecords + (dns ? dns->observations.size() : 0) + (http ? http->observations.size() : 0) +
               (tls ? tls->sessions.size() + tls->certificates.size() : 0);
    }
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
