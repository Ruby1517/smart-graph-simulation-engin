#pragma once

#include "InvestigationReport.h"

#include <filesystem>

enum class EvidenceFormat { CSV, Zeek, ZeekDns };
enum class ReportFormat { Text, JSON };

struct AnalysisOptions {
    std::filesystem::path input;
    EvidenceFormat evidenceFormat;
    PortScanSettings scanSettings;
    std::filesystem::path output;
    ReportFormat reportFormat;
    bool overwrite = false;
    DnsSettings dnsSettings;
};

class InvestigationRunner {
public:
    void analyze(const AnalysisOptions& options) const;
    void demo(const std::filesystem::path& outputDirectory, bool overwrite) const;
};
