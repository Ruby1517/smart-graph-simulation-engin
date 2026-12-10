#pragma once

#include "InvestigationReport.h"

#include <filesystem>

enum class EvidenceFormat { CSV, Zeek, ZeekDns, ZeekHttp, ZeekTls, ZeekX509 };
enum class ReportFormat { Text, JSON };

struct AnalysisOptions {
    std::filesystem::path input;
    EvidenceFormat evidenceFormat;
    PortScanSettings scanSettings;
    std::filesystem::path output;
    ReportFormat reportFormat;
    bool overwrite = false;
    DnsSettings dnsSettings;
    HttpSettings httpSettings;
    TlsSettings tlsSettings;
};

struct CorrelationOptions {
    std::vector<CorrelationSource> sources;
    std::filesystem::path output;
    ReportFormat reportFormat = ReportFormat::JSON;
    PortScanSettings scanSettings{5, 60};
    int window = 60;
    bool overwrite = false;
    TlsSettings tlsSettings;
};

class InvestigationRunner {
public:
    void analyzeCorrelated(const CorrelationOptions& options) const;
    void analyze(const AnalysisOptions& options) const;
    void demo(const std::filesystem::path& outputDirectory, bool overwrite) const;
};
