#include "TlsReport.h"

#include <ostream>

namespace {
using nlohmann::json;

json reference(TlsReference ref) { return {{"source", ref.source}, {"line", ref.line}}; }
json references(const std::vector<TlsReference>& refs) {
    auto values = json::array();
    for (const auto ref : refs) values.push_back(reference(ref));
    return values;
}

template <typename T>
json optionalValue(const std::optional<T>& value) { return value ? json(*value) : json(nullptr); }

std::string date(const std::optional<UtcInstant>& value) {
    return value ? formatUtcTimestamp(*value) : std::string{};
}

} // namespace

void addTlsReport(nlohmann::json& report, const TlsAnalysis& analysis) {
    if (analysis.hasSessions) {
        auto sessions = json::array(), findings = json::array(), links = json::array();
        for (const auto& row : analysis.sessions) {
            auto item = reference(row.ref);
            item.update({
                {"timestamp", row.timestamp}, {"time_utc", formatUtcTimestamp(row.time)}, {"uid", row.uid},
                {"origin", row.origin}, {"responder", row.responder},
                {"origin_port", optionalValue(row.originPort)}, {"responder_port", optionalValue(row.responderPort)},
                {"version", row.version}, {"cipher", row.cipher}, {"server_name", row.serverName},
                {"server_name_key", row.serverNameKey}, {"established", optionalValue(row.established)},
                {"resumed", optionalValue(row.resumed)}, {"subject", row.subject}, {"issuer", row.issuer},
                {"validation", row.validation}, {"validation_code", optionalValue(row.validationCode)},
                {"cert_chain_fuids", row.fuids}, {"cert_chain_fps", row.fingerprints},
                {"client_cert_chain_fuids", row.clientFuids}, {"client_cert_chain_fps", row.clientFingerprints},
                {"ja3", row.ja3}, {"ja4", row.ja4}
            });
            sessions.push_back(std::move(item));
        }
        for (const auto& finding : analysis.findings) {
            findings.push_back({
                {"rule", finding.rule}, {"entity", finding.entity}, {"metric", finding.metric}, {"comparison", finding.comparison},
                {"value", finding.value}, {"threshold", finding.threshold}, {"first_utc", formatUtcTimestamp(finding.first)},
                {"last_utc", formatUtcTimestamp(finding.last)}, {"limitation", finding.limitation}, {"benign", finding.benign},
                {"references", references(finding.references)}
            });
        }
        for (const auto& link : analysis.links) {
            links.push_back({{"session", reference(link.session)}, {"method", link.method}, {"confidence", link.confidence},
                             {"role", link.role}, {"references", references(link.certificates)}, {"candidate_count", link.candidates}});
        }
        const auto& settings = analysis.settings;
        report["tls"] = {
            {"total_records", sessions.size()}, {"sessions", std::move(sessions)}, {"findings", std::move(findings)},
            {"certificate_links", std::move(links)}, {"limitations", tlsLimitations},
            {"settings", {{"window", settings.window}, {"minimum_version", settings.minimumVersion},
                          {"validity_grace", settings.validityGrace}, {"validation_failures", settings.validationFailures},
                          {"reuse_names", settings.reuseNames}, {"failed_sessions", settings.failedSessions},
                          {"rare_occurrences", settings.rareOccurrences}, {"baseline", settings.baseline}}},
            {"statistics", {{"versions", analysis.versions}, {"ciphers", analysis.ciphers}, {"server_names", analysis.names},
                            {"clients", analysis.clients}, {"servers", analysis.servers}, {"session_states", analysis.sessionStates},
                            {"resumption", analysis.resumption}, {"issuers", analysis.issuers}, {"validation", analysis.validation},
                            {"certificate_reuse", analysis.certificateReuse}, {"client_fingerprints", analysis.clientFingerprints}}}
        };
    }
    if (analysis.hasCertificates) {
        auto certificates = json::array();
        for (const auto& row : analysis.certificates) {
            auto item = reference(row.ref);
            item.update({
                {"timestamp", row.timestamp}, {"time_utc", formatUtcTimestamp(row.time)}, {"uid", row.uid},
                {"fuid", row.fuid}, {"fingerprint", row.fingerprint}, {"subject", row.subject}, {"issuer", row.issuer},
                {"serial", row.serial}, {"not_before", row.beforeRaw}, {"not_after", row.afterRaw},
                {"not_before_utc", date(row.before)}, {"not_after_utc", date(row.after)}, {"key_type", row.keyType},
                {"key_algorithm", row.keyAlgorithm}, {"signature_algorithm", row.signatureAlgorithm},
                {"key_length", optionalValue(row.keyLength)}, {"exponent", row.exponent}, {"curve", row.curve},
                {"validation", row.validation}, {"san_dns", row.dnsNames}, {"san_ip", row.ipNames},
                {"san_uri", row.uris}, {"san_email", row.email}
            });
            certificates.push_back(std::move(item));
        }
        report["certificates"] = {{"total_records", certificates.size()}, {"observations", std::move(certificates)},
                                  {"issuer_counts", analysis.issuers}, {"limitations", tlsLimitations}};
    }
}

void writeTlsReport(std::ostream& output, const TlsAnalysis& analysis) {
    const auto ref = [&](TlsReference line) { output << "source " << line.source + 1 << ", line " << line.line; };
    output << "\nTLS AND CERTIFICATE EVIDENCE\n" << tlsLimitations << '\n';
    output << analysis.sessions.size() << " sessions, " << analysis.certificates.size() << " certificates\n";
    const auto& settings = analysis.settings;
    output << "Settings: inclusive window " << settings.window << " s, minimum version rank " << settings.minimumVersion
           << ", validity grace " << settings.validityGrace << " s, validation failures " << settings.validationFailures
           << ", reused names " << settings.reuseNames << ", unsuccessful sessions " << settings.failedSessions
           << ", rare occurrences " << settings.rareOccurrences << ", fingerprint baseline " << settings.baseline << '\n';
    for (const auto& [label, counts] : {
        std::pair{"Versions", &analysis.versions}, std::pair{"Ciphers", &analysis.ciphers}, std::pair{"Names", &analysis.names},
        std::pair{"Clients", &analysis.clients}, std::pair{"Servers", &analysis.servers}, std::pair{"Session states", &analysis.sessionStates},
        std::pair{"Resumption", &analysis.resumption}, std::pair{"Validation", &analysis.validation}, std::pair{"Issuers", &analysis.issuers},
        std::pair{"Certificate reuse", &analysis.certificateReuse}, std::pair{"Client fingerprints", &analysis.clientFingerprints}
    }) {
        output << label << ":\n";
        for (const auto& [name, count] : *counts) output << "  " << name << ": " << count << '\n';
    }
    output << "TLS sessions:\n";
    for (const auto& row : analysis.sessions) {
        output << "  " << formatUtcTimestamp(row.time) << " (original " << row.timestamp << ") | ";
        ref(row.ref);
        output << " | " << row.uid << " | " << row.origin << " -> " << row.responder << " | " << row.version
               << " | " << row.cipher << " | " << row.serverName << '\n';
    }
    output << "Certificates:\n";
    for (const auto& row : analysis.certificates) {
        output << "  " << formatUtcTimestamp(row.time) << " (original " << row.timestamp << ") | ";
        ref(row.ref);
        output << " | " << row.fuid << " " << row.fingerprint << " | " << row.subject << " | " << row.issuer
               << " | serial " << row.serial << " | valid UTC " << date(row.before) << " to " << date(row.after) << '\n'
               << "    Key " << row.keyType << ' ' << row.keyAlgorithm;
        if (row.keyLength) output << ' ' << *row.keyLength << " bits";
        output << " | signature " << row.signatureAlgorithm;
        if (!row.validation.empty()) output << " | validation " << row.validation;
        output << '\n';
        for (const auto& [label, names] : {std::pair{"DNS", &row.dnsNames}, std::pair{"IP", &row.ipNames},
                                          std::pair{"URI", &row.uris}, std::pair{"email", &row.email}}) {
            for (const auto& value : *names) output << "    SAN " << label << ": " << value << '\n';
        }
    }
    for (const auto& link : analysis.links) {
        output << "  Certificate association (" << link.role << ", " << link.method << ", " << link.confidence << "): ";
        ref(link.session);
        for (const auto line : link.certificates) { output << " -> "; ref(line); }
        output << '\n';
    }
    output << "TLS investigative indicators: " << analysis.findings.size() << '\n';
    for (const auto& finding : analysis.findings) {
        output << "  " << finding.rule << " | " << finding.entity << " | " << finding.value << " " << finding.metric
               << ", threshold " << finding.comparison << " " << finding.threshold << " | UTC "
               << formatUtcTimestamp(finding.first) << " to " << formatUtcTimestamp(finding.last) << '\n';
        for (const auto line : finding.references) { output << "    "; ref(line); output << '\n'; }
        output << "    Limitation: " << finding.limitation << "\n    Possible benign explanation: " << finding.benign << '\n';
    }
}
