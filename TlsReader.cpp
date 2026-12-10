#include "TlsAnalysis.h"
#include "ZeekTsv.h"

#include <charconv>
#include <stdexcept>

namespace {

std::string first(const ZeekTsvRow& row, const char* name, const char* alternate) {
    auto value = row.get(name);
    return value.empty() ? row.get(alternate) : value;
}

std::optional<bool> boolean(const ZeekTsvRow& row, const char* name) {
    const auto value = row.get(name);
    if (value.empty()) return {};
    if (value == "T" || value == "true") return true;
    if (value == "F" || value == "false") return false;
    throw std::runtime_error(std::string("Invalid boolean field ") + name);
}

std::optional<unsigned> number(const ZeekTsvRow& row, const char* name) {
    const auto text = row.get(name);
    if (text.empty()) return {};
    unsigned value = 0;
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end) {
        throw std::runtime_error(std::string("Invalid numeric field ") + name);
    }
    return value;
}

std::string canonicalName(std::string name) {
    if (name.size() > 1 && name.back() == '.') name.pop_back();
    for (auto& c : name) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return name;
}

std::string address(const std::string& value) {
    return value.empty() ? value : zeekAddress(value);
}

std::optional<UtcInstant> validity(const std::string& value) {
    if (value.empty()) return {};
    if (value.find('T') != std::string::npos) {
        if (value.back() != 'Z') throw std::runtime_error("X.509 ISO validity timestamp must use UTC Z");
        return parseCsvTimestamp(value);
    }
    return parseZeekTimestamp(value);
}

} // namespace

std::vector<TlsSession> readTlsSnapshot(const EvidenceSnapshot& snapshot, std::size_t limit) {
    std::vector<TlsSession> rows;
    readZeekTsv(snapshot, "SSL/TLS", {"ts"}, [&](const ZeekTsvRow& row) {
        if (rows.size() >= limit) throw std::runtime_error("Evidence record limit exceeded");
        TlsSession item;
        item.ref.line = row.line;
        item.timestamp = row.get("ts");
        item.time = parseZeekTimestamp(item.timestamp);
        item.uid = row.get("uid");
        item.origin = address(row.get("id.orig_h"));
        item.responder = address(row.get("id.resp_h"));
        item.originPort = row.port("id.orig_p");
        item.responderPort = row.port("id.resp_p");
        item.version = row.get("version");
        item.cipher = row.get("cipher");
        item.serverName = row.get("server_name");
        item.serverNameKey = canonicalName(item.serverName);
        item.established = boolean(row, "established");
        item.resumed = boolean(row, "resumed");
        item.subject = row.get("subject");
        item.issuer = row.get("issuer");
        item.validation = row.get("validation_status");
        item.validationCode = number(row, "validation_code");
        item.fuids = row.list("cert_chain_fuids");
        item.fingerprints = row.list("cert_chain_fps");
        item.clientFuids = row.list("client_cert_chain_fuids");
        item.clientFingerprints = row.list("client_cert_chain_fps");
        if (item.fingerprints.empty()) item.fingerprints = row.list("cert_fingerprint");
        item.ja3 = first(row, "ja3", "ja3_hash");
        item.ja4 = first(row, "ja4", "ja4_fingerprint");
        rows.push_back(std::move(item));
    }, [](const auto& columns) {
        if ((!columns.count("uid") && !columns.count("id.orig_h") && !columns.count("id.resp_h")) ||
            (!columns.count("cipher") && !columns.count("established") && !columns.count("server_name") &&
             !columns.count("cert_chain_fuids") && !columns.count("cert_chain_fps") && !columns.count("version"))) {
            throw std::runtime_error("Expected SSL/TLS session columns");
        }
    });
    return rows;
}

std::vector<TlsCertificate> readX509Snapshot(const EvidenceSnapshot& snapshot, std::size_t limit) {
    std::vector<TlsCertificate> rows;
    readZeekTsv(snapshot, "X.509", {"ts"}, [&](const ZeekTsvRow& row) {
        if (rows.size() >= limit) throw std::runtime_error("Evidence record limit exceeded");
        TlsCertificate item;
        item.ref.line = row.line;
        item.timestamp = row.get("ts");
        item.time = parseZeekTimestamp(item.timestamp);
        item.uid = row.get("uid");
        item.fuid = first(row, "fuid", "id");
        item.fingerprint = first(row, "fingerprint", "certificate.fingerprint");
        item.subject = row.get("certificate.subject");
        item.issuer = row.get("certificate.issuer");
        item.serial = row.get("certificate.serial");
        item.keyType = row.get("certificate.key_type");
        item.keyAlgorithm = row.get("certificate.key_alg");
        item.signatureAlgorithm = row.get("certificate.sig_alg");
        item.exponent = row.get("certificate.exponent");
        item.curve = row.get("certificate.curve");
        item.keyLength = number(row, "certificate.key_length");
        item.beforeRaw = row.get("certificate.not_valid_before");
        item.afterRaw = row.get("certificate.not_valid_after");
        item.before = validity(item.beforeRaw);
        item.after = validity(item.afterRaw);
        if (item.before && item.after && *item.after < *item.before) {
            throw std::runtime_error("X.509 validity dates are reversed");
        }
        item.dnsNames = row.list("san.dns");
        item.ipNames = row.list("san.ip");
        item.uris = row.list("san.uri");
        item.email = row.list("san.email");
        item.validation = row.get("validation_status");
        rows.push_back(std::move(item));
    }, [](const auto& columns) {
        if (!columns.count("fingerprint") && !columns.count("certificate.fingerprint") &&
            !columns.count("certificate.subject") && !columns.count("certificate.not_valid_before") &&
            !columns.count("certificate.not_valid_after") && !columns.count("certificate.serial")) {
            throw std::runtime_error("Expected X.509 certificate columns");
        }
    });
    return rows;
}
