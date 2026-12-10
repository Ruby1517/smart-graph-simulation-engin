#pragma once

#include "Timestamp.h"

#include <cstddef>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <vector>

class EvidenceSnapshot;

struct TlsReference {
    std::size_t source = 0, line = 0;
};

struct TlsSession {
    TlsReference ref;
    UtcInstant time{};
    std::string timestamp, uid, origin, responder, version, cipher, serverName, serverNameKey;
    std::string subject, issuer, validation;
    std::optional<unsigned> originPort, responderPort, validationCode;
    std::optional<bool> established, resumed;
    std::vector<std::string> fuids, fingerprints, clientFuids, clientFingerprints;
    std::string ja3, ja4;
};

struct TlsCertificate {
    TlsReference ref;
    UtcInstant time{};
    std::string timestamp, uid, fuid, fingerprint, subject, issuer, serial;
    std::string beforeRaw, afterRaw, keyType, keyAlgorithm, signatureAlgorithm, exponent, curve, validation;
    std::optional<UtcInstant> before, after;
    std::optional<unsigned> keyLength;
    std::vector<std::string> dnsNames, ipNames, uris, email;
};

struct TlsSettings {
    unsigned window = 60, minimumVersion = 12, validityGrace = 0, validationFailures = 1;
    unsigned reuseNames = 5, failedSessions = 5, rareOccurrences = 1, baseline = 20;
};

struct CertificateLink {
    TlsReference session;
    std::string method, confidence, role;
    std::vector<TlsReference> certificates;
    std::size_t candidates;
};

struct TlsFinding {
    std::string rule, entity, metric, comparison, limitation, benign;
    std::size_t value, threshold;
    UtcInstant first, last;
    std::vector<TlsReference> references;
};

struct TlsAnalysis {
    TlsSettings settings;
    bool hasSessions = false, hasCertificates = false;
    std::vector<TlsSession> sessions;
    std::vector<TlsCertificate> certificates;
    std::vector<TlsFinding> findings;
    std::vector<CertificateLink> links;
    std::map<std::string, std::size_t> versions, ciphers, names, clients, servers, sessionStates, resumption;
    std::map<std::string, std::size_t> issuers, validation, certificateReuse, clientFingerprints;
};

inline constexpr auto tlsLimitations =
    "Logs describe visible handshake metadata. TLS 1.3 can hide certificates, ECH can hide the inner server name, "
    "and incomplete captures or resumption can omit handshake fields. Proxy interception may expose a proxy certificate. "
    "The engine uses reported validation and does not inspect encrypted payloads or independently verify trust.";

std::vector<TlsSession> readTlsSnapshot(const EvidenceSnapshot& snapshot,
    std::size_t limit = std::numeric_limits<std::size_t>::max());
std::vector<TlsCertificate> readX509Snapshot(const EvidenceSnapshot& snapshot,
    std::size_t limit = std::numeric_limits<std::size_t>::max());
TlsAnalysis analyzeTls(TlsAnalysis analysis, const std::vector<std::string>& sourceScopes);
