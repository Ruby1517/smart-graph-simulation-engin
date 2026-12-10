#include "TlsAnalysis.h"
#include "ObservationWindow.h"

#include <algorithm>
#include <set>
#include <tuple>
#include <unordered_map>

namespace {
using Sessions = std::vector<const TlsSession*>;
using Certificates = std::vector<const TlsCertificate*>;

struct Rule {
    const char* id;
    const char* metric;
    const char* limitation;
    const char* benign;
};
constexpr Rule deprecated{"deprecated_version", "negotiated version rank", "Evaluates the reported protocol version.",
    "Legacy equipment or an isolated compatibility test may still negotiate this version."};
constexpr Rule invalidDates{"certificate_outside_validity", "seconds outside certificate validity (rounded up)",
    "Compares session UTC with the uniquely linked server leaf. Clock skew and partial certificate metadata may affect interpretation.",
    "Clock skew, an expired lab certificate, or a certificate deployment mistake can explain the mismatch."};
constexpr Rule validationFailure{"reported_validation_failure", "reported validation failures",
    "Reflects Zeek's reported result and trust store, without revalidation.",
    "Internal trust roots, interception proxies, and an incomplete chain can trigger reported failures."};
constexpr Rule reuse{"certificate_reuse", "distinct logged server names",
    "Compares observed server leaf identities and omits missing names. It does not test name authorization or SAN coverage.",
    "A CDN, shared load balancer, or wildcard or multi-SAN certificate can serve several names."};
constexpr Rule unsuccessful{"unsuccessful_sessions", "explicitly unsuccessful sessions",
    "Counts only established=false. A missing establishment field is unknown.",
    "Connectivity problems, incompatible clients, or an interrupted capture may account for this activity."};
constexpr Rule rare{"rare_client_fingerprint", "observed fingerprint occurrences",
    "Compares supplied fingerprints within the same scope and algorithm. Fingerprints are not independent identities.",
    "A rarely used application or client upgrade can introduce a new fingerprint."};

std::string key(const std::string& scope, const std::string& type, const std::string& value) {
    return scope + '\0' + type + '\0' + value;
}

std::string lower(std::string value) {
    for (auto& c : value) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return value;
}

std::string digest(const std::string& value) {
    std::string result;
    const bool separated = value.find(':') != std::string::npos;
    const auto normalized = lower(value);
    for (std::size_t i = 0; i < normalized.size(); ++i) {
        const char c = normalized[i];
        if (separated && i % 3 == 2) {
            if (c != ':' || i + 1 == normalized.size()) return {};
            continue;
        }
        if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) return {};
        result += c;
    }
    const auto size = result.size();
    return (size == 32 || size == 40 || size == 64 || size == 96 || size == 128) ? result : std::string{};
}

unsigned versionRank(const std::string& value) {
    static const std::map<std::string, unsigned> ranks{
        {"sslv2", 2}, {"ssl2", 2}, {"sslv3", 3}, {"ssl3", 3}, {"tlsv1", 10},
        {"tlsv10", 10}, {"tlsv1.0", 10}, {"tls1.0", 10}, {"tls 1.0", 10}, {"tlsv11", 11}, {"tlsv1.1", 11},
        {"tls1.1", 11}, {"tls 1.1", 11}, {"tlsv12", 12}, {"tlsv1.2", 12}, {"tls1.2", 12}, {"tls 1.2", 12},
        {"tlsv13", 13}, {"tlsv1.3", 13}, {"tls1.3", 13}, {"tls 1.3", 13},
    };
    const auto it = ranks.find(lower(value));
    return it == ranks.end() ? 0 : it->second;
}

void finding(TlsAnalysis& result, const Rule& rule, const std::string& entity, std::size_t value,
             std::size_t threshold, const char* comparison, const Sessions& rows, Window span,
             const TlsCertificate* certificate = nullptr) {
    TlsFinding item{rule.id, entity, rule.metric, comparison, rule.limitation, rule.benign,
        value, threshold, rows[span.begin]->time, rows[span.end]->time, {}};
    for (auto i = span.begin; i <= span.end && item.references.size() < 7; ++i) item.references.push_back(rows[i]->ref);
    if (span.end - span.begin >= 7) item.references.push_back(rows[span.end]->ref);
    if (certificate) item.references.push_back(certificate->ref);
    result.findings.push_back(std::move(item));
}

void addCount(std::map<std::string, std::size_t>& counts, const std::string& value) {
    if (!value.empty()) ++counts[value];
}

bool reportedFailure(const TlsSession& row) {
    if (row.validationCode) return *row.validationCode != 0;
    const auto status = lower(row.validation);
    return !status.empty() && status != "ok" && status != "success" && status != "valid" &&
           status != "unknown" && status != "not checked" && status != "not validated" &&
           status != "not evaluated" && status != "skipped" && status != "unavailable";
}

struct CertificateLookup {
    std::unordered_map<std::string, Certificates> index;

    const Certificates& find(const std::string& scope, const char* kind, const std::string& value) const {
        static const Certificates empty;
        if (value.empty() || value == "-") return empty;
        const auto it = index.find(key(scope, kind, value));
        return it == index.end() ? empty : it->second;
    }

    const TlsCertificate* match(TlsAnalysis& result, const TlsSession& session, const std::string& scope,
                                const std::string& fuid, const std::string& fp, const char* role) const {
        const auto normalized = digest(fp);
        const auto& files = find(scope, "fuid", fuid);
        const auto& hashes = find(scope, "fingerprint", normalized);
        auto* candidates = files.empty() ? &hashes : &files;
        const char* method = files.empty() ? "certificate_fingerprint" : "certificate_fuid";
        bool conflict = false;
        if (!files.empty() && !hashes.empty()) {
            method = "certificate_identifiers";
            conflict = files.size() != 1 || hashes.size() != 1 || files.front() != hashes.front();
            if (hashes.size() > files.size()) candidates = &hashes;
        }
        if (candidates->size() == 1 && !conflict) {
            const auto* candidate = candidates->front();
            const auto recorded = digest(candidate->fingerprint);
            conflict = (!normalized.empty() && !recorded.empty() && normalized != recorded) ||
                       (!fuid.empty() && fuid != "-" && !candidate->fuid.empty() && fuid != candidate->fuid);
        }
        if (candidates->empty()) return nullptr;
        const bool exact = candidates->size() == 1 && !conflict;
        CertificateLink link{session.ref, method, exact ? "exact" : "ambiguous", role, {}, candidates->size()};
        if (conflict && files.size() == 1 && hashes.size() == 1 && files.front() != hashes.front()) {
            link.certificates = {files.front()->ref, hashes.front()->ref};
            link.candidates = 2;
        } else {
            for (const auto* candidate : *candidates) {
                if (link.certificates.size() == 8) break;
                link.certificates.push_back(candidate->ref);
            }
        }
        result.links.push_back(std::move(link));
        return exact ? candidates->front() : nullptr;
    }
};

bool sourceOrder(const TlsReference& a, const TlsReference& b) {
    return std::tie(a.source, a.line) < std::tie(b.source, b.line);
}

} // namespace

TlsAnalysis analyzeTls(TlsAnalysis result, const std::vector<std::string>& sourceScopes) {
    const auto ordered = [](const auto& a, const auto& b) {
        return a.time == b.time ? sourceOrder(a.ref, b.ref) : a.time < b.time;
    };
    std::sort(result.sessions.begin(), result.sessions.end(), ordered);
    std::sort(result.certificates.begin(), result.certificates.end(), ordered);
    CertificateLookup certificates;
    for (const auto& row : result.certificates) {
        const auto& scope = sourceScopes.at(row.ref.source);
        if (!row.fuid.empty()) certificates.index[key(scope, "fuid", row.fuid)].push_back(&row);
        if (const auto fingerprint = digest(row.fingerprint); !fingerprint.empty()) {
            certificates.index[key(scope, "fingerprint", fingerprint)].push_back(&row);
        }
        addCount(result.issuers, row.issuer);
    }
    const auto& settings = result.settings;
    std::map<std::pair<std::string, std::string>, Sessions> failed, invalid;
    struct Profile { std::string label; Sessions rows; std::set<std::string> names; };
    std::map<std::string, Profile> reuseProfiles, fingerprintProfiles;
    std::map<std::string, std::size_t> fingerprintBaseline;
    for (const auto& row : result.sessions) {
        const auto& scope = sourceScopes.at(row.ref.source);
        addCount(result.versions, row.version);
        addCount(result.ciphers, row.cipher);
        addCount(result.names, row.serverNameKey);
        addCount(result.clients, row.origin);
        addCount(result.servers, row.responder);
        addCount(result.validation, row.validation);
        if (result.certificates.empty()) addCount(result.issuers, row.issuer);
        ++result.sessionStates[row.established ? (*row.established ? "established" : "unsuccessful") : "unknown"];
        ++result.resumption[row.resumed ? (*row.resumed ? "resumed" : "not_resumed") : "unknown"];
        if (row.established && !*row.established && !row.origin.empty()) failed[{scope, row.origin}].push_back(&row);
        if (reportedFailure(row)) invalid[{scope, row.origin}].push_back(&row);
        const auto rank = versionRank(row.version);
        if (rank && rank < settings.minimumVersion) {
            finding(result, deprecated, row.version, rank, settings.minimumVersion, "below", {&row}, {});
        }

        for (const auto& [name, value] : {std::pair{"JA3", &row.ja3}, std::pair{"JA4", &row.ja4}}) {
            if (value->empty()) continue;
            const auto baseline = key(scope, name, {});
            ++fingerprintBaseline[baseline];
            auto& profile = fingerprintProfiles[key(baseline, name, *value)];
            profile.label = std::string(name) + " " + *value;
            profile.rows.push_back(&row);
            ++result.clientFingerprints[profile.label];
        }

        bool ambiguousLeaf = false;
        const auto chain = [&](const auto& fuids, const auto& hashes, bool server) -> const TlsCertificate* {
            const std::string empty;
            std::set<std::pair<std::string, std::string>> visited;
            const TlsCertificate* leaf = nullptr;
            for (std::size_t i = 0; i < std::max(fuids.size(), hashes.size()); ++i) {
                const auto& fuid = i < fuids.size() ? fuids[i] : empty;
                const auto& hash = i < hashes.size() ? hashes[i] : empty;
                if (!visited.emplace(fuid, hash).second) continue;
                const auto previousLinks = result.links.size();
                const auto* match = certificates.match(result, row, scope, fuid, hash,
                    server ? (i == 0 ? "server_leaf" : "server_chain") : "client_chain");
                if (i == 0) {
                    leaf = match;
                    if (server && result.links.size() > previousLinks) {
                        ambiguousLeaf = result.links.back().confidence == "ambiguous";
                    }
                }
            }
            return leaf;
        };
        const auto* leaf = chain(row.fuids, row.fingerprints, true);
        chain(row.clientFuids, row.clientFingerprints, false);
        auto fingerprint = !row.fingerprints.empty() ? digest(row.fingerprints.front()) : std::string{};
        if (leaf && !digest(leaf->fingerprint).empty()) fingerprint = digest(leaf->fingerprint);
        const auto fuid = row.fuids.empty() ? std::string{} : row.fuids.front();
        const auto identity = !fingerprint.empty() ? "fingerprint " + fingerprint
            : (!fuid.empty() && fuid != "-" ? "FUID " + fuid : std::string{});
        if (!identity.empty() && !ambiguousLeaf) {
            auto label = scope;
            if (const auto separator = label.find('\0'); separator != std::string::npos) {
                label.replace(separator, 1, " / ");
            }
            if (!label.empty()) label += " · ";
            ++result.certificateReuse[label + identity];
            if (!row.serverNameKey.empty()) {
                auto& profile = reuseProfiles[key(scope, "cert", identity)];
                profile.label = identity;
                if (profile.names.insert(row.serverNameKey).second) profile.rows.push_back(&row);
            }
        }
        if (leaf) {
            std::optional<std::pair<UtcInstant, UtcInstant>> outside;
            if (leaf->before && UtcInstant{row.time.seconds + settings.validityGrace, row.time.nanoseconds} < *leaf->before) {
                outside = {{row.time, *leaf->before}};
            }
            if (leaf->after && UtcInstant{leaf->after->seconds + settings.validityGrace, leaf->after->nanoseconds} < row.time) {
                outside = {{*leaf->after, row.time}};
            }
            if (outside) {
                const auto [first, last] = *outside;
                const auto seconds = last.seconds - first.seconds + (last.nanoseconds > first.nanoseconds ? 1 : 0);
                finding(result, invalidDates, identity, static_cast<std::size_t>(seconds), settings.validityGrace,
                        "above", {&row}, {}, leaf);
            }
        }
    }
    const auto windowFindings = [&](const auto& groups, unsigned threshold, const Rule& rule) {
        for (const auto& [identity, rows] : groups) {
            const auto best = strongestWindow(rows, settings.window, [](std::size_t, bool) {}, [](auto n) { return n; });
            if (best.value >= threshold) finding(result, rule, identity.second, best.value, threshold, "at_least", rows, best);
        }
    };
    windowFindings(failed, settings.failedSessions, unsuccessful);
    windowFindings(invalid, settings.validationFailures, validationFailure);
    for (const auto& entry : reuseProfiles) {
        const auto& profile = entry.second;
        const auto count = profile.names.size();
        if (count >= settings.reuseNames) {
            finding(result, reuse, profile.label, count, settings.reuseNames, "at_least",
                    profile.rows, {0, profile.rows.size() - 1, count});
        }
    }
    for (const auto& entry : fingerprintProfiles) {
        const auto& profile = entry.second;
        const auto& row = *profile.rows.front();
        const auto algorithm = profile.label.substr(0, 3);
        const auto baseline = fingerprintBaseline.at(key(sourceScopes.at(row.ref.source), algorithm, {}));
        const auto count = profile.rows.size();
        if (baseline >= settings.baseline && count <= settings.rareOccurrences) {
            finding(result, rare, profile.label, count, settings.rareOccurrences, "at_most",
                    profile.rows, {0, count - 1, count});
        }
    }
    std::stable_sort(result.findings.begin(), result.findings.end(), [](const auto& a, const auto& b) {
        return std::tie(a.first, a.rule) < std::tie(b.first, b.rule);
    });
    return result;
}
