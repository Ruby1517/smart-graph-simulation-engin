#include "DnsAnalysis.h"

#include <arpa/inet.h>

#include <algorithm>
#include <set>
#include <tuple>
#include <utility>

namespace {

using Rows = std::vector<const DnsObservation*>;
using Counts = std::map<std::string, std::size_t>;

struct Window {
    std::size_t begin = 0, end = 0, value = 0;
};

void update(Counts& counts, const std::string& key, bool add) {
    if (add) {
        ++counts[key];
    } else if (auto it = counts.find(key); --it->second == 0) {
        counts.erase(it);
    }
}

template <typename Change, typename Score>
Window strongestWindow(const Rows& rows, int seconds, Change change, Score score) {
    Window best;
    std::size_t begin = 0;
    for (std::size_t end = 0; end < rows.size(); ++end) {
        change(end, true);
        while (UtcInstant{rows[begin]->time.seconds + seconds, rows[begin]->time.nanoseconds} < rows[end]->time) {
            change(begin++, false);
        }
        const auto value = score(end + 1 - begin);
        if (value > best.value) best = {begin, end, value};
    }
    return best;
}

void emit(DnsAnalysis& result, const Rows& rows, Window window, int threshold,
          const char* rule, const char* metric, const char* benign,
          const std::string& domain = {}, const std::string& resolver = {}) {
    if (window.value < static_cast<std::size_t>(threshold)) return;
    DnsFinding finding{rule, rows[window.begin]->source, resolver, domain, metric, benign,
        window.value, static_cast<std::size_t>(threshold),
        rows[window.begin]->time, rows[window.end]->time, {}};
    for (auto i = window.begin; i <= window.end && finding.lines.size() < 7; ++i) {
        finding.lines.push_back(rows[i]->line);
    }
    if (window.end - window.begin >= 7) finding.lines.push_back(rows[window.end]->line);
    result.findings.push_back(std::move(finding));
}

std::string suffix(const std::string& domain) {
    const auto last = domain.rfind('.');
    if (last == std::string::npos || last == 0) return {};
    const auto previous = domain.rfind('.', last - 1);
    return previous == std::string::npos || previous == 0 ? std::string{} : domain.substr(previous + 1);
}

std::size_t dgaLabel(const std::string& domain, int minimumDigits) {
    const auto dot = domain.find('.');
    if (dot == std::string::npos) return 0;
    if (dot > 63) return 0;
    const auto label = domain.substr(0, dot);
    std::size_t digits = 0;
    for (const char c : label) {
        if (c >= '0' && c <= '9') ++digits;
        else if (c < 'a' || c > 'z') return 0;
    }
    return digits >= static_cast<std::size_t>(minimumDigits) && digits < label.size() ? label.size() : 0;
}

struct AnswerSet {
    std::string signature;
    std::set<std::string> lowTtl;
};

bool withinTtl(const std::string& ttl, int maximumTtl) {
    if (ttl.empty() || ttl.front() < '0' || ttl.front() > '9') return false;
    const auto integer = std::stoull(ttl);
    const auto dot = ttl.find('.');
    const bool fractional = dot != std::string::npos && ttl.find_first_not_of('0', dot + 1) != std::string::npos;
    const auto maximum = static_cast<unsigned int>(maximumTtl);
    return integer < maximum || (integer == maximum && !fractional);
}

AnswerSet ipAnswers(const DnsObservation& record, int maximumTtl) {
    AnswerSet result;
    if (record.response != "NOERROR" || record.answers.size() != record.ttls.size()) return result;
    std::set<std::string> addresses;
    for (std::size_t i = 0; i < record.answers.size(); ++i) {
        unsigned char bytes[16];
        char canonical[INET6_ADDRSTRLEN];
        for (const int family : {AF_INET, AF_INET6}) {
            if (inet_pton(family, record.answers[i].c_str(), bytes) == 1 &&
                inet_ntop(family, bytes, canonical, sizeof(canonical))) {
                addresses.insert(canonical);
                if (withinTtl(record.ttls[i], maximumTtl)) result.lowTtl.insert(canonical);
                break;
            }
        }
    }
    for (const auto& address : addresses) result.signature += address + " ";
    return result;
}

} // namespace

DnsAnalysis analyzeDns(std::vector<DnsObservation> observations, DnsSettings settings) {
    std::sort(observations.begin(), observations.end(), [](const auto& a, const auto& b) {
        return a.time == b.time ? a.line < b.line : a.time < b.time;
    });
    DnsAnalysis result{settings, std::move(observations), {}, {}, {}, {}, {}};
    std::map<std::string, Rows> byHost, failed, txt;
    std::map<std::pair<std::string, std::string>, Rows> subdomains;
    std::map<std::tuple<std::string, std::string, std::string>, Rows> rotation;
    std::map<std::size_t, AnswerSet> ipAnswersByLine;
    std::set<std::pair<std::string, std::string>> flaggedNames;

    for (const auto& record : result.observations) {
        ++result.hosts[record.source];
        ++result.responses[record.response];
        ++result.types[record.type.empty() ? "UNKNOWN" : record.type];
        if (record.domain.empty()) continue;
        ++result.domains[record.domain];
        byHost[record.source].push_back(&record);
        if (record.response != "NOERROR" && record.response != "NO_RESPONSE_CODE") {
            failed[record.source].push_back(&record);
        }
        if (record.type == "TXT") txt[record.source].push_back(&record);
        if (const auto parent = suffix(record.domain); !parent.empty()) {
            subdomains[{record.source, parent}].push_back(&record);
        }
        const auto length = dgaLabel(record.domain, settings.labelDigits);
        if (length >= static_cast<std::size_t>(settings.labelLength) &&
            flaggedNames.emplace(record.source, record.domain).second) {
            emit(result, {&record}, {0, 0, length}, settings.labelLength, "dga_like_name",
                 "first-label length in characters", "Generated service names and tracking identifiers can have similar labels.",
                 record.domain);
        }
        auto answers = ipAnswers(record, settings.lowTtl);
        if (!answers.lowTtl.empty()) {
            ipAnswersByLine.emplace(record.line, std::move(answers));
            rotation[{record.source, record.resolver, record.domain}].push_back(&record);
        }
    }

    const auto countRows = [&](const auto& groups, int threshold, const char* rule, const char* metric, const char* benign) {
        for (const auto& [host, rows] : groups) {
            const auto window = strongestWindow(rows, settings.window, [](std::size_t, bool) {},
                                                [](std::size_t count) { return count; });
            emit(result, rows, window, threshold, rule, metric, benign);
        }
    };
    countRows(byHost, settings.rate, "high_query_rate", "query records",
              "Busy recursive resolvers, startup bursts, and monitoring can generate high rates.");
    countRows(failed, settings.failures, "repeated_failures", "failure responses",
              "Typos, search suffixes, or a DNS outage can cause repeated failures.");
    countRows(txt, settings.txt, "unusual_txt_activity", "TXT query records",
              "Email authentication, service discovery, and domain verification can use frequent TXT lookups.");

    for (const auto& group : subdomains) {
        const auto& key = group.first;
        const auto& rows = group.second;
        Counts distinct;
        const auto window = strongestWindow(rows, settings.window, [&](std::size_t i, bool add) {
            update(distinct, rows[i]->domain, add);
        }, [&](std::size_t) { return distinct.size(); });
        emit(result, rows, window, settings.subdomains, "distinct_subdomains", "distinct subdomains",
             "Customer-specific hosts, service discovery, and cache-busting can produce many names.", key.second);
    }

    for (const auto& group : rotation) {
        const auto& key = group.first;
        const auto& rows = group.second;
        Counts addresses, answerSets;
        const auto window = strongestWindow(rows, settings.window, [&](std::size_t i, bool add) {
            const auto& answers = ipAnswersByLine.at(rows[i]->line);
            for (const auto& address : answers.lowTtl) update(addresses, address, add);
            update(answerSets, answers.signature, add);
        }, [&](std::size_t) { return answerSets.size() >= 2 ? addresses.size() : 0; });
        emit(result, rows, window, settings.changingAddresses, "low_ttl_answer_rotation",
             "distinct low-TTL IP answers", "CDNs, failover, and load balancing can use low TTLs and changing answers.",
             std::get<2>(key), std::get<1>(key));
    }
    return result;
}
