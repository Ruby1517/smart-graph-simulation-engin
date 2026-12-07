#pragma once

#include "Timestamp.h"

#include <cstddef>
#include <map>
#include <string>
#include <vector>

class EvidenceSnapshot;

struct DnsObservation {
    std::size_t line;
    UtcInstant time;
    std::string timestamp, source, resolver, query, domain, type, response;
    std::vector<std::string> answers, ttls;
};

struct DnsSettings {
    int window = 60;
    int rate = 100;
    int failures = 10;
    int subdomains = 20;
    int labelLength = 18;
    int labelDigits = 4;
    int lowTtl = 30;
    int changingAddresses = 4;
    int txt = 10;
};

struct DnsFinding {
    std::string rule, source, resolver, domain, metric, benign;
    std::size_t value, threshold;
    UtcInstant first, last;
    std::vector<std::size_t> lines;
};

struct DnsAnalysis {
    DnsSettings settings;
    // The runner supplies a single DNS source at index zero.
    std::vector<DnsObservation> observations;
    std::vector<DnsFinding> findings;
    std::map<std::string, std::size_t> hosts, responses, domains, types;
};

std::vector<DnsObservation> readDnsSnapshot(const EvidenceSnapshot& snapshot);
DnsAnalysis analyzeDns(std::vector<DnsObservation> observations, DnsSettings settings = {});
