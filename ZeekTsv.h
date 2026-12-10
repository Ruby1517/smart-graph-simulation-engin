#pragma once

#include <cstddef>
#include <functional>
#include <initializer_list>
#include <map>
#include <optional>
#include <string>
#include <vector>

class EvidenceSnapshot;

struct ZeekTsvRow {
    std::size_t line;
    const std::map<std::string, std::size_t>& columns;
    const std::vector<std::string>& fields;
    const std::string& unset;
    const std::string& empty;
    char vectorSeparator;

    std::string get(const char* name) const;
    std::optional<unsigned> port(const char* name) const;
    std::vector<std::string> list(const char* name) const;
};

void readZeekTsv(const EvidenceSnapshot& snapshot, const char* protocol,
                 std::initializer_list<const char*> required,
                 const std::function<void(const ZeekTsvRow&)>& consume,
                 const std::function<void(const std::map<std::string, std::size_t>&)>& checkHeader = {});
std::string zeekAddress(const std::string& value);
