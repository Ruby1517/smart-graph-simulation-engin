#pragma once

#include "TlsAnalysis.h"

#include <nlohmann/json.hpp>
#include <iosfwd>

void addTlsReport(nlohmann::json& report, const TlsAnalysis& analysis);
void writeTlsReport(std::ostream& output, const TlsAnalysis& analysis);
