#pragma once

#include "CorrelationEngine.h"

#include <nlohmann/json.hpp>
#include <iosfwd>

nlohmann::json correlationJson(const CorrelationResult& result);
void writeCorrelationText(std::ostream& output, const CorrelationResult& result);
