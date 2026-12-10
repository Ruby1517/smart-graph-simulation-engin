#pragma once

#include "Timestamp.h"

#include <cstddef>

struct Window {
    std::size_t begin = 0, end = 0, value = 0;
};

inline bool beyondWindow(UtcInstant first, UtcInstant last, int seconds) {
    return UtcInstant{first.seconds + seconds, first.nanoseconds} < last;
}

template <typename Rows, typename Change, typename Score>
Window strongestWindow(const Rows& rows, int seconds, Change change, Score score) {
    Window best;
    std::size_t begin = 0;
    for (std::size_t end = 0; end < rows.size(); ++end) {
        change(end, true);
        while (beyondWindow(rows[begin]->time, rows[end]->time, seconds)) {
            change(begin++, false);
        }
        const auto value = score(end + 1 - begin);
        if (value > best.value) best = {begin, end, value};
    }
    return best;
}

