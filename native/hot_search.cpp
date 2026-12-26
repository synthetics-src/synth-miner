// Reuse the enrolled reference solver's header, nonce, target and RandomX routines.
#include "solver.cpp"
#include <sstream>
#include <time.h>

static int64_t nanos(clockid_t clock) {
    timespec ts{};
    require(clock_gettime(clock, &ts) == 0, "clock unavailable");
    return int64_t(ts.tv_sec) * 1000000000 + ts.tv_nsec;
}

#include <sys/stat.h>
#include <unistd.h>
int main(int argc, char**) try {
    struct stat is{}, os{};
    if (argc != 1 || fstat(0,&is) || fstat(1,&os) || !S_ISFIFO(is.st_mode) || !S_ISFIFO(os.st_mode)) return 2;
    auto flags = randomx_get_flags() | RANDOMX_FLAG_SECURE;
    require((flags & RANDOMX_FLAG_JIT) != 0, "secure JIT unavailable");
    self_test(flags);
    std::optional<Digest> key;
    std::unique_ptr<Engine> engine;
    char row[502]{};
    while (std::cin.getline(row, sizeof row)) {
        auto n = std::cin.gcount() - 1;
        require(!std::cin.eof() && n > 0 && n <= 500, "invalid framing");
        std::string line(row, static_cast<size_t>(n));
        require(line.find(char(0)) == std::string::npos, "invalid byte");
        std::istringstream in(line);
        std::string op, first, difficulty, amount, extra;
        in >> op >> first;
        if (op == "epoch") {
            require(!(in >> extra), "unexpected epoch argument");
            auto next = decode<32>(first);
            if (key != next) {
                engine.reset();
                engine = std::make_unique<Engine>(flags, next.data(), next.size());
                key = next;
            }
            std::cout << "{\"ready\":true}" << std::endl;
            continue;
        }
        require(op == "search" && engine && (in >> difficulty >> amount) && !(in >> extra), "invalid search");
        auto h = decode<140>(first);
        auto bits = decode<4>(difficulty);
        require(std::equal(bits.rbegin(), bits.rend(), h.begin()+104), "incorrect target");
        auto target = expanded(bits);
        auto count = positive_decimal(amount);
        require(count <= 1024, "search too large");
        auto last = h;
        require(add_nonce(last, count-1), "nonce overflow");
        auto utc = nanos(CLOCK_REALTIME), begin = nanos(CLOCK_MONOTONIC);
        uint64_t tries = 0;
        bool found = false;
        Digest raw{};
        while (tries < count) {
            raw = engine->hash(h.data(), h.size());
            Digest c{};
            randomx_calculate_commitment(h.data(), h.size(), raw.data(), c.data());
            ++tries;
            if ((found = meets(c,target)) || tries == count) break;
            require(add_nonce(h,1), "nonce overflow");
        }
        auto end = nanos(CLOCK_MONOTONIC);
        std::cout << "{\"attempts\":" << tries << ",\"start_ns\":" << begin << ",\"end_ns\":" << end
                  << ",\"first_utc_ns\":" << utc << ",\"found\":" << (found?"true":"false")
                  << ",\"last_header\":\"" << hex(h) << "\",\"witness\":\"" << hex(raw) << "\"}" << std::endl;
    }
    return std::cin.eof() && !std::cin.bad() && !std::cin.gcount() ? 0 : 2;
} catch (const std::exception& e) {
    std::cerr << "Worker input unavailable." << std::endl;
    return 2;
}
