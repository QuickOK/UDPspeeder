// Feeds fec_decode_manager_t crafted shards: each case runs in a child process, so an abort fails that case only.
// Build and run: make -f test/decoder_bounds.mk
#include <sys/wait.h>
#include <unistd.h>

#include <random>

#include "../fec_manager.h"

static std::string shard(u32_t seq, int type, int x, int y, int idx, const std::string &body) {
    char h[8];
    write_u32(h, seq);
    h[4] = (char)type;
    h[5] = (char)x;
    h[6] = (char)y;
    h[7] = (char)idx;
    return std::string(h, 8) + body;
}
static std::string len_prefixed(const std::string &p) {
    char l[2];
    write_u16(l, (u16_t)p.size());
    return std::string(l, 2) + p;
}
struct decoder {
    fec_decode_manager_t m;
    std::vector<std::string> out;
    int put(const std::string &s) {
        std::vector<char> buf(buf_len, 0);
        memcpy(buf.data(), s.data(), s.size());
        int r = m.input(buf.data(), (int)s.size());
        int n, *lens;
        char **arr;
        m.output(n, arr, lens);
        for (int i = 0; i < n; i++) out.push_back(std::string(arr[i], lens[i]));
        return r;
    }
};
#define CHECK(c)                                          \
    do {                                                  \
        if (!(c)) {                                       \
            printf("    line %d: %s\n", __LINE__, #c);    \
            fflush(stdout);                               \
            _exit(1);                                     \
        }                                                 \
    } while (0)

// mode 0 group holding one packet: blob = u32 count, u16 len, bytes; split over x equal shards, plus y parity shards
static std::vector<std::string> mode0_group(u32_t seq, int x, int y, const std::string &pkt) {
    char n[4];
    write_u32(n, 1);
    std::string blob = std::string(n, 4) + len_prefixed(pkt);
    size_t each = (blob.size() + x - 1) / x;
    blob.resize(each * x, 0);
    std::vector<std::string> d;
    for (int i = 0; i < x; i++) d.push_back(blob.substr(i * each, each));
    for (int i = 0; i < y; i++) d.push_back(std::string(each, 0));
    std::vector<char *> p;
    for (auto &s : d) p.push_back(&s[0]);
    rs_encode2(x, x + y, p.data(), (int)each);
    std::vector<std::string> r;
    for (int i = 0; i < x + y; i++) r.push_back(shard(seq, 0, x, y, i, d[i]));
    return r;
}
// mode 1 group: data shards carry x=y=0, parity shards carry the real x and y
static std::vector<std::string> mode1_group(u32_t seq, const std::vector<std::string> &pkts, int y) {
    int x = (int)pkts.size();
    size_t mx = 0;
    std::vector<std::string> d;
    for (auto &p : pkts) d.push_back(len_prefixed(p)), mx = std::max(mx, d.back().size());
    std::vector<std::string> r;
    for (int i = 0; i < x; i++) r.push_back(shard(seq, 1, 0, 0, i, d[i]));
    for (auto &s : d) s.resize(mx, 0);
    for (int i = 0; i < y; i++) d.push_back(std::string(mx, 0));
    std::vector<char *> p;
    for (auto &s : d) p.push_back(&s[0]);
    rs_encode2(x, x + y, p.data(), (int)mx);
    for (int i = x; i < x + y; i++) r.push_back(shard(seq, 1, x, y, i, d[i]));
    return r;
}

static void mode0_out_of_range_index_is_refused() {
    decoder d;
    CHECK(d.put(shard(1, 0, 1, 0, 200, std::string(20, 'a'))) == -1);
    CHECK(d.put(shard(2, 0, 2, 1, 3, std::string(20, 'a'))) == -1);  // first index past the group
    CHECK(d.out.empty());
}
static void mode0_group_survives_a_stray_index() {
    decoder d;
    auto g = mode0_group(7, 2, 1, "hello mode zero");
    CHECK(d.put(g[0]) == 0);
    CHECK(d.put(shard(7, 0, 2, 1, 9, std::string(g[0].size() - 8, 'z'))) == -1);
    CHECK(d.put(g[2]) == 0);  // last valid index: parity recovers the missing shard
    CHECK(d.out.size() == 1 && d.out[0] == "hello mode zero");
}
static void mode1_parity_with_out_of_range_index_is_refused() {
    decoder d;
    CHECK(d.put(shard(1, 1, 1, 1, 2, len_prefixed("abcd"))) == -1);
    CHECK(d.out.empty());
}
static void mode1_stray_data_index_before_the_group_is_known() {
    decoder d;
    auto g = mode1_group(5, {"first", "second!"}, 1);
    CHECK(d.put(shard(5, 1, 0, 0, 77, len_prefixed("zz"))) == 0);  // group size not known yet
    d.out.clear();                                                 // decode_fast_send delivers a data shard at once
    CHECK(d.put(g[2]) == 0);                                       // parity gives the size; 77 is dropped
    CHECK(d.out.empty());
    CHECK(d.put(g[0]) == 0);
    CHECK(d.out.size() == 2 && d.out[0] == "first" && d.out[1] == "second!");
}
static void mode1_stray_data_index_after_the_group_is_known() {
    decoder d;
    auto g = mode1_group(5, {"first", "second!"}, 1);
    CHECK(d.put(g[2]) == 0);
    CHECK(d.put(shard(5, 1, 0, 0, 3, len_prefixed("zz"))) == -1);
    CHECK(d.out.empty());
    CHECK(d.put(g[1]) == 0);
    CHECK(d.out.size() == 2 && d.out[0] == "first" && d.out[1] == "second!");
}
static void oversized_blob_length_is_refused() {
    decoder d;
    for (int i = 0; i < 12; i++) {
        std::string body(3500, 'b');
        if (i == 0) {
            write_u32(&body[0], 1);
            write_u16(&body[4], 40000);
        }
        d.put(shard(3, 0, 12, 0, i, body));
    }
    CHECK(d.out.empty());
}
static void random_shards_never_abort() {
    for (int round = 0; round < 2; round++) {
        decoder d;
        std::mt19937 r(20261212 + round);
        for (int i = 0; i < 300000; i++) {
            int type = r() % 2, x = r() % 5, y = r() % 4, idx = r() % 12;
            if (r() % 50 == 0) x = r() % 256, y = r() % 256, idx = r() % 256;
            std::string body(r() % 3 ? 24 : r() % 60, 0);
            for (auto &c : body) c = (char)r();
            if (type == 1 && body.size() >= 2 && r() % 4) write_u16(&body[0], (u16_t)(body.size() - 2));
            if (type == 0 && body.size() >= 6 && r() % 2) write_u32(&body[0], r() % 4), write_u16(&body[4], r() % 30);
            d.put(shard(i / 6, type, x, y, idx, body));
            d.out.clear();
        }
    }
}

int main() {
    log_level = log_never;
    struct {
        const char *name;
        void (*fn)();
    } cases[] = {
#define C(f) {#f, f}
        C(mode0_out_of_range_index_is_refused), C(mode0_group_survives_a_stray_index),
        C(mode1_parity_with_out_of_range_index_is_refused), C(mode1_stray_data_index_before_the_group_is_known),
        C(mode1_stray_data_index_after_the_group_is_known), C(oversized_blob_length_is_refused),
        C(random_shards_never_abort)};
    int bad = 0;
    for (auto &c : cases) {
        fflush(stdout);
        pid_t p = fork();
        if (p == 0) {
            c.fn();
            fflush(stdout);
            _exit(0);
        }
        int st = 0;
        waitpid(p, &st, 0);
        bool ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
        bad += !ok;
        printf("%s %s%s\n", ok ? "PASS" : "FAIL", c.name, WIFSIGNALED(st) ? " (killed by a signal)" : "");
    }
    return bad != 0;
}
