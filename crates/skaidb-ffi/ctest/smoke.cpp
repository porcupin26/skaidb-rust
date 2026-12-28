// libskaidb C++ smoke test: the RAII layer over the same ground the C test
// covers — connect, DDL, prepared statements with typed parameters, a
// batch, range-for over results and streams, a pipeline with an inline
// error, values, and the pools (plain and balanced). Run by ctest/run.sh.
#include "skaidb.hpp"

#include <cstdlib>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#define ASSERT(cond)                                                                       \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::cerr << __FILE__ << ':' << __LINE__ << ": assertion failed: " #cond "\n"; \
            std::exit(1);                                                                  \
        }                                                                                  \
    } while (0)

static std::string env_or(const char *name, const char *dflt) {
    const char *v = std::getenv(name);
    return v && *v ? v : dflt;
}

int main() {
    const std::string endpoint = env_or("SKAIDB_ENDPOINT", "127.0.0.1:7000");
    const std::string user = env_or("SKAIDB_USER", "admin");
    const std::string password = env_or("SKAIDB_PASSWORD", "");

    auto c = skaidb::Client::connect(endpoint, user, password);
    ASSERT(!c.endpoint().empty());
    c.set_consistency(skaidb::Consistency::Quorum);
    c.execute("DROP TABLE IF EXISTS cppffi_smoke");
    ASSERT(c.execute("CREATE TABLE cppffi_smoke (PRIMARY KEY (id))").kind() == skaidb::Kind::Ddl);

    // Errors are exceptions carrying the status.
    try {
        c.execute("SELEC nonsense");
        ASSERT(false);
    } catch (const skaidb::Error &e) {
        ASSERT(e.status() == SKAIDB_ERR_SERVER);
        ASSERT(std::string(e.what()).size() > 0);
    }
    try {
        c.use_database("no_such_db_cppffi");
        ASSERT(false);
    } catch (const skaidb::Error &) {
    }
    ASSERT(c.execute("SELECT count(*) FROM cppffi_smoke")[0][0].as_int() == 0);

    // Prepared statement with typed parameters, then a batch.
    auto ins = c.prepare("INSERT INTO cppffi_smoke (id, name, score, ok, ts, tags, doc) VALUES (?, ?, ?, ?, ?, ?, ?)");
    ASSERT(ins.params() == 7);
    auto r = c.execute(ins, {1, "one", 1.5, true, skaidb::Value::timestamp(1700000000000LL),
                             skaidb::Value::array({"a", "b"}), skaidb::Value::document({{"n", 1}, {"s", "x"}})});
    ASSERT(r.kind() == skaidb::Kind::Mutation && r.affected() == 1);
    std::vector<std::vector<skaidb::Value>> rows;
    for (int i = 2; i <= 4; ++i)
        rows.push_back({i, "n" + std::to_string(i), i * 1.0, false, skaidb::Value::timestamp(0),
                        skaidb::Value::array({}), skaidb::Value::document({})});
    ASSERT(c.execute_batch(ins, rows) == 3);
    // Closed, a statement gives its place on the server back (256 a
    // connection): three hundred pass through one.
    c.close(std::move(ins));
    for (int i = 0; i < 300; ++i) {
        auto st = c.prepare("UPDATE cppffi_smoke SET score = ? WHERE id = " + std::to_string(1000 + i));
        ASSERT(st.params() == 1);
        c.close(std::move(st));
    }

    // Read back: range-for, indexing, accessors.
    auto sel = c.execute("SELECT id, name, score, ok, ts, tags, doc FROM cppffi_smoke ORDER BY id");
    ASSERT(sel.kind() == skaidb::Kind::Rows && sel.row_count() == 4 && sel.column_name(1) == "name");
    ASSERT(sel.columns().size() == 7);
    std::int64_t sum = 0;
    for (skaidb::Row row : sel) sum += row[0].as_int();
    ASSERT(sum == 10);
    ASSERT(sel[0][1].as_string() == "one");
    ASSERT(sel[0][2].as_float() == 1.5);
    ASSERT(sel[0][3].as_bool());
    ASSERT(sel[0][4].type() == skaidb::Type::Timestamp && sel[0][4].as_timestamp() == 1700000000000LL);
    ASSERT(sel[0][5].type() == skaidb::Type::Array && sel[0][5].size() == 2 && sel[0][5][1].as_string() == "b");
    ASSERT(sel[0][6].get("n").as_int() == 1 && sel[0][6].key(1) == "s");
    ASSERT(sel[0][6].json() == "{\"n\":1,\"s\":\"x\"}");
    ASSERT(!sel[0][9] && sel[0][9].is_null());
    skaidb::Value copy = skaidb::Value::copy(sel[0][6]);
    ASSERT(copy.get("s").as_string() == "x");
    try {
        sel[0].at(9);
        ASSERT(false);
    } catch (const std::out_of_range &) {
    }

    // Pipeline: an inline error does not throw.
    auto rs = c.pipeline({"SELECT count(*) FROM cppffi_smoke", "SELECT * FROM no_such_table_cppffi",
                          "SELECT id FROM cppffi_smoke WHERE id = 3"});
    ASSERT(rs.size() == 3);
    ASSERT(rs[0][0][0].as_int() == 4);
    ASSERT(rs[1].is_error() && !rs[1].error().empty());
    ASSERT(rs[2][0][0].as_int() == 3);
    std::size_t errors = 0;
    for (skaidb::ResultView v : rs) errors += v.is_error() ? 1 : 0;
    ASSERT(errors == 1);

    // Streams: range-for, and an abandoned stream drained on destruction.
    sum = 0;
    std::size_t seen = 0;
    for (const skaidb::Row &row : c.query_stream("SELECT id FROM cppffi_smoke ORDER BY id")) {
        sum += row[0].as_int();
        ++seen;
    }
    ASSERT(seen == 4 && sum == 10);
    {
        auto st = c.query_stream("SELECT id, name FROM cppffi_smoke");
        ASSERT(st.column_count() == 2 && st.columns()[1] == "name");
        auto first = st.next();
        ASSERT(first && first->size() == 2);
    }
    ASSERT(c.execute("SELECT count(*) FROM cppffi_smoke")[0][0].as_int() == 4);
    // The search wait: a write answers once its rows are searchable.
    c.execute("DROP TABLE IF EXISTS cppffi_sw");
    c.execute("CREATE TABLE cppffi_sw (PRIMARY KEY (id))");
    c.execute("CREATE SEARCH INDEX cppffi_sw_fts ON cppffi_sw (body) WITH (refresh_ms = 3600000)");
    c.set_search_wait(true);
    c.execute("INSERT INTO cppffi_sw (id, body) VALUES (1, 'quokka')");
    ASSERT(c.execute("SELECT count(*) FROM cppffi_sw WHERE MATCH(body, 'quokka')")[0][0].as_int() == 1);
    c.set_search_wait(false);
    c.execute("DROP TABLE cppffi_sw");
    // A CALL whose body EMITs is answered with every set in one frame, even
    // when streamed: the stream starts on the first set, next_set() walks
    // the rest.
    c.execute("DROP PROCEDURE IF EXISTS cppffi_report");
    c.execute("CREATE PROCEDURE cppffi_report(lo INT) BEGIN "
              "EMIT SELECT id FROM cppffi_smoke WHERE id >= lo ORDER BY id; "
              "SELECT count(*) AS n FROM cppffi_smoke; END");
    {
        auto st = c.query_stream("CALL cppffi_report(3)");
        std::vector<std::string> walked;
        do {
            std::string set = st.column_name(0) + ":";
            for (const skaidb::Row &row : st) set += std::to_string(row[0].as_int());
            walked.push_back(set);
        } while (st.next_set());
        ASSERT(walked.size() == 2 && walked[0] == "id:34" && walked[1] == "n:4");
    }
    c.execute("DROP PROCEDURE cppffi_report");
    ASSERT(c.execute("SELECT count(*) FROM cppffi_smoke")[0][0].as_int() == 4);

    // Values.
    ASSERT(skaidb::Value::decimal("12.50").str() == "12.50");
    ASSERT(skaidb::Value::uuid("123e4567-e89b-12d3-a456-426614174000").str() ==
           "123e4567-e89b-12d3-a456-426614174000");
    try {
        skaidb::Value::uuid("nope");
        ASSERT(false);
    } catch (const skaidb::Error &) {
    }
    auto j = skaidb::Value::from_json("{\"a\":[1,2,{\"b\":true}]}");
    ASSERT(j.get("a")[2].get("b").as_bool());
    skaidb::Value moved = std::move(j);
    ASSERT(moved.get("a").size() == 3 && !j);
    std::vector<std::uint8_t> raw{1, 2, 3};
    ASSERT(skaidb::Value::bytes(raw).as_bytes() == raw);
    ASSERT(skaidb::Value(nullptr).is_null() && skaidb::Value().is_null());
    ASSERT(skaidb::Value(std::string_view("sv")).as_string_view() == "sv");

    // The pool.
    skaidb::Pool pool(2, {endpoint}, user, password);
    {
        auto lease = pool.acquire();
        ASSERT(lease->execute("SELECT count(*) FROM cppffi_smoke")[0][0].as_int() == 4);
    }
    ASSERT(pool.idle_len() == 1);
    ASSERT(pool.with([](skaidb::Client &cl) {
        return cl.execute("SELECT count(*) FROM cppffi_smoke")[0][0].as_int();
    }) == 4);
    ASSERT(pool.members().empty());

    // The balanced pool against one standalone server: discovery finds no
    // other member (SHOW ENDPOINTS answers no rows) and keeps the seed.
    skaidb::PoolOptions opts;
    opts.maxsize = 2;
    opts.load_balancing = skaidb::LoadBalancing::LeastLatency;
    opts.discover = true;
    opts.read_your_writes = std::chrono::seconds(2);
    auto balanced = skaidb::Pool::balanced({endpoint}, user, password, opts);
    ASSERT(balanced.with("alice", [](skaidb::Client &cl) {
        return cl.execute("UPDATE cppffi_smoke SET name = 'four' WHERE id = 4").kind();
    }) == skaidb::Kind::Mutation);
    {
        auto lease = balanced.acquire("alice");
        ASSERT(lease->execute("SELECT count(*) FROM cppffi_smoke")[0][0].as_int() == 4);
        auto ms = balanced.members();
        ASSERT(ms.size() == 1 && ms[0].endpoint == endpoint && ms[0].seed && !ms[0].canonical);
        ASSERT(ms[0].state == "ready" && ms[0].in_use == 1 && ms[0].latency_ms && *ms[0].latency_ms >= 0);
    }
    ASSERT(balanced.idle_len() == 1 && balanced.members()[0].idle == 1);
    try {
        skaidb::PoolOptions bad;
        bad.eject_errors = 0;
        skaidb::Pool::balanced({endpoint}, user, password, bad);
        ASSERT(false);
    } catch (const skaidb::Error &e) {
        ASSERT(e.status() == SKAIDB_ERR_INVALID);
    }

    // Transactions: the helper commits, runs again on a conflict, throws
    // the conflict after its attempts, and rolls back a body that threw.
    {
        auto other = skaidb::Client::connect(endpoint, user, password);
        c.execute("DROP TABLE IF EXISTS cppffi_txn");
        c.execute("CREATE TABLE cppffi_txn (PRIMARY KEY (id))");
        c.execute("INSERT INTO cppffi_txn (id, n) VALUES (1, 0)");
        auto n = [&] { return c.execute("SELECT n FROM cppffi_txn WHERE id = 1")[0][0].as_int(); };
        int runs = 0;
        c.transaction([&](skaidb::Client &tx) {
            runs++;
            tx.execute("UPDATE cppffi_txn SET n = n + 1 WHERE id = 1");
            if (runs == 1) other.execute("UPDATE cppffi_txn SET n = n + 10 WHERE id = 1");
        });
        ASSERT(runs == 2 && n() == 11);
        runs = 0;
        try {
            c.transaction(
                [&](skaidb::Client &tx) {
                    runs++;
                    tx.execute("UPDATE cppffi_txn SET n = n + 1 WHERE id = 1");
                    other.execute("UPDATE cppffi_txn SET n = n + 10 WHERE id = 1");
                },
                2);
            ASSERT(false);
        } catch (const skaidb::TransactionConflict &e) {
            ASSERT(e.status() == SKAIDB_ERR_SERVER);
            ASSERT(std::string(e.what()).find("transaction conflict:") != std::string::npos);
        }
        ASSERT(runs == 2 && n() == 31);
        try {
            c.transaction([&](skaidb::Client &tx) {
                tx.execute("UPDATE cppffi_txn SET n = n + 1000 WHERE id = 1");
                throw std::domain_error("boom");
            });
            ASSERT(false);
        } catch (const std::domain_error &) {
        }
        ASSERT(n() == 31);
        // By hand: the conflict is its own type, and still an Error.
        c.execute("BEGIN");
        c.execute("UPDATE cppffi_txn SET n = n + 1 WHERE id = 1");
        other.execute("UPDATE cppffi_txn SET n = n + 10 WHERE id = 1");
        try {
            c.execute("COMMIT");
            ASSERT(false);
        } catch (const skaidb::Error &e) {
            ASSERT(dynamic_cast<const skaidb::TransactionConflict *>(&e) != nullptr);
            ASSERT(dynamic_cast<const skaidb::OutcomeUnknown *>(&e) == nullptr);
        }
        c.execute("ROLLBACK"); // nothing open: nothing to discard
        ASSERT(n() == 41);
        c.execute("DROP TABLE cppffi_txn");
    }

    c.execute("DROP TABLE cppffi_smoke");
    std::cout << "C++ smoke: OK (libskaidb " << skaidb::version() << ")\n";
    return 0;
}
