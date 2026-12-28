//! pgbench-style workloads over skaidb's native protocol: the statements
//! and key distributions of the pgbench scripts a PostgreSQL-port run
//! uses, each prepared once per connection and bound per run, one
//! persistent connection per client, every connection opened (and
//! authenticated) before the timed window.
//!
//! Usage:
//!   workloads <addr> <user> <password-file> <database> <script> <clients> <secs>
//!   script = sel | idx | rng | upd | ins | own | tpcb
//!
//! The tables are pgbench's: `accounts` (`aid` 1..=1,000,000, an indexed
//! `ref` = aid × 7919 mod 1,000,003), `tellers` (`tid` 1..=100),
//! `branches` (`bid` 1..=10) and `history`. A transaction (`own`, `tpcb`)
//! refused at its COMMIT as a conflict runs again from its `BEGIN` with
//! the same keys, at most 50 tries in all — pgbench's `--max-tries=50`.
//! (Native-protocol sessions take no row locks, so no deadlock is ever
//! reported to them: a conflict is the only refusal worth a retry.) Any
//! other error rolls the transaction back, counts as failed, and the
//! client pauses a millisecond before its next run.
//!
//! Prints one line:
//!   RESULT <script> c=<clients> nat <tps> avg_ms=… p99_ms=… retried=… failed=… miss=… client_cores=…
//! `miss` counts runs whose statement found or changed no row — a range
//! aggregate that counted none included (a key or type mismatch would make
//! a run look cheap); `client_cores` is this process's CPU over the window,
//! to tell a busy client from a slow server. A client that cannot connect,
//! select the database or prepare its statements ends the program before
//! the window starts.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use skaidb::{Client, DriverError, Prepared, Response, Value};

const ACCOUNTS: i64 = 1_000_000;
const TELLERS: i64 = 100;
const BRANCHES: i64 = 10;
const MAX_TRIES: u32 = 50;

const SEL: &str = "SELECT abalance FROM accounts WHERE aid = ?";
const IDX: &str = "SELECT aid AS found FROM accounts WHERE ref = ?";
const RNG: &str = "SELECT count(*) AS c, sum(abalance) AS s FROM accounts WHERE aid >= ? AND aid < ?";
const UPD: &str = "UPDATE accounts SET abalance = abalance + ? WHERE aid = ?";
const INS: &str = "INSERT INTO history (hid, tid, bid, aid, delta, mtime) VALUES (?, ?, ?, ?, ?, now())";
const INS_OWN: &str = "INSERT INTO history (hid, tid, bid, aid, delta, mtime) VALUES (?, 1, 1, ?, ?, now())";
const UPD_TELLER: &str = "UPDATE tellers SET tbalance = tbalance + ? WHERE tid = ?";
const UPD_BRANCH: &str = "UPDATE branches SET bbalance = bbalance + ? WHERE bid = ?";

/// The statements a script prepares, in the order [`run_once`] uses them.
fn statements(script: &str) -> &'static [&'static str] {
    match script {
        "sel" => &[SEL],
        "idx" => &[IDX],
        "rng" => &[RNG],
        "upd" => &[UPD],
        "ins" => &[INS],
        "own" => &[UPD, INS_OWN],
        "tpcb" => &[UPD, SEL, UPD_TELLER, UPD_BRANCH, INS],
        _ => &[],
    }
}

/// splitmix64: per-thread, no shared state.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `lo..=hi`, as pgbench's `random(lo, hi)`.
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + (self.next() % (hi - lo + 1) as u64) as i64
    }
}

/// The keys of one run of a script, drawn once: a transaction that is run
/// again uses the same ones.
struct Keys {
    aid: i64,
    delta: i64,
    hid: i64,
    tid: i64,
    bid: i64,
}

impl Keys {
    fn draw(r: &mut Rng) -> Keys {
        Keys {
            hid: r.range(1, 9_000_000_000_000_000),
            aid: r.range(1, ACCOUNTS),
            tid: r.range(1, TELLERS),
            bid: r.range(1, BRANCHES),
            delta: r.range(-5000, 5000),
        }
    }
}

#[derive(Default)]
struct Stats {
    done: u64,
    retried: u64,
    failed: u64,
    miss: u64,
    latencies_us: Vec<u32>,
    first_error: Option<String>,
}

/// Whether a response found or changed what the statement is for: one row
/// back from a read, one row affected by a write.
fn hit(resp: &Response) -> bool {
    match resp {
        Response::Rows { rows, .. } => !rows.is_empty(),
        Response::Mutation { affected } => *affected >= 1,
        _ => false,
    }
}

/// Whether a range aggregate counted any row: `count(*)` answers one row
/// even over nothing, so [`hit`] cannot tell.
fn counted(resp: &Response) -> bool {
    match resp {
        Response::Rows { rows, .. } => matches!(rows.first().and_then(|r| r.first()), Some(Value::Int(n)) if *n > 0),
        _ => false,
    }
}

fn run_checked(
    c: &mut Client,
    stmt: &mut Prepared,
    params: &[Value],
    check: fn(&Response) -> bool,
    miss: &mut u64,
) -> Result<(), DriverError> {
    let resp = c.execute_prepared(stmt, params)?;
    if !check(&resp) {
        *miss += 1;
    }
    Ok(())
}

fn run_statement(c: &mut Client, stmt: &mut Prepared, params: &[Value], miss: &mut u64) -> Result<(), DriverError> {
    run_checked(c, stmt, params, hit, miss)
}

/// One run of a single-statement script.
fn run_once(c: &mut Client, script: &str, p: &mut [Prepared], r: &mut Rng, miss: &mut u64) -> Result<(), DriverError> {
    let k = Keys::draw(r);
    match script {
        "sel" => run_statement(c, &mut p[0], &[Value::Int(k.aid)], miss),
        "idx" => run_statement(c, &mut p[0], &[Value::Int((k.aid * 7919) % 1_000_003)], miss),
        "rng" => {
            let a = r.range(1, 999_900);
            run_checked(c, &mut p[0], &[Value::Int(a), Value::Int(a + 100)], counted, miss)
        }
        "upd" => run_statement(c, &mut p[0], &[Value::Int(k.delta), Value::Int(k.aid)], miss),
        "ins" => run_statement(
            c,
            &mut p[0],
            &[Value::Int(k.hid), Value::Int(k.tid), Value::Int(k.bid), Value::Int(k.aid), Value::Int(k.delta)],
            miss,
        ),
        other => unreachable!("not a single-statement script: {other}"),
    }
}

/// The statements of a transaction script between its BEGIN and COMMIT.
fn txn_body(c: &mut Client, script: &str, p: &mut [Prepared], k: &Keys, miss: &mut u64) -> Result<(), DriverError> {
    let (aid, delta) = (Value::Int(k.aid), Value::Int(k.delta));
    match script {
        "own" => {
            run_statement(c, &mut p[0], &[delta.clone(), aid.clone()], miss)?;
            run_statement(c, &mut p[1], &[Value::Int(k.hid), aid, delta], miss)
        }
        "tpcb" => {
            run_statement(c, &mut p[0], &[delta.clone(), aid.clone()], miss)?;
            run_statement(c, &mut p[1], std::slice::from_ref(&aid), miss)?;
            run_statement(c, &mut p[2], &[delta.clone(), Value::Int(k.tid)], miss)?;
            run_statement(c, &mut p[3], &[delta.clone(), Value::Int(k.bid)], miss)?;
            run_statement(
                c,
                &mut p[4],
                &[Value::Int(k.hid), Value::Int(k.tid), Value::Int(k.bid), aid, delta],
                miss,
            )
        }
        other => unreachable!("not a transaction script: {other}"),
    }
}

/// One run of a transaction script, run again on a conflict.
/// `Ok(retries)`, or the error that ended it.
fn run_txn(c: &mut Client, script: &str, p: &mut [Prepared], r: &mut Rng, miss: &mut u64) -> Result<u64, DriverError> {
    let k = Keys::draw(r);
    let mut tries = 0u32;
    loop {
        tries += 1;
        let mut missed = 0u64;
        c.execute("BEGIN")?;
        c.pin_transaction(true);
        let body = txn_body(c, script, p, &k, &mut missed);
        let out = match body {
            Ok(()) => match c.execute("COMMIT") {
                Ok(_) => Ok(()),
                Err(e) => {
                    // A conflict has ended the transaction; any other
                    // refusal of the COMMIT (a row lock not given up in
                    // time, a statement timeout) leaves it open
                    // (docs/PROTOCOL.md, "Connection lifecycle", rule 6).
                    if !e.is_transaction_conflict() {
                        let _ = c.execute("ROLLBACK");
                    }
                    Err(e)
                }
            },
            Err(e) => {
                let _ = c.execute("ROLLBACK");
                Err(e)
            }
        };
        c.pin_transaction(false);
        match out {
            Ok(()) => {
                *miss += missed;
                return Ok(u64::from(tries - 1));
            }
            Err(e) if e.is_transaction_conflict() && tries < MAX_TRIES => {}
            Err(e) => return Err(e),
        }
    }
}

/// This process's CPU time (user + system) so far, from `/proc/self/stat`.
fn process_cpu() -> Duration {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    // The fields after the command name, which is in parentheses.
    let rest = stat.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // utime and stime: fields 14 and 15 of the line, 11 and 12 counted
    // from the state field after the command name; in ticks of 10 ms.
    let ticks: u64 = [11usize, 12].iter().filter_map(|&i| fields.get(i)?.parse::<u64>().ok()).sum();
    Duration::from_millis(ticks * 10)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 8 || statements(&args[5]).is_empty() {
        eprintln!(
            "usage: workloads <addr> <user> <password-file> <database> <sel|idx|rng|upd|ins|own|tpcb> <clients> <secs>"
        );
        std::process::exit(2);
    }
    let addr = args[1].clone();
    let user = args[2].clone();
    let password = std::fs::read_to_string(&args[3]).expect("password file").trim().to_string();
    let database = args[4].clone();
    let script: &'static str = match args[5].as_str() {
        "sel" => "sel",
        "idx" => "idx",
        "rng" => "rng",
        "upd" => "upd",
        "ins" => "ins",
        "own" => "own",
        _ => "tpcb",
    };
    let clients: usize = args[6].parse().expect("clients");
    let secs: u64 = args[7].parse().expect("secs");
    let transaction = matches!(script, "own" | "tpcb");

    // Every client connects and prepares, says whether it could, and waits
    // for `go`: one that could not ends the program before the window.
    let (ready, readied) = std::sync::mpsc::channel::<Result<(), String>>();
    let go = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let workers: Vec<_> = (0..clients)
        .map(|i| {
            let (addr, user, password, database) = (addr.clone(), user.clone(), password.clone(), database.clone());
            let (go, stop, ready) = (Arc::clone(&go), Arc::clone(&stop), ready.clone());
            std::thread::spawn(move || {
                let setup = (|| -> Result<(Client, Vec<Prepared>), DriverError> {
                    let mut c = Client::connect_with(addr.as_str(), &user, &password)?;
                    c.execute(&format!("USE {database}"))?;
                    let p = statements(script).iter().map(|sql| c.prepare(sql)).collect::<Result<Vec<_>, _>>()?;
                    Ok((c, p))
                })();
                let (mut c, mut p) = match setup {
                    Ok(set) => {
                        let _ = ready.send(Ok(()));
                        // Not held for the run: a client that dies before
                        // it is ready then ends the wait for it, instead of
                        // the wait lasting as long as the others run.
                        drop(ready);
                        set
                    }
                    Err(e) => {
                        let _ = ready.send(Err(e.to_string()));
                        return Stats::default();
                    }
                };
                let seed = (i as u64 + 1).wrapping_mul(0x2545_F491_4F6C_DD1D)
                    ^ std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
                let mut r = Rng(seed);
                let mut s = Stats { latencies_us: Vec::with_capacity(1 << 16), ..Stats::default() };
                while !go.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                while !stop.load(Ordering::Relaxed) {
                    let t = Instant::now();
                    let out = if transaction {
                        run_txn(&mut c, script, &mut p, &mut r, &mut s.miss).map(|retries| s.retried += u64::from(retries > 0))
                    } else {
                        run_once(&mut c, script, &mut p, &mut r, &mut s.miss)
                    };
                    match out {
                        Ok(()) => {
                            s.done += 1;
                            s.latencies_us.push(t.elapsed().as_micros().min(u128::from(u32::MAX)) as u32);
                        }
                        Err(e) => {
                            s.failed += 1;
                            s.first_error.get_or_insert_with(|| e.to_string());
                            // Not a busy loop of failures while a server is away.
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                }
                s
            })
        })
        .collect();

    drop(ready);
    for _ in 0..clients {
        match readied.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                eprintln!("workloads: a client could not start: {e}");
                std::process::exit(1);
            }
            Err(_) => {
                eprintln!("workloads: a client ended before it was ready");
                std::process::exit(1);
            }
        }
    }
    go.store(true, Ordering::Release);
    let cpu0 = process_cpu();
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);
    let elapsed = t0.elapsed();
    let cpu = process_cpu().saturating_sub(cpu0);

    let mut total = Stats::default();
    for w in workers {
        let s = w.join().expect("worker");
        total.done += s.done;
        total.retried += s.retried;
        total.failed += s.failed;
        total.miss += s.miss;
        total.latencies_us.extend(s.latencies_us);
        if total.first_error.is_none() {
            total.first_error = s.first_error;
        }
    }
    total.latencies_us.sort_unstable();
    let n = total.latencies_us.len().max(1);
    let avg_ms = total.latencies_us.iter().map(|&u| u64::from(u)).sum::<u64>() as f64 / n as f64 / 1000.0;
    let p99_ms = f64::from(total.latencies_us.get(n * 99 / 100).copied().unwrap_or(0)) / 1000.0;
    let tps = total.done as f64 / elapsed.as_secs_f64();
    println!(
        "RESULT {script} c={clients} nat {tps:.0} avg_ms={avg_ms:.2} p99_ms={p99_ms:.2} retried={} failed={} miss={} client_cores={:.1}{}",
        total.retried,
        total.failed,
        total.miss,
        cpu.as_secs_f64() / elapsed.as_secs_f64(),
        total.first_error.map(|e| format!(" first_error={}", e.chars().take(80).collect::<String>())).unwrap_or_default()
    );
}
