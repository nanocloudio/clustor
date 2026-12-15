//! lag_shape — how replication and durability lag become admission credits.
//!
//! Pure arithmetic shared by the two ends of the `lag_signal → lag` edge:
//! consensus decides which lag is worth slowing intake for
//! ([`follower_lag`], [`durability_lag`]), admission remembers it between
//! frames ([`LagWindow`]) and turns it into a credit pool ([`Shaper`]).
//! Host-tested by `tests/lag_shape.rs`.

/// How often a leader with lag repeats the signal. A leader with none is
/// silent, so an idle group puts nothing on the edge.
pub const LAG_SIGNAL_PERIOD_MS: u64 = 50;

/// The furthest behind, in entries, a follower can be and still slow
/// intake. Past it the follower is catching up from the WAL or by an
/// install: that takes as long as it takes, and holding every client to the
/// floor meanwhile would turn one rejoin into an outage.
pub const LAG_SHAPE_MAX: u64 = 16_384;

/// The lag one follower contributes to shaping, in entries; 0 for a
/// follower intake must not wait for. `match_index` 0 is a peer that has
/// not answered this leader yet, so how far behind it is is unknown.
pub fn follower_lag(tip: u64, match_index: u64, voting: bool, live: bool) -> u64 {
    if !voting || !live || match_index == 0 {
        return 0;
    }
    let lag = tip.saturating_sub(match_index);
    if lag > LAG_SHAPE_MAX {
        0
    } else {
        lag
    }
}

/// Entries this leader appended and has not seen made durable. A commit
/// proves durability as well as a proof does, so the nearer of the two
/// counts.
pub fn durability_lag(tip: u64, durable: u64, committed: u64) -> u64 {
    tip.saturating_sub(durable.max(committed))
}

/// The worst lag reported in the last two windows. Several engines may
/// share the edge, so the newest frame is not the answer; and silence means
/// no lag, so an old one must expire.
#[derive(Clone, Copy, Default)]
pub struct LagWindow {
    current: u32,
    previous: u32,
    opened_ms: u64,
}

/// Twice the producer's period, so a window always sees a live producer.
const WINDOW_MS: u64 = 2 * LAG_SIGNAL_PERIOD_MS;

impl LagWindow {
    pub const fn new() -> Self {
        Self {
            current: 0,
            previous: 0,
            opened_ms: 0,
        }
    }

    fn roll(&mut self, now: u64) {
        let age = now.saturating_sub(self.opened_ms);
        if age >= WINDOW_MS {
            self.previous = if age < 2 * WINDOW_MS { self.current } else { 0 };
            self.current = 0;
            self.opened_ms = now;
        }
    }

    pub fn observe(&mut self, now: u64, lag: u32) {
        self.roll(now);
        self.current = self.current.max(lag);
    }

    pub fn worst(&mut self, now: u64) -> u32 {
        self.roll(now);
        self.current.max(self.previous)
    }
}

/// Q16.16 gains, on an error already scaled to the pool.
const KP: i64 = 39_322; // 0.60
const KI: i64 = 13_107; // 0.20
const KD: i64 = 6_554; // 0.10

/// The pool never shrinks below this fraction of its cap (and never below
/// one credit): a follower that cannot keep up slows intake, and must not
/// be able to stop it.
const FLOOR_DIV: i32 = 64;

/// PID controller over the credit pool. The error is the distance between
/// the lag and its target, so a pool cut by lag grows back once the lag is
/// under the target.
#[derive(Clone, Copy)]
pub struct Shaper {
    pool: i32,
    cap: i32,
    integral: i64,
    last_error: i64,
}

impl Shaper {
    /// A full pool of `cap` credits.
    pub const fn new(cap: i32) -> Self {
        Self {
            pool: cap,
            cap,
            integral: 0,
            last_error: 0,
        }
    }

    fn floor(&self) -> i32 {
        (self.cap / FLOOR_DIV).max(1).min(self.cap)
    }

    /// One sample: move the pool by the controller's output for `lag`
    /// against `target` entries, and answer it.
    pub fn sample(&mut self, lag: u32, target: u32) -> i32 {
        // Bounded with `min`/`max`: `clamp` checks their order, a panic path
        // a module cannot link.
        let cap = i64::from(self.cap);
        let target = i64::from(target.max(1));
        let error = ((target - i64::from(lag)) * cap / target)
            .min(cap)
            .max(-cap);
        self.integral = (self.integral + error).min(cap / 2).max(-cap / 2);
        let out = (KP * error + KI * self.integral + KD * (error - self.last_error)) >> 16;
        self.last_error = error;
        let want = i64::from(self.pool) + out;
        let (floor, cap) = (i64::from(self.floor()), cap);
        // At either end the integral has nothing left to push, and holding
        // it would delay the turn when the lag changes sides.
        if want >= cap || want <= floor {
            self.integral = 0;
        }
        self.pool = want.min(cap).max(floor) as i32;
        self.pool
    }

    /// `amount` scaled by how full the pool is.
    pub fn scale(&self, amount: u64) -> u64 {
        if self.cap <= 0 {
            return 0;
        }
        amount.saturating_mul(self.pool.max(0) as u64) / self.cap as u64
    }
}
