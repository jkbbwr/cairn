//! Multi-VCore synchronization primitives backed by Ring-0 `OP_FUTEX`.
//!
//! Provides `Mutex`, `RwLock`, `Condvar`, `OnceLock`, and re-exports `core::sync::atomic`.
//! Uncontended fast paths execute purely in userspace atomics with zero syscalls; contended
//! paths park via `OP_FUTEX` on `target_os = "none"` and fall back to atomic spin/yield on
//! host `cargo test`.

pub use core::sync::atomic;

use core::cell::UnsafeCell;
use core::fmt;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

const SPIN_LIMIT: u32 = 32;

/// Maximum bare `ring_enter(WAIT)` fallback horizon (2 ms) to guard against any lost-wakeup
/// window while releasing `GLOBAL_RT` before parking on a deferred `OP_FUTEX(WAIT)`.
#[cfg(target_os = "none")]
const FUTEX_PARK_SAFETY_NS: u64 = 2_000_000;

/// Park the calling VCore while `atom.load() == expected` (for up to `timeout_ns`, `0` = indefinite).
#[inline]
pub(crate) fn futex_wait(atom: &AtomicU32, expected: u32, timeout_ns: u64) {
    if atom.load(Ordering::Acquire) != expected {
        return;
    }

    #[cfg(target_os = "none")]
    {
        use cairn_abi::{enter_flags, errno};
        use cairn_rt::{ring_enter, sqe_futex_wait};

        enum SubmitOutcome {
            Done,
            Nosys,
            Parked,
        }

        let uaddr = (atom as *const AtomicU32) as usize as u64;
        let outcome = crate::rt::with_runtime(|rt| {
            if atom.load(Ordering::Acquire) != expected {
                return SubmitOutcome::Done;
            }
            let ud = rt.alloc_ud();
            if rt
                .sys
                .push_sqe(sqe_futex_wait(uaddr, expected, timeout_ns, ud))
                .is_err()
            {
                return SubmitOutcome::Nosys;
            }
            if rt.sys.submit() < 0 {
                return SubmitOutcome::Nosys;
            }
            let mut matched = None;
            let mut popped = false;
            while let Some(cqe) = rt.sys.pop_cqe() {
                popped = true;
                if cqe.user_data == ud {
                    matched = Some(cqe);
                    break;
                }
            }
            if popped {
                rt.sys.commit_cq();
            }
            match matched {
                Some(cqe) if cqe.result == errno::ERR_NOSYS => SubmitOutcome::Nosys,
                Some(_) => SubmitOutcome::Done,
                None => SubmitOutcome::Parked,
            }
        });

        match outcome {
            Some(SubmitOutcome::Done) => {}
            Some(SubmitOutcome::Nosys) | None => {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            }
            Some(SubmitOutcome::Parked) => {
                // Park OUTSIDE `GLOBAL_RT` so another VCore can acquire `GLOBAL_RT` to call `futex_wake`.
                if atom.load(Ordering::Acquire) == expected {
                    let now = crate::std_mod::time::now_ns();
                    let cap_ns = if timeout_ns > 0 {
                        timeout_ns.min(FUTEX_PARK_SAFETY_NS)
                    } else {
                        FUTEX_PARK_SAFETY_NS
                    };
                    let deadline = if now > 0 {
                        now.saturating_add(cap_ns)
                    } else {
                        0
                    };
                    let _ = ring_enter(enter_flags::WAIT, 1, deadline);
                }
                let _ = crate::rt::with_runtime(|rt| {
                    let _ = rt.sys.drain_cq(|_| {});
                });
            }
        }
    }

    #[cfg(not(target_os = "none"))]
    {
        let _ = timeout_ns;
        core::hint::spin_loop();
    }
}

/// Wake up to `count` VCores parked on `atom` via `OP_FUTEX(WAKE)`.
#[inline]
pub(crate) fn futex_wake(atom: &AtomicU32, count: u32) -> u32 {
    #[cfg(target_os = "none")]
    {
        let uaddr = (atom as *const AtomicU32) as usize as u64;
        crate::rt::with_runtime(|rt| {
            let ud = rt.alloc_ud();
            match rt.sys.submit_sync(cairn_rt::sqe_futex_wake(uaddr, count, ud)) {
                Ok(cqe) if cqe.result > 0 => cqe.result as u32,
                _ => 0,
            }
        })
        .unwrap_or(0)
    }

    #[cfg(not(target_os = "none"))]
    {
        let _ = (atom, count);
        0
    }
}

// ============================================================================
// Mutex<T>
// ============================================================================

const MUTEX_UNLOCKED: u32 = 0;
const MUTEX_LOCKED: u32 = 1;
const MUTEX_CONTENDED: u32 = 2;

/// A mutual exclusion primitive useful for protecting shared data across SMP VCores.
pub struct Mutex<T: ?Sized> {
    state: AtomicU32,
    data: UnsafeCell<T>,
}

// SAFETY: `Mutex` ensures mutually exclusive access to `data` across threads.
unsafe impl<T: ?Sized + Send> Send for Mutex<T> {}
unsafe impl<T: ?Sized + Send> Sync for Mutex<T> {}

impl<T> Mutex<T> {
    /// Creates a new unlocked mutex wrapping `value`.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(MUTEX_UNLOCKED),
            data: UnsafeCell::new(value),
        }
    }

    /// Consumes this mutex, returning the underlying data.
    #[inline]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized> Mutex<T> {
    /// Acquires the mutex, parking the calling VCore via `OP_FUTEX` if contended.
    #[inline]
    pub fn lock(&self) -> MutexGuard<'_, T> {
        if self
            .state
            .compare_exchange(
                MUTEX_UNLOCKED,
                MUTEX_LOCKED,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            self.lock_contended();
        }
        MutexGuard { lock: self }
    }

    #[cold]
    fn lock_contended(&self) {
        let mut spins = 0u32;
        while spins < SPIN_LIMIT {
            let s = self.state.load(Ordering::Relaxed);
            if s == MUTEX_UNLOCKED {
                if self
                    .state
                    .compare_exchange_weak(
                        MUTEX_UNLOCKED,
                        MUTEX_LOCKED,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return;
                }
            } else if s == MUTEX_CONTENDED {
                break;
            }
            core::hint::spin_loop();
            spins += 1;
        }

        while self.state.swap(MUTEX_CONTENDED, Ordering::Acquire) != MUTEX_UNLOCKED {
            futex_wait(&self.state, MUTEX_CONTENDED, 0);
        }
    }

    /// Attempts to acquire the mutex without blocking.
    #[inline]
    pub fn try_lock(&self) -> Option<MutexGuard<'_, T>> {
        if self
            .state
            .compare_exchange(
                MUTEX_UNLOCKED,
                MUTEX_LOCKED,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            Some(MutexGuard { lock: self })
        } else {
            None
        }
    }

    /// Returns a mutable reference to the underlying data when holding exclusive `&mut self`.
    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

impl<T: Default> Default for Mutex<T> {
    #[inline]
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for Mutex<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.try_lock() {
            Some(guard) => f.debug_struct("Mutex").field("data", &&*guard).finish(),
            None => f.debug_struct("Mutex").field("data", &"<locked>").finish(),
        }
    }
}

/// RAII scoped lock guard for [`Mutex`].
pub struct MutexGuard<'a, T: ?Sized + 'a> {
    lock: &'a Mutex<T>,
}

// SAFETY: A guard can be shared if `T: Sync`, while dropping it unlocks the mutex.
unsafe impl<T: ?Sized + Sync> Sync for MutexGuard<'_, T> {}

impl<T: ?Sized> Deref for MutexGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: Holding `MutexGuard` guarantees exclusive access to `self.lock.data`.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> DerefMut for MutexGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Holding `&mut MutexGuard` guarantees exclusive mutable access to `self.lock.data`.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for MutexGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if self.lock.state.swap(MUTEX_UNLOCKED, Ordering::Release) == MUTEX_CONTENDED {
            futex_wake(&self.lock.state, 1);
        }
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for MutexGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

// ============================================================================
// RwLock<T>
// ============================================================================

const RW_COUNT_MASK: u32 = 0x3FFF_FFFF;
const RW_WRITER: u32 = 0x3FFF_FFFF;
const RW_MAX_READERS: u32 = RW_WRITER - 1;
const RW_READERS_WAITING: u32 = 1 << 30;
const RW_WRITER_WAITING: u32 = 1 << 31;

/// A reader-writer lock allowing concurrent readers or a single exclusive writer across VCores.
pub struct RwLock<T: ?Sized> {
    state: AtomicU32,
    writer_notify: AtomicU32,
    data: UnsafeCell<T>,
}

// SAFETY: Multiple shared references require `T: Sync`; exclusive access requires `T: Send`.
unsafe impl<T: ?Sized + Send> Send for RwLock<T> {}
unsafe impl<T: ?Sized + Send + Sync> Sync for RwLock<T> {}

impl<T> RwLock<T> {
    /// Creates a new unlocked reader-writer lock wrapping `value`.
    #[inline]
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(0),
            writer_notify: AtomicU32::new(0),
            data: UnsafeCell::new(value),
        }
    }

    /// Consumes this lock, returning the underlying data.
    #[inline]
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: ?Sized> RwLock<T> {
    /// Acquires shared read access, parking via `OP_FUTEX` while write-locked or a writer waits.
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        let mut state = self.state.load(Ordering::Relaxed);
        loop {
            let count = state & RW_COUNT_MASK;
            if count != RW_WRITER && (state & RW_WRITER_WAITING) == 0 && count < RW_MAX_READERS {
                match self.state.compare_exchange_weak(
                    state,
                    state + 1,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return RwLockReadGuard { lock: self },
                    Err(s) => {
                        state = s;
                        continue;
                    }
                }
            }

            if (state & RW_READERS_WAITING) == 0 {
                match self.state.compare_exchange_weak(
                    state,
                    state | RW_READERS_WAITING,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => state |= RW_READERS_WAITING,
                    Err(s) => {
                        state = s;
                        continue;
                    }
                }
            }

            futex_wait(&self.state, state, 0);
            state = self.state.load(Ordering::Relaxed);
        }
    }

    /// Attempts to acquire shared read access without blocking.
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, T>> {
        let mut state = self.state.load(Ordering::Relaxed);
        loop {
            let count = state & RW_COUNT_MASK;
            if count == RW_WRITER || (state & RW_WRITER_WAITING) != 0 || count >= RW_MAX_READERS {
                return None;
            }
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(RwLockReadGuard { lock: self }),
                Err(s) => state = s,
            }
        }
    }

    /// Acquires exclusive write access, parking via `OP_FUTEX` until all readers/writers exit.
    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        let mut state = self.state.load(Ordering::Relaxed);
        loop {
            let count = state & RW_COUNT_MASK;
            if count == 0 {
                let next = (state & (RW_READERS_WAITING | RW_WRITER_WAITING)) | RW_WRITER;
                match self.state.compare_exchange_weak(
                    state,
                    next,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return RwLockWriteGuard { lock: self },
                    Err(s) => {
                        state = s;
                        continue;
                    }
                }
            }

            let notify_seq = self.writer_notify.load(Ordering::Acquire);
            if (state & RW_WRITER_WAITING) == 0 {
                match self.state.compare_exchange_weak(
                    state,
                    state | RW_WRITER_WAITING,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {}
                    Err(s) => {
                        state = s;
                        continue;
                    }
                }
            }

            state = self.state.load(Ordering::Acquire);
            if (state & RW_COUNT_MASK) == 0 {
                continue;
            }
            futex_wait(&self.writer_notify, notify_seq, 0);
            state = self.state.load(Ordering::Relaxed);
        }
    }

    /// Attempts to acquire exclusive write access without blocking.
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, T>> {
        let mut state = self.state.load(Ordering::Relaxed);
        loop {
            if (state & RW_COUNT_MASK) != 0 {
                return None;
            }
            let next = (state & (RW_READERS_WAITING | RW_WRITER_WAITING)) | RW_WRITER;
            match self.state.compare_exchange_weak(
                state,
                next,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(RwLockWriteGuard { lock: self }),
                Err(s) => state = s,
            }
        }
    }

    /// Returns a mutable reference to the underlying data when holding exclusive `&mut self`.
    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

impl<T: Default> Default for RwLock<T> {
    #[inline]
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.try_read() {
            Some(guard) => f.debug_struct("RwLock").field("data", &&*guard).finish(),
            None => f.debug_struct("RwLock").field("data", &"<locked>").finish(),
        }
    }
}

/// RAII shared read guard for [`RwLock`].
pub struct RwLockReadGuard<'a, T: ?Sized + 'a> {
    lock: &'a RwLock<T>,
}

unsafe impl<T: ?Sized + Sync> Sync for RwLockReadGuard<'_, T> {}

impl<T: ?Sized> Deref for RwLockReadGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: Active read lock guarantees no writers exist.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for RwLockReadGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let prev = self.lock.state.fetch_sub(1, Ordering::Release);
        if (prev & RW_COUNT_MASK) == 1 {
            if (prev & RW_WRITER_WAITING) != 0 {
                self.lock
                    .state
                    .fetch_and(!RW_WRITER_WAITING, Ordering::Release);
                self.lock.writer_notify.fetch_add(1, Ordering::Release);
                futex_wake(&self.lock.writer_notify, u32::MAX);
            }
            if (prev & RW_READERS_WAITING) != 0 {
                self.lock
                    .state
                    .fetch_and(!RW_READERS_WAITING, Ordering::Release);
                futex_wake(&self.lock.state, u32::MAX);
            }
        }
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLockReadGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

/// RAII exclusive write guard for [`RwLock`].
pub struct RwLockWriteGuard<'a, T: ?Sized + 'a> {
    lock: &'a RwLock<T>,
}

unsafe impl<T: ?Sized + Sync> Sync for RwLockWriteGuard<'_, T> {}

impl<T: ?Sized> Deref for RwLockWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: Active write lock guarantees exclusive access.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T: ?Sized> DerefMut for RwLockWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Active write lock guarantees exclusive mutable access.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T: ?Sized> Drop for RwLockWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let prev = self.lock.state.swap(0, Ordering::Release);
        if (prev & RW_WRITER_WAITING) != 0 {
            self.lock.writer_notify.fetch_add(1, Ordering::Release);
            futex_wake(&self.lock.writer_notify, u32::MAX);
        }
        if (prev & RW_READERS_WAITING) != 0 {
            futex_wake(&self.lock.state, u32::MAX);
        }
    }
}

impl<T: ?Sized + fmt::Debug> fmt::Debug for RwLockWriteGuard<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

// ============================================================================
// Condvar
// ============================================================================

/// A condition variable backed by `OP_FUTEX`, allowing VCores to sleep until notified.
pub struct Condvar {
    seq: AtomicU32,
}

impl Condvar {
    /// Creates a new condition variable ready for use.
    #[inline]
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
        }
    }

    /// Wakes up one blocked VCore waiting on this condition variable.
    #[inline]
    pub fn notify_one(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        futex_wake(&self.seq, 1);
    }

    /// Wakes up all blocked VCores waiting on this condition variable.
    #[inline]
    pub fn notify_all(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        futex_wake(&self.seq, u32::MAX);
    }

    /// Atomically releases `guard`, parks until notified, and re-acquires the mutex.
    pub fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        let lock = guard.lock;
        let seq = self.seq.load(Ordering::Acquire);
        drop(guard);
        futex_wait(&self.seq, seq, 0);
        lock.lock()
    }

    /// Loops [`Self::wait`] while `condition(&mut *guard)` returns `true`.
    pub fn wait_while<'a, T, F>(
        &self,
        mut guard: MutexGuard<'a, T>,
        mut condition: F,
    ) -> MutexGuard<'a, T>
    where
        F: FnMut(&mut T) -> bool,
    {
        while condition(&mut *guard) {
            guard = self.wait(guard);
        }
        guard
    }

    /// Releases `guard`, waits up to `timeout_ns` nanoseconds for a notification, and re-acquires
    /// the mutex. Returns `(guard, timed_out)`.
    pub fn wait_timeout_ns<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout_ns: u64,
    ) -> (MutexGuard<'a, T>, bool) {
        let lock = guard.lock;
        let seq = self.seq.load(Ordering::Acquire);
        drop(guard);
        futex_wait(&self.seq, seq, timeout_ns);
        let timed_out = self.seq.load(Ordering::Acquire) == seq;
        (lock.lock(), timed_out)
    }
}

impl Default for Condvar {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Condvar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Condvar").finish_non_exhaustive()
    }
}

// ============================================================================
// OnceLock<T>
// ============================================================================

const ONCE_UNINIT: u32 = 0;
const ONCE_INITIALIZING: u32 = 1;
const ONCE_INITIALIZING_WAITERS: u32 = 2;
const ONCE_INIT: u32 = 3;

/// A synchronization primitive which can nominally be written to only once across VCores.
pub struct OnceLock<T> {
    state: AtomicU32,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: `OnceLock` publishes `value` with `Release`/`Acquire` synchronization once.
unsafe impl<T: Send> Send for OnceLock<T> {}
unsafe impl<T: Send + Sync> Sync for OnceLock<T> {}

impl<T> OnceLock<T> {
    /// Creates a new uninitialized `OnceLock`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(ONCE_UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Gets the reference to the underlying value if initialized.
    #[inline]
    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) == ONCE_INIT {
            // SAFETY: `ONCE_INIT` guarantees `value` has been fully initialized and is immutable.
            Some(unsafe { (*self.value.get()).assume_init_ref() })
        } else {
            None
        }
    }

    /// Gets a mutable reference to the underlying value if initialized.
    #[inline]
    pub fn get_mut(&mut self) -> Option<&mut T> {
        if *self.state.get_mut() == ONCE_INIT {
            // SAFETY: Exclusive `&mut self` and `ONCE_INIT` guarantee initialized access.
            Some(unsafe { (*self.value.get()).assume_init_mut() })
        } else {
            None
        }
    }

    /// Initializes the contents of the cell to `value`. Returns `Err(value)` if already set.
    pub fn set(&self, value: T) -> Result<(), T> {
        let mut slot = Some(value);
        self.get_or_init(|| slot.take().expect("OnceLock::set closure runs at most once"));
        match slot {
            None => Ok(()),
            Some(v) => Err(v),
        }
    }

    /// Gets the contents of the cell, initializing it with `f` if the cell was empty.
    pub fn get_or_init<F>(&self, f: F) -> &T
    where
        F: FnOnce() -> T,
    {
        match self.get_or_try_init(|| Ok::<T, core::convert::Infallible>(f())) {
            Ok(v) => v,
            Err(never) => match never {},
        }
    }

    /// Gets the contents of the cell, initializing it with fallible `f` if empty.
    pub fn get_or_try_init<F, E>(&self, f: F) -> Result<&T, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        if let Some(val) = self.get() {
            return Ok(val);
        }
        self.initialize(f)?;
        // SAFETY: `initialize` only returns `Ok(())` after publishing `ONCE_INIT`.
        Ok(unsafe { (*self.value.get()).assume_init_ref() })
    }

    #[cold]
    fn initialize<F, E>(&self, f: F) -> Result<(), E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        struct AbortGuard<'a>(&'a AtomicU32);
        impl Drop for AbortGuard<'_> {
            fn drop(&mut self) {
                let prev = self.0.swap(ONCE_UNINIT, Ordering::Release);
                if prev == ONCE_INITIALIZING_WAITERS {
                    futex_wake(self.0, u32::MAX);
                }
            }
        }

        let mut f = Some(f);
        loop {
            match self.state.compare_exchange(
                ONCE_UNINIT,
                ONCE_INITIALIZING,
                Ordering::Acquire,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let guard = AbortGuard(&self.state);
                    let init_fn = f.take().expect("OnceLock init closure consumed once");
                    let val = init_fn()?;
                    // SAFETY: We hold the exclusive `ONCE_INITIALIZING` state.
                    unsafe {
                        (*self.value.get()).write(val);
                    }
                    core::mem::forget(guard);
                    let prev = self.state.swap(ONCE_INIT, Ordering::Release);
                    if prev == ONCE_INITIALIZING_WAITERS {
                        futex_wake(&self.state, u32::MAX);
                    }
                    return Ok(());
                }
                Err(ONCE_INIT) => return Ok(()),
                Err(ONCE_INITIALIZING) => {
                    let _ = self.state.compare_exchange(
                        ONCE_INITIALIZING,
                        ONCE_INITIALIZING_WAITERS,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                    futex_wait(&self.state, ONCE_INITIALIZING_WAITERS, 0);
                }
                Err(ONCE_INITIALIZING_WAITERS) => {
                    futex_wait(&self.state, ONCE_INITIALIZING_WAITERS, 0);
                }
                Err(_) => core::hint::spin_loop(),
            }
        }
    }

    /// Takes the value out of this `OnceLock`, resetting it to uninitialized.
    #[inline]
    pub fn take(&mut self) -> Option<T> {
        if *self.state.get_mut() == ONCE_INIT {
            *self.state.get_mut() = ONCE_UNINIT;
            // SAFETY: Exclusive `&mut self` and `ONCE_INIT` guarantee initialized ownership.
            Some(unsafe { (*self.value.get()).assume_init_read() })
        } else {
            None
        }
    }

    /// Consumes the `OnceLock`, returning the wrapped value if initialized.
    #[inline]
    pub fn into_inner(mut self) -> Option<T> {
        self.take()
    }
}

impl<T> Drop for OnceLock<T> {
    #[inline]
    fn drop(&mut self) {
        if *self.state.get_mut() == ONCE_INIT {
            // SAFETY: `ONCE_INIT` guarantees `value` is initialized and not yet dropped.
            unsafe {
                (*self.value.get()).assume_init_drop();
            }
        }
    }
}

impl<T> Default for OnceLock<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> Clone for OnceLock<T> {
    fn clone(&self) -> Self {
        let cloned = Self::new();
        if let Some(v) = self.get() {
            let _ = cloned.set(v.clone());
        }
        cloned
    }
}

impl<T: fmt::Debug> fmt::Debug for OnceLock<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.get() {
            Some(v) => f.debug_tuple("OnceLock").field(v).finish(),
            None => f.write_str("OnceLock(<uninit>)"),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::AtomicUsize;

    #[test]
    fn mutex_exclusive_access_and_multithread_contention() {
        let m = Arc::new(Mutex::new(0u64));
        assert!(m.try_lock().is_some());
        {
            let _g = m.lock();
            assert!(m.try_lock().is_none());
        }

        let mut handles = Vec::new();
        for _ in 0..4 {
            let m2 = Arc::clone(&m);
            handles.push(std::thread::spawn(move || {
                for _ in 0..2_000 {
                    let mut g = m2.lock();
                    *g += 1;
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(*m.lock(), 8_000);
        assert_eq!(Arc::try_unwrap(m).unwrap().into_inner(), 8_000);
    }

    #[test]
    fn rwlock_concurrent_readers_and_exclusive_writers() {
        let rw = Arc::new(RwLock::new(10u64));
        {
            let r1 = rw.read();
            let r2 = rw.try_read().expect("concurrent readers allowed");
            assert_eq!(*r1, 10);
            assert_eq!(*r2, 10);
            assert!(rw.try_write().is_none());
        }
        {
            let mut w = rw.try_write().expect("write lock when unlocked");
            *w = 20;
            assert!(rw.try_read().is_none());
            assert!(rw.try_write().is_none());
        }

        let mut handles = Vec::new();
        for tid in 0..4u64 {
            let rw2 = Arc::clone(&rw);
            handles.push(std::thread::spawn(move || {
                for i in 0..500u64 {
                    if (tid + i) % 3 == 0 {
                        let mut w = rw2.write();
                        *w += 1;
                    } else {
                        let r = rw2.read();
                        assert!(*r >= 20);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(*rw.read() > 20);
    }

    #[test]
    fn condvar_wakes_waiter_under_mutex() {
        let pair = Arc::new((Mutex::new(false), Condvar::new()));
        let pair2 = Arc::clone(&pair);

        let worker = std::thread::spawn(move || {
            let (lock, cvar) = &*pair2;
            let mut ready = lock.lock();
            *ready = true;
            cvar.notify_one();
        });

        let (lock, cvar) = &*pair;
        let ready = cvar.wait_while(lock.lock(), |r| !*r);
        assert!(*ready);
        drop(ready);
        worker.join().unwrap();
    }

    #[test]
    fn oncelock_initializes_exactly_once_and_drops_cleanly() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct DropCounter;
        impl Drop for DropCounter {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }

        let cell = Arc::new(OnceLock::<usize>::new());
        let init_calls = Arc::new(AtomicUsize::new(0));
        assert_eq!(cell.get(), None);

        let mut handles = Vec::new();
        for i in 0..4usize {
            let c = Arc::clone(&cell);
            let calls = Arc::clone(&init_calls);
            handles.push(std::thread::spawn(move || {
                *c.get_or_init(|| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    100 + i
                })
            }));
        }
        let mut results = Vec::new();
        for h in handles {
            results.push(h.join().unwrap());
        }
        assert_eq!(init_calls.load(Ordering::SeqCst), 1);
        let expected = *cell.get().unwrap();
        assert!(results.iter().all(|&v| v == expected));
        assert_eq!(cell.set(999), Err(999));

        // Verify fallible init resets state on error so subsequent init succeeds.
        let fallible = OnceLock::<u32>::new();
        assert_eq!(fallible.get_or_try_init(|| Err("boom")), Err("boom"));
        assert_eq!(fallible.get(), None);
        assert_eq!(fallible.get_or_try_init(|| Ok::<u32, ()>(77)), Ok(&77));

        // Verify Drop runs once on initialized value.
        let before = DROPS.load(Ordering::Relaxed);
        {
            let dc = OnceLock::new();
            assert!(dc.set(DropCounter).is_ok());
        }
        assert_eq!(DROPS.load(Ordering::Relaxed), before + 1);
    }
}
