//! Wait-free single-producer single-consumer (SPSC) byte ring buffer, backend selection
//! decision matrix, and low-latency quantum target calculation.

#![allow(dead_code)]

use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

/// Default low-latency render quantum target (~5.33 ms at 48 kHz).
pub const TARGET_QUANTUM_FRAMES: u32 = 256;
/// Maximum audio quantum accepted by Wine PipeWire/Pulse bridges.
pub const MAX_QUANTUM_FRAMES: u32 = 65_536;

/// Wait-free SPSC byte ring over caller-owned storage of arbitrary `capacity` (not required
/// to be a power of two). Indices live in `[0, 2 * capacity)` so empty (`head == tail`) and
/// full (`len == capacity`) are distinguished without wasting a slot or doing integer division.
pub struct SpscRing {
    capacity: usize,
    head: AtomicUsize, // written only by producer, read by consumer
    tail: AtomicUsize, // written only by consumer, read by producer
}

impl SpscRing {
    #[inline]
    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Reset indices to empty.
    /// Caller must ensure no concurrent `push`, `pop`, or `len` is in progress.
    #[inline]
    pub fn reset(&self) {
        self.head.store(0, Ordering::Release);
        self.tail.store(0, Ordering::Release);
    }

    #[inline]
    fn used_bytes(&self, head: usize, tail: usize) -> usize {
        if head >= tail {
            head - tail
        } else {
            head + self.capacity.saturating_mul(2) - tail
        }
    }

    #[inline]
    fn advance(&self, pos: usize, n: usize) -> usize {
        let two_cap = self.capacity * 2;
        let next = pos + n;
        if next >= two_cap { next - two_cap } else { next }
    }

    #[inline]
    fn wrap_offset(&self, pos: usize) -> usize {
        if pos >= self.capacity {
            pos - self.capacity
        } else {
            pos
        }
    }

    /// Number of bytes currently readable in the ring.
    /// Uses a bounded double-read so a concurrent wrap-around cannot produce a torn `~2 * capacity` value.
    /// (Caller must externally synchronize `reset()`.)
    #[inline]
    pub fn len(&self) -> usize {
        if self.capacity == 0 {
            return 0;
        }
        let mut head = self.head.load(Ordering::Acquire);
        let mut tail = self.tail.load(Ordering::Acquire);
        for _ in 0..8 {
            let head2 = self.head.load(Ordering::Acquire);
            if head == head2 {
                return self.used_bytes(head2, tail).min(self.capacity);
            }
            let tail2 = self.tail.load(Ordering::Acquire);
            if tail == tail2 {
                return self.used_bytes(head2, tail).min(self.capacity);
            }
            head = head2;
            tail = tail2;
        }
        self.used_bytes(head, tail).min(self.capacity)
    }

    /// Returns `true` when zero bytes are buffered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of writable bytes remaining before the ring is full.
    #[inline]
    pub fn free(&self) -> usize {
        self.capacity.saturating_sub(self.len())
    }

    /// Producer-only wait-free push into `storage[..self.capacity]`.
    /// Returns the number of bytes written (never exceeds `src.len()` or free space).
    ///
    /// # Safety
    /// `storage` must point to at least `self.capacity` valid writable bytes, and only one
    /// producer thread may call `push` concurrently (concurrent `pop` by one consumer is safe).
    pub unsafe fn push(&self, storage: *mut u8, src: &[u8]) -> usize {
        if self.capacity == 0 || src.is_empty() || storage.is_null() {
            return 0;
        }
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let used = self.used_bytes(head, tail);
        let avail = self.capacity.saturating_sub(used);
        let n = src.len().min(avail);
        if n == 0 {
            return 0;
        }

        let off = self.wrap_offset(head);
        let first = n.min(self.capacity - off);
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), storage.add(off), first);
            if n > first {
                ptr::copy_nonoverlapping(src.as_ptr().add(first), storage, n - first);
            }
        }
        self.head.store(self.advance(head, n), Ordering::Release);
        n
    }

    /// Consumer-only wait-free pop from `storage[..self.capacity]`.
    /// Returns the number of bytes copied into `dst`.
    ///
    /// # Safety
    /// `storage` must point to at least `self.capacity` valid readable bytes, and only one
    /// consumer thread may call `pop` concurrently (concurrent `push` by one producer is safe).
    pub unsafe fn pop(&self, storage: *const u8, dst: &mut [u8]) -> usize {
        if self.capacity == 0 || dst.is_empty() || storage.is_null() {
            return 0;
        }
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let used = self.used_bytes(head, tail);
        let n = dst.len().min(used);
        if n == 0 {
            return 0;
        }

        let off = self.wrap_offset(tail);
        let first = n.min(self.capacity - off);
        unsafe {
            ptr::copy_nonoverlapping(storage.add(off), dst.as_mut_ptr(), first);
            if n > first {
                ptr::copy_nonoverlapping(storage, dst.as_mut_ptr().add(first), n - first);
            }
        }
        self.tail.store(self.advance(tail, n), Ordering::Release);
        n
    }
}

/// Active audio output backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AudioBackend {
    PipeWire = 1,
    Pulse = 2,
    Alsa = 3,
}

/// Parsed `WINE_AUDIO_DRIVER` environment override.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvOverride {
    Auto,
    PipeWire,
    Pulse,
    Alsa,
}

/// Parse `WINE_AUDIO_DRIVER` (case-insensitive ASCII: `pipewire`, `pulse`, `alsa`).
pub fn parse_env_override(val: Option<&[u8]>) -> EnvOverride {
    let Some(raw) = val else {
        return EnvOverride::Auto;
    };
    if eq_ignore_ascii_case(raw, b"pulse") {
        EnvOverride::Pulse
    } else if eq_ignore_ascii_case(raw, b"alsa") {
        EnvOverride::Alsa
    } else if eq_ignore_ascii_case(raw, b"pipewire") {
        EnvOverride::PipeWire
    } else {
        EnvOverride::Auto
    }
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].to_ascii_lowercase() != b[i].to_ascii_lowercase() {
            return false;
        }
        i += 1;
    }
    true
}

/// Select audio backend from `env_override` and availability probes.
/// `pw_ok` should be `false` on pre-1.2.0 PipeWire hosts (missing `pw_stream_get_data_loop`)
/// so the driver falls back cleanly to PulseAudio and then ALSA.
pub fn select_backend(
    env_override: EnvOverride,
    pw_ok: bool,
    pa_ok: bool,
    alsa_ok: bool,
) -> Option<AudioBackend> {
    match env_override {
        EnvOverride::PipeWire if pw_ok => return Some(AudioBackend::PipeWire),
        EnvOverride::Pulse if pa_ok => return Some(AudioBackend::Pulse),
        EnvOverride::Alsa if alsa_ok => return Some(AudioBackend::Alsa),
        _ => {}
    }
    if pw_ok {
        Some(AudioBackend::PipeWire)
    } else if pa_ok {
        Some(AudioBackend::Pulse)
    } else if alsa_ok {
        Some(AudioBackend::Alsa)
    } else {
        None
    }
}

/// Compute target stream quantum in frames: honors explicit client `requested_period_hns`
/// (100 ns units), otherwise targets `TARGET_QUANTUM_FRAMES` (256 frames, ~5.33 ms @ 48 kHz),
/// clamped to `[max(host_min_quantum, 1), MAX_QUANTUM_FRAMES]`.
pub fn target_quantum_frames(requested_period_hns: i64, rate: u32, host_min_quantum: u32) -> u32 {
    let min_q = host_min_quantum.max(1).min(MAX_QUANTUM_FRAMES);
    if requested_period_hns > 0 && rate > 0 {
        let frames =
            ((requested_period_hns as u128).saturating_mul(rate as u128) + 5_000_000) / 10_000_000;
        let clamped = if frames < min_q as u128 {
            min_q
        } else if frames > MAX_QUANTUM_FRAMES as u128 {
            MAX_QUANTUM_FRAMES
        } else {
            frames as u32
        };
        return clamped;
    }
    TARGET_QUANTUM_FRAMES.max(min_q).min(MAX_QUANTUM_FRAMES)
}

/// Phase-locked period timer grid steering wakeups against PipeWire (`source=1`)
/// or `CLOCK_MONOTONIC` (`source=2`) so wakeup overshoot cannot accumulate drift.
pub struct TimerGrid {
    last_time_usec: u64,
    clock_source: u8,
    valid: bool,
}

impl TimerGrid {
    #[inline]
    pub const fn new() -> Self {
        Self {
            last_time_usec: 0,
            clock_source: 0,
            valid: false,
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.valid = false;
        self.clock_source = 0;
    }

    pub fn next_delay_usec(&mut self, period_usec: u64, source: u8, now_usec: u64) -> u64 {
        let period = period_usec.max(1000);
        if !self.valid || self.clock_source != source {
            self.last_time_usec = now_usec;
            self.clock_source = source;
            self.valid = true;
            return period;
        }
        let target = self.last_time_usec.saturating_add(period);
        let adjust = (target as i128) - (now_usec as i128);
        if adjust > 1_000_000 || adjust < -1_000_000 {
            self.valid = false;
            return period;
        }
        let half = (period / 2) as i64;
        let adjust_clamped = (adjust as i64).clamp(-half, half);
        self.last_time_usec = target;
        ((period as i64) + adjust_clamped).max(500) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spsc_empty_full_bounds() {
        let mut storage = [0u8; 10]; // non-power-of-two capacity
        let ring = SpscRing::new(storage.len());
        assert!(ring.is_empty());
        assert_eq!(ring.free(), 10);

        let mut out = [0u8; 4];
        assert_eq!(unsafe { ring.pop(storage.as_ptr(), &mut out) }, 0);
        assert_eq!(unsafe { ring.push(storage.as_mut_ptr(), &[]) }, 0);

        let data = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        assert_eq!(unsafe { ring.push(storage.as_mut_ptr(), &data) }, 10);
        assert_eq!(ring.len(), 10);
        assert_eq!(ring.free(), 0);
        assert_eq!(unsafe { ring.push(storage.as_mut_ptr(), &[99]) }, 0);

        let mut full_out = [0u8; 12];
        assert_eq!(unsafe { ring.pop(storage.as_ptr(), &mut full_out) }, 10);
        assert_eq!(&full_out[..10], &data[..10]);
        assert!(ring.is_empty());
    }

    #[test]
    fn spsc_wrap_around_zero_drop() {
        let mut storage = [0u8; 13];
        let ring = SpscRing::new(storage.len());
        let mut produced = 0u32;
        let mut consumed = 0u32;

        for round in 0..500u32 {
            let chunk_len = ((round % 9) + 1) as usize;
            let mut in_buf = [0u8; 9];
            for slot in &mut in_buf[..chunk_len] {
                *slot = (produced & 0xFF) as u8;
                produced += 1;
            }
            let wrote = unsafe { ring.push(storage.as_mut_ptr(), &in_buf[..chunk_len]) };
            assert_eq!(wrote, chunk_len);

            let mut out_buf = [0u8; 9];
            let read = unsafe { ring.pop(storage.as_ptr(), &mut out_buf[..chunk_len]) };
            assert_eq!(read, chunk_len);
            for &b in &out_buf[..read] {
                assert_eq!(b, (consumed & 0xFF) as u8);
                consumed += 1;
            }
        }
        assert_eq!(produced, consumed);
        assert!(ring.is_empty());

        assert_eq!(unsafe { ring.push(storage.as_mut_ptr(), &[1, 2, 3, 4]) }, 4);
        ring.reset();
        assert!(ring.is_empty());
    }

    #[test]
    fn spsc_concurrent_producer_consumer() {
        const CAP: usize = 137; // prime non-power-of-two capacity
        const TOTAL: usize = 256 * 1024;
        let mut storage = vec![0u8; CAP];
        let ring = SpscRing::new(CAP);
        let storage_addr = storage.as_mut_ptr() as usize;
        let done = std::sync::atomic::AtomicBool::new(false);

        std::thread::scope(|s| {
            let obs = s.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    assert!(ring.len() <= CAP, "SpscRing::len() exceeded capacity");
                }
            });

            let prod = s.spawn(|| {
                let ptr = storage_addr as *mut u8;
                let mut sent = 0usize;
                let mut chunk = [0u8; 53];
                while sent < TOTAL {
                    let take = chunk.len().min(TOTAL - sent);
                    for (i, slot) in chunk[..take].iter_mut().enumerate() {
                        *slot = (((sent + i).wrapping_mul(31)) & 0xFF) as u8;
                    }
                    let mut off = 0usize;
                    while off < take {
                        let w = unsafe { ring.push(ptr, &chunk[off..take]) };
                        if w == 0 {
                            std::thread::yield_now();
                        } else {
                            off += w;
                        }
                    }
                    sent += take;
                }
            });

            let cons = s.spawn(|| {
                let ptr = storage_addr as *const u8;
                let mut got = 0usize;
                let mut buf = [0u8; 41];
                while got < TOTAL {
                    let r = unsafe { ring.pop(ptr, &mut buf) };
                    if r == 0 {
                        std::thread::yield_now();
                    } else {
                        for &b in &buf[..r] {
                            let expected = ((got.wrapping_mul(31)) & 0xFF) as u8;
                            assert_eq!(b, expected, "mismatch at byte {got}");
                            got += 1;
                        }
                    }
                }
            });

            prod.join().unwrap();
            cons.join().unwrap();
            done.store(true, Ordering::Release);
            obs.join().unwrap();
        });
        assert!(ring.is_empty());
    }

    #[test]
    fn backend_selection_matrix() {
        assert_eq!(parse_env_override(None), EnvOverride::Auto);
        assert_eq!(parse_env_override(Some(b"")), EnvOverride::Auto);
        assert_eq!(parse_env_override(Some(b"unknown")), EnvOverride::Auto);
        assert_eq!(parse_env_override(Some(b"pipewire")), EnvOverride::PipeWire);
        assert_eq!(parse_env_override(Some(b"PULSE")), EnvOverride::Pulse);
        assert_eq!(parse_env_override(Some(b"Alsa")), EnvOverride::Alsa);

        // PipeWire primary
        assert_eq!(select_backend(EnvOverride::Auto, true, true, true), Some(AudioBackend::PipeWire));
        // Pre-1.2.0 PipeWire host (pw_ok=false) falls back to Pulse, then ALSA
        assert_eq!(select_backend(EnvOverride::Auto, false, true, true), Some(AudioBackend::Pulse));
        assert_eq!(select_backend(EnvOverride::Auto, false, false, true), Some(AudioBackend::Alsa));
        assert_eq!(select_backend(EnvOverride::Auto, false, false, false), None);

        // WINE_AUDIO_DRIVER=pulse|alsa|pipewire overrides
        assert_eq!(select_backend(EnvOverride::Pulse, true, true, true), Some(AudioBackend::Pulse));
        assert_eq!(select_backend(EnvOverride::Pulse, true, false, true), Some(AudioBackend::PipeWire));
        assert_eq!(select_backend(EnvOverride::Alsa, true, true, true), Some(AudioBackend::Alsa));
        assert_eq!(select_backend(EnvOverride::Alsa, false, true, false), Some(AudioBackend::Pulse));
        assert_eq!(select_backend(EnvOverride::PipeWire, false, true, true), Some(AudioBackend::Pulse));
    }

    #[test]
    fn quantum_target_respects_client_and_host() {
        assert_eq!(target_quantum_frames(0, 48_000, 0), 256);
        assert_eq!(target_quantum_frames(0, 48_000, 128), 256);
        assert_eq!(target_quantum_frames(0, 48_000, 512), 512);
        assert_eq!(target_quantum_frames(100_000, 48_000, 128), 480);
        assert_eq!(target_quantum_frames(10_000, 48_000, 128), 128);
        assert_eq!(target_quantum_frames(50_000_000, 48_000, 128), MAX_QUANTUM_FRAMES);
    }

    #[test]
    fn timer_grid_compensates_wakeup_overshoot() {
        let mut grid = TimerGrid::new();
        let period = 10_000u64;
        let mut now = 1_000_000u64;
        let mut next = grid.next_delay_usec(period, 1, now);
        assert_eq!(next, period);

        for _ in 0..100 {
            // Simulate +600 us OS timer slack/overshoot on every wakeup.
            now += next + 600;
            next = grid.next_delay_usec(period, 1, now);
            assert!((period / 2..=period + period / 2).contains(&next));
        }
        let expected_end = 1_000_000u64 + 100 * period;
        assert_eq!(grid.last_time_usec, expected_end);
        assert_eq!(next, period - 600);
    }

    #[test]
    fn timer_grid_reacquires_on_jump_and_source_switch() {
        let mut grid = TimerGrid::new();
        let period = 10_000u64;
        assert_eq!(grid.next_delay_usec(period, 1, 50_000), period);
        // Jump > 1s forward resets grid without giant negative delay.
        assert_eq!(grid.next_delay_usec(period, 1, 2_050_000), period);
        // Re-acquires cleanly on the following tick.
        assert_eq!(grid.next_delay_usec(period, 1, 2_060_000), period);
        assert_eq!(grid.next_delay_usec(period, 1, 2_070_500), period - 500);
        // Switching clock source (PipeWire -> monotonic) resets cleanly.
        assert_eq!(grid.next_delay_usec(period, 2, 9_000_000), period);
        assert_eq!(grid.next_delay_usec(period, 2, 9_010_400), period - 400);
    }
}
