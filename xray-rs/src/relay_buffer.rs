use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, OnceLock};

pub const TIER_SIZES: [usize; 4] = [16 * 1024, 32 * 1024, 64 * 1024, 128 * 1024];
const TIER_POOL_CAPS: [usize; 4] = [1024, 256, 128, 64];
const LARGE_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const GROW_FULL_STREAK: u32 = 4;
const SHRINK_LIGHT_STREAK: u32 = 8;

struct BufferPools {
    buckets: [Mutex<Vec<Vec<u8>>>; 4],
}

fn pools() -> &'static BufferPools {
    static POOLS: OnceLock<BufferPools> = OnceLock::new();
    POOLS.get_or_init(|| BufferPools {
        buckets: [
            Mutex::new(Vec::new()),
            Mutex::new(Vec::new()),
            Mutex::new(Vec::new()),
            Mutex::new(Vec::new()),
        ],
    })
}

fn acquire_from_pool(tier: usize) -> Vec<u8> {
    let size = TIER_SIZES[tier];
    let bucket = &pools().buckets[tier];
    let mut guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(buf) = guard.pop() {
        if buf.len() == size {
            return buf;
        }
    }
    drop(guard);
    vec![0u8; size]
}

fn release_to_pool(tier: usize, buf: Vec<u8>) {
    if buf.len() != TIER_SIZES[tier] {
        return;
    }
    let bucket = &pools().buckets[tier];
    let mut guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() < TIER_POOL_CAPS[tier] {
        guard.push(buf);
    }
}

pub fn max_tier_for_memory_bytes(total_memory_bytes: u64) -> usize {
    if total_memory_bytes > LARGE_MEMORY_BYTES {
        3
    } else {
        2
    }
}

fn max_tier() -> usize {
    static MAX_TIER: OnceLock<usize> = OnceLock::new();
    *MAX_TIER.get_or_init(|| {
        max_tier_for_memory_bytes(crate::reality::detect_total_memory_bytes())
    })
}

pub struct RelayBuffer {
    data: Vec<u8>,
    tier: Option<usize>,
    pooled: bool,
    max_tier: usize,
    fixed_size: Option<usize>,
    full_streak: u32,
    light_streak: u32,
}

impl RelayBuffer {
    pub fn for_policy(buffer_size_kb: Option<i32>) -> Self {
        match buffer_size_kb {
            Some(kb) if kb > 0 => Self {
                data: Vec::new(),
                tier: None,
                pooled: false,
                max_tier: 0,
                fixed_size: Some(((kb as usize) * 1024).clamp(1024, 1024 * 1024)),
                full_streak: 0,
                light_streak: 0,
            },
            _ => Self {
                data: Vec::new(),
                tier: None,
                pooled: true,
                max_tier: max_tier(),
                fixed_size: None,
                full_streak: 0,
                light_streak: 0,
            },
        }
    }

    pub fn prepare(&mut self) {
        if self.pooled {
            if self.tier.is_none() {
                self.data = acquire_from_pool(0);
                self.tier = Some(0);
            }
            return;
        }
        if let Some(size) = self.fixed_size {
            if self.data.len() < size {
                self.data.clear();
                self.data.resize(size, 0);
            }
        }
    }

    pub fn grow(&mut self) -> bool {
        if !self.pooled {
            return false;
        }
        let Some(tier) = self.tier else {
            return false;
        };
        if tier >= self.max_tier {
            return false;
        }
        let next = tier + 1;
        let new_buf = acquire_from_pool(next);
        let old_buf = std::mem::replace(&mut self.data, new_buf);
        self.tier = Some(next);
        release_to_pool(tier, old_buf);
        true
    }

    pub fn shrink(&mut self) -> bool {
        if !self.pooled {
            return false;
        }
        let Some(tier) = self.tier else {
            return false;
        };
        if tier == 0 {
            return false;
        }
        let next = tier - 1;
        let new_buf = acquire_from_pool(next);
        let old_buf = std::mem::replace(&mut self.data, new_buf);
        self.tier = Some(next);
        release_to_pool(tier, old_buf);
        true
    }

    pub fn record_read(&mut self, n: usize) {
        if !self.pooled || self.tier.is_none() {
            return;
        }
        let cap = self.data.len();
        if n >= cap {
            self.full_streak = self.full_streak.saturating_add(1);
        } else {
            self.full_streak = 0;
        }
        if n.saturating_mul(4) <= cap {
            self.light_streak = self.light_streak.saturating_add(1);
        } else {
            self.light_streak = 0;
        }
    }

    pub fn adjust(&mut self) {
        if !self.pooled || self.tier.is_none() {
            return;
        }
        if self.full_streak >= GROW_FULL_STREAK {
            self.full_streak = 0;
            self.grow();
        } else if self.light_streak >= SHRINK_LIGHT_STREAK {
            self.light_streak = 0;
            self.shrink();
        }
    }

    pub fn reset(&mut self) {
        self.full_streak = 0;
        self.light_streak = 0;
        if let Some(tier) = self.tier.take() {
            let buf = std::mem::take(&mut self.data);
            if self.pooled {
                release_to_pool(tier, buf);
            }
        } else if !self.pooled {
            self.data.clear();
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

impl Deref for RelayBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.data
    }
}

impl DerefMut for RelayBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl Drop for RelayBuffer {
    fn drop(&mut self) {
        self.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_tier_threshold() {
        assert_eq!(max_tier_for_memory_bytes(2 * 1024 * 1024 * 1024), 2);
        assert_eq!(max_tier_for_memory_bytes(4 * 1024 * 1024 * 1024), 2);
        assert_eq!(max_tier_for_memory_bytes(4 * 1024 * 1024 * 1024 + 1), 3);
    }

    #[test]
    fn pooled_buffer_grows_to_cap_and_recycles() {
        let mut buf = RelayBuffer {
            data: Vec::new(),
            tier: None,
            pooled: true,
            max_tier: 3,
            fixed_size: None,
            full_streak: 0,
            light_streak: 0,
        };
        buf.prepare();
        assert_eq!(buf.len(), TIER_SIZES[0]);
        assert!(buf.grow());
        assert_eq!(buf.len(), TIER_SIZES[1]);
        assert!(buf.grow());
        assert_eq!(buf.len(), TIER_SIZES[2]);
        assert!(buf.grow());
        assert_eq!(buf.len(), TIER_SIZES[3]);
        assert!(!buf.grow());
        buf.reset();
        assert!(buf.is_empty());
        buf.prepare();
        assert_eq!(buf.len(), TIER_SIZES[0]);
    }

    #[test]
    fn adaptive_grow_needs_four_consecutive_full_reads_and_respects_max_tier() {
        let mut buf = RelayBuffer {
            data: Vec::new(),
            tier: None,
            pooled: true,
            max_tier: 2,
            fixed_size: None,
            full_streak: 0,
            light_streak: 0,
        };
        buf.prepare();
        assert_eq!(buf.len(), TIER_SIZES[0]);
        for _ in 0..3 {
            let cap = buf.len();
            buf.record_read(cap);
            buf.adjust();
            assert_eq!(buf.len(), TIER_SIZES[0]);
        }
        let cap = buf.len();
        buf.record_read(cap - 1);
        buf.adjust();
        assert_eq!(buf.len(), TIER_SIZES[0]);

        for _ in 0..4 {
            let cap = buf.len();
            buf.record_read(cap);
            buf.adjust();
        }
        assert_eq!(buf.len(), TIER_SIZES[1]);

        for _ in 0..4 {
            let cap = buf.len();
            buf.record_read(cap);
            buf.adjust();
        }
        assert_eq!(buf.len(), TIER_SIZES[2]);

        for _ in 0..8 {
            let cap = buf.len();
            buf.record_read(cap);
            buf.adjust();
        }
        assert_eq!(buf.len(), TIER_SIZES[2]);

        buf.max_tier = 3;
        for _ in 0..4 {
            let cap = buf.len();
            buf.record_read(cap);
            buf.adjust();
        }
        assert_eq!(buf.len(), TIER_SIZES[3]);
    }

    #[test]
    fn adaptive_shrink_returns_light_buffer_to_smaller_tier() {
        let mut buf = RelayBuffer::for_policy(None);
        buf.prepare();
        assert!(buf.grow());
        assert!(buf.grow());
        assert_eq!(buf.len(), TIER_SIZES[2]);

        for _ in 0..7 {
            let cap = buf.len();
            buf.record_read(cap / 8);
            buf.adjust();
            assert_eq!(buf.len(), TIER_SIZES[2]);
        }
        let cap = buf.len();
        buf.record_read(cap / 8);
        buf.adjust();
        assert_eq!(buf.len(), TIER_SIZES[1]);

        for _ in 0..3 {
            let cap = buf.len();
            buf.record_read(cap);
            buf.adjust();
        }
        for _ in 0..7 {
            let cap = buf.len();
            buf.record_read(cap / 8);
            buf.adjust();
        }
        assert_eq!(buf.len(), TIER_SIZES[1]);
        let cap = buf.len();
        buf.record_read(cap / 8);
        buf.adjust();
        assert_eq!(buf.len(), TIER_SIZES[0]);

        for _ in 0..10 {
            let cap = buf.len();
            buf.record_read(1);
            buf.adjust();
        }
        assert_eq!(buf.len(), TIER_SIZES[0]);
    }

    #[test]
    fn fixed_buffer_ignores_pool_growth() {
        let mut buf = RelayBuffer::for_policy(Some(24));
        buf.prepare();
        assert_eq!(buf.len(), 24 * 1024);
        assert!(!buf.grow());
        for _ in 0..10 {
            buf.record_read(24 * 1024);
            buf.adjust();
        }
        assert_eq!(buf.len(), 24 * 1024);
        for _ in 0..10 {
            buf.record_read(1);
            buf.adjust();
        }
        assert_eq!(buf.len(), 24 * 1024);
        buf.reset();
        assert!(buf.is_empty());
        buf.prepare();
        assert_eq!(buf.len(), 24 * 1024);
    }
}
