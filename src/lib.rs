//! xorfilter: zero-dependency Rust Xor8 probabilistic set membership filter (Graf & Lemire, arXiv:1912.08258).

use std::collections::{HashSet, VecDeque, hash_map::RandomState};
use std::hash::BuildHasher;

const REGIONS: usize = 3;

/// An immutable approximate-membership filter for a fixed set of `u64` keys.
///
/// Every construction key matches. Queries for other keys can also match.
pub struct Xor8 {
    positions: PositionHashes,
    fingerprint_hash: RandomState,
    fingerprints: Box<[u8]>,
}

impl Xor8 {
    /// Builds a filter from the given keys. Duplicate keys represent one set member.
    pub fn new(keys: &[u64]) -> Self {
        Self::from_representations(keys.iter().copied())
    }

    /// Builds a filter by deterministically hashing each byte key to a `u64`.
    ///
    /// Distinct byte keys with the same hash share a representation. An absent key
    /// that shares a representation with an inserted key will match, providing
    /// another source of false positives alongside fingerprint matches.
    pub fn from_bytes(keys: &[&[u8]]) -> Self {
        Self::from_representations(byte_representations(keys, hash_bytes))
    }

    /// Queries a filter built with [`Self::from_bytes`] for a byte key.
    pub fn contains_bytes(&self, key: &[u8]) -> bool {
        self.contains(hash_bytes(key))
    }

    fn from_representations(keys: impl Iterator<Item = u64>) -> Self {
        let fingerprint_hash = RandomState::new();
        let position_seed = RandomState::new().hash_one(0_u64);
        let (positions, fingerprints) = build(keys, position_seeds(position_seed), |key| {
            fingerprint_hash.hash_one(key) as u8
        });

        Self {
            positions,
            fingerprint_hash,
            fingerprints,
        }
    }

    /// Returns whether the filter reports probable membership for `key`.
    pub fn contains(&self, key: u64) -> bool {
        self.positions.read(key, &self.fingerprints) == self.fingerprint_hash.hash_one(key) as u8
    }
}

#[derive(Clone, Copy)]
struct PositionHashes {
    seeds: [u64; REGIONS],
    block_length: usize,
}

impl PositionHashes {
    fn slots(self, key: u64) -> [usize; REGIONS] {
        std::array::from_fn(|region| {
            let offset = mix(key ^ self.seeds[region]) % self.block_length as u64;
            region * self.block_length + offset as usize
        })
    }

    fn capacity(self) -> usize {
        REGIONS * self.block_length
    }

    fn read(self, key: u64, fingerprints: &[u8]) -> u8 {
        let [first, second, third] = self.slots(key);
        fingerprints[first] ^ fingerprints[second] ^ fingerprints[third]
    }
}

fn block_length(key_count: usize) -> usize {
    let base_capacity = (123 * key_count as u128 / 100 + 32) as usize;
    base_capacity.div_ceil(REGIONS)
}

fn position_seeds(mut state: u64) -> impl FnMut() -> [u64; REGIONS] {
    move || {
        std::array::from_fn(|_| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            mix(state)
        })
    }
}

// SplitMix64 output mixer.
fn mix(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn hash_bytes(key: &[u8]) -> u64 {
    key.chunks(8).fold(mix(key.len() as u64), |hash, chunk| {
        let mut word = [0; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        mix(hash ^ u64::from_le_bytes(word))
    })
}

fn byte_representations<'a>(
    keys: &'a [&[u8]],
    hash: impl FnMut(&[u8]) -> u64 + 'a,
) -> impl Iterator<Item = u64> + 'a {
    keys.iter().copied().map(hash)
}

fn distinct_keys(keys: impl Iterator<Item = u64>) -> Vec<u64> {
    // Insert individually so the set grows with the distinct count.
    let mut seen = HashSet::new();
    for key in keys {
        seen.insert(key);
    }
    seen.into_iter().collect()
}

fn build(
    keys: impl Iterator<Item = u64>,
    mut next_seeds: impl FnMut() -> [u64; REGIONS],
    fingerprint: impl Fn(u64) -> u8,
) -> (PositionHashes, Box<[u8]>) {
    // Duplicate keys and equal byte-key representations share one edge.
    let keys = distinct_keys(keys);
    let block_length = block_length(keys.len());

    loop {
        let positions = PositionHashes {
            seeds: next_seeds(),
            block_length,
        };

        if let Some(stack) = peel(&keys, positions) {
            return (
                positions,
                assign_fingerprints(&stack, positions, fingerprint),
            );
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    count: u32,
    xor_mask: u64,
}

impl Bucket {
    fn add(self, key: u64) -> Option<Self> {
        Some(Self {
            count: self.count.checked_add(1)?,
            xor_mask: self.xor_mask ^ key,
        })
    }

    fn remove(self, key: u64) -> Self {
        Self {
            count: self.count - 1,
            xor_mask: self.xor_mask ^ key,
        }
    }

    fn singleton(self) -> Option<u64> {
        (self.count == 1).then_some(self.xor_mask)
    }
}

fn peel(keys: &[u64], positions: PositionHashes) -> Option<Vec<(u64, usize)>> {
    let mut buckets = vec![Bucket::default(); positions.capacity()];
    for &key in keys {
        for slot in positions.slots(key) {
            buckets[slot] = buckets[slot].add(key)?;
        }
    }

    let mut queue: VecDeque<_> = buckets
        .iter()
        .enumerate()
        .filter_map(|(slot, bucket)| bucket.singleton().map(|_| slot))
        .collect();
    let mut stack = Vec::with_capacity(keys.len());

    while let Some(slot) = queue.pop_front() {
        let Some(key) = buckets[slot].singleton() else {
            continue;
        };
        stack.push((key, slot));

        for neighbor in positions.slots(key) {
            let bucket = &mut buckets[neighbor];
            *bucket = bucket.remove(key);
            if bucket.singleton().is_some() {
                queue.push_back(neighbor);
            }
        }
    }

    (stack.len() == keys.len()).then_some(stack)
}

fn assign_fingerprints(
    stack: &[(u64, usize)],
    positions: PositionHashes,
    fingerprint: impl Fn(u64) -> u8,
) -> Box<[u8]> {
    let mut fingerprints = vec![0; positions.capacity()].into_boxed_slice();

    // Each peel slot is distinct, so it still contains zero at assignment time.
    for &(key, slot) in stack.iter().rev() {
        fingerprints[slot] = fingerprint(key) ^ positions.read(key, &fingerprints);
    }

    fingerprints
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn colliding_byte_keys_reach_mapping_with_the_same_hash() {
        let keys: [&[u8]; 2] = [b"first", b"a different key"];
        let representation = 0x1234_5678_9abc_def0;
        let mut hash_inputs = keys.into_iter();
        let mapping_inputs = Cell::new(0);
        let representations = byte_representations(&keys, |key| {
            assert_eq!(hash_inputs.next(), Some(key));
            representation
        })
        .inspect(|&key| {
            assert_eq!(key, representation);
            mapping_inputs.set(mapping_inputs.get() + 1);
        });

        let mut seeds = Some(position_seeds(0)());
        let (positions, table) = build(
            representations,
            || {
                assert_eq!(mapping_inputs.get(), keys.len());
                seeds
                    .take()
                    .expect("one representation should peel on the first attempt")
            },
            |key| {
                assert_eq!(key, representation);
                0xa5
            },
        );

        assert!(hash_inputs.next().is_none());
        assert_eq!(table.len(), block_length(1) * REGIONS);
        assert_eq!(positions.read(representation, &table), 0xa5);
    }

    #[test]
    fn bucket_tracks_count_and_xor_mask_through_addition_and_removal() {
        let first = 0x1234_5678_9abc_def0;
        let second = 0x0f0f_f0f0_0f0f_f0f0;
        let empty = Bucket::default();
        assert_eq!((empty.count, empty.xor_mask), (0, 0));
        assert_eq!(empty.singleton(), None);
        assert_eq!(empty.add(0).unwrap().singleton(), Some(0));

        let one = empty.add(first).unwrap();
        assert_eq!((one.count, one.xor_mask), (1, first));
        assert_eq!(one.singleton(), Some(first));

        let two = one.add(second).unwrap();
        assert_eq!((two.count, two.xor_mask), (2, first ^ second));
        assert_eq!(two.singleton(), None);

        let remaining = two.remove(first);
        assert_eq!((remaining.count, remaining.xor_mask), (1, second));
        assert_eq!(remaining.singleton(), Some(second));

        let restored = two.remove(second);
        assert_eq!(
            (restored.count, restored.xor_mask),
            (one.count, one.xor_mask)
        );
        assert_eq!(restored.singleton(), Some(first));

        let drained = restored.remove(first);
        assert_eq!(
            (drained.count, drained.xor_mask),
            (empty.count, empty.xor_mask)
        );
        assert_eq!(drained.singleton(), None);
    }

    #[test]
    fn rounds_exact_capacity_into_three_equal_regions() {
        for (key_count, capacity) in [(0, 33), (2, 36), (4, 36), (100, 156)] {
            let positions = PositionHashes {
                seeds: position_seeds(0)(),
                block_length: block_length(key_count),
            };
            assert_eq!(positions.capacity(), capacity);

            for key in [0, 78, 95, u64::MAX] {
                for (region, slot) in positions.slots(key).into_iter().enumerate() {
                    let start = region * (capacity / REGIONS);
                    assert!((start..start + capacity / REGIONS).contains(&slot));
                }
            }
        }
    }

    #[test]
    fn duplicate_heavy_input_maps_only_distinct_keys() {
        for (expected_keys, capacity) in [(&[78][..], 33), (&[78, 95][..], 36)] {
            let input = expected_keys.repeat(100_000);
            let mut compact = distinct_keys(input.iter().copied());
            compact.sort_unstable();
            assert_eq!(compact, expected_keys);

            let (positions, table) = build(input.into_iter(), position_seeds(0), |key| key as u8);
            assert_eq!(table.len(), capacity);
            for &key in expected_keys {
                assert_eq!(positions.read(key, &table), key as u8);
            }
        }
    }

    #[test]
    fn retries_with_fresh_position_hashes_and_uses_only_the_successful_stack() {
        let keys = [78, 95];
        let mut next_seeds = position_seeds(0);
        let failed_seeds = next_seeds();
        let successful_seeds = next_seeds();
        let failed = PositionHashes {
            seeds: failed_seeds,
            block_length: 12,
        };
        let successful = PositionHashes {
            seeds: successful_seeds,
            ..failed
        };

        assert_eq!(failed.slots(78), failed.slots(95));
        assert!(peel(&keys, failed).is_none());
        // This input can peel key 1 and still fail with two keys left.
        assert_ne!(failed.slots(1), failed.slots(78));
        assert!(peel(&[1, 78, 95], failed).is_none());
        // Four buckets start as singletons. Only two keys should be peeled.
        assert_eq!(peel(&keys, successful), Some(vec![(78, 13), (95, 14)]));
        let all_seeds: HashSet<_> = failed_seeds.into_iter().chain(successful_seeds).collect();
        assert_eq!(all_seeds.len(), 2 * REGIONS);

        // Changing the fingerprint function leaves the choice of position hashes intact.
        for fingerprint_mask in [0, 0xff] {
            let fingerprint = |key: u64| key as u8 ^ fingerprint_mask;
            let mut next_seeds = position_seeds(0);
            let mut expected_attempts = [failed_seeds, successful_seeds].into_iter();
            let attempts = Cell::new(0);
            let assignments = Cell::new(0);
            let (positions, table) = build(
                keys.into_iter(),
                || {
                    let seeds = next_seeds();
                    assert_eq!(Some(seeds), expected_attempts.next());
                    attempts.set(attempts.get() + 1);
                    seeds
                },
                |key| {
                    assert_eq!(attempts.get(), 2);
                    assignments.set(assignments.get() + 1);
                    fingerprint(key)
                },
            );

            assert_eq!(attempts.get(), 2);
            assert_eq!(assignments.get(), keys.len());
            assert_eq!(positions.seeds, successful_seeds);
            assert_eq!(table.len(), 36);
            for &key in &keys {
                assert_eq!(positions.read(key, &table), fingerprint(key));
            }
        }
    }

    #[test]
    fn empty_input_builds_a_zeroed_table() {
        let (_, table) = build(std::iter::empty(), position_seeds(0), |_| {
            panic!("empty input has no fingerprints to assign")
        });

        assert_eq!(table.as_ref(), &[0; 33]);
    }

    #[test]
    fn each_reverse_assignment_reconstructs_the_key_fingerprint() {
        let keys = [1, 6, 14, 54];
        let mut next_seeds = position_seeds(0);
        next_seeds();
        let positions = PositionHashes {
            seeds: next_seeds(),
            block_length: block_length(keys.len()),
        };
        let stack = peel(&keys, positions).expect("fixture should peel");
        assert_eq!(stack, [(54, 1), (14, 6), (6, 22), (1, 17)]);

        let fingerprint = |key| key as u8;
        let mut previous = vec![0; positions.capacity()].into_boxed_slice();
        for index in (0..stack.len()).rev() {
            let (key, slot) = stack[index];
            let [first, second, third] = positions.slots(key);
            let assigned = assign_fingerprints(&stack[index..], positions, fingerprint);

            assert_eq!(
                assigned[slot],
                fingerprint(key) ^ previous[first] ^ previous[second] ^ previous[third]
            );
            for &(key, _) in &stack[index..] {
                let [first, second, third] = positions.slots(key);
                assert_eq!(
                    assigned[first] ^ assigned[second] ^ assigned[third],
                    fingerprint(key)
                );
            }
            previous = assigned;
        }
    }

    #[test]
    fn lookup_compares_the_xor_of_all_three_mapped_entries() {
        let key = 78;
        let positions = PositionHashes {
            seeds: position_seeds(0)(),
            block_length: 12,
        };
        let fingerprint_hash = RandomState::new();
        let fingerprint = fingerprint_hash.hash_one(key) as u8;
        let [first, second, third] = [9, 13, 26];
        let mut fingerprints = vec![0; positions.capacity()].into_boxed_slice();
        fingerprints[first] = 0x12;
        fingerprints[second] = 0x34;
        fingerprints[third] = fingerprint ^ 0x12 ^ 0x34;
        let mut filter = Xor8 {
            positions,
            fingerprint_hash,
            fingerprints,
        };

        assert!(filter.contains(key));
        for slot in [first, second, third] {
            filter.fingerprints[slot] ^= 1;
            assert!(!filter.contains(key));
            filter.fingerprints[slot] ^= 1;
        }
    }
}
