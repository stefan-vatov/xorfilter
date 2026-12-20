use std::sync::Barrier;
use std::thread;

use xorfilter::Xor8;

#[test]
fn every_construction_key_matches() {
    let mut keys: Vec<_> = (0..1_000).collect();
    keys.extend([42, u64::MAX]);
    let filter = Xor8::new(&keys);

    for key in keys {
        assert!(filter.contains(key));
    }
}

#[test]
fn false_positive_rate_stays_below_one_and_a_half_percent() {
    const KEY_COUNT: u64 = 4_096;
    const PROBE_COUNT: u64 = 10_000;
    const FALSE_POSITIVE_LIMIT: usize = 150;

    let keys: Vec<_> = (0..KEY_COUNT).collect();
    let filter = Xor8::new(&keys);
    let false_positives = (KEY_COUNT..KEY_COUNT + PROBE_COUNT)
        .filter(|&key| filter.contains(key))
        .count();

    // A rate of 1/256 gives about 39 matches on these disjoint probes.
    assert!(
        false_positives < FALSE_POSITIVE_LIMIT,
        "{false_positives} false positives across {PROBE_COUNT} probes, expected fewer than {FALSE_POSITIVE_LIMIT}"
    );
}

#[test]
fn every_byte_construction_key_matches() {
    let keys: [&[u8]; 6] = [
        b"",
        b"abc",
        b"abc\0",
        b"abcdefgh",
        b"abcdefgh\0\xffijmnopq",
        b"abc",
    ];
    let filter = Xor8::from_bytes(&keys);

    for key in keys {
        assert!(
            filter.contains_bytes(key),
            "missing construction key {key:?}"
        );
    }
}

#[test]
fn randomized_integer_and_byte_construction_keys_match() {
    let mut state = 0x9ef4_2d8c_61a7_b350_u64;
    let mut next_word = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        state
    };
    let byte_lengths = [0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 65, 257];

    for count in [1, 2, 16, 128, 1_024, 4_096] {
        let integers: Vec<_> = (0..count).map(|_| next_word()).collect();
        let bytes: Vec<Vec<u8>> = (0..count)
            .map(|index| {
                let length = byte_lengths[index % byte_lengths.len()];
                (0..length).map(|_| (next_word() >> 56) as u8).collect()
            })
            .collect();
        let byte_keys: Vec<_> = bytes.iter().map(Vec::as_slice).collect();
        let integers_filter = Xor8::new(&integers);
        let bytes_filter = Xor8::from_bytes(&byte_keys);

        for (index, (&integer, &byte_key)) in integers.iter().zip(&byte_keys).enumerate() {
            assert!(
                integers_filter.contains(integer),
                "integer #{index} of {count}"
            );
            assert!(
                bytes_filter.contains_bytes(byte_key),
                "byte key #{index} of {count}"
            );
        }
    }
}

#[test]
fn boundary_keys_match_after_the_input_is_overwritten_and_dropped() {
    let boundary_keys = [0, u64::MAX, 1, (1 << 63) - 1, 1 << 63, u64::MAX - 1];
    for distinct_keys in [&boundary_keys[..1], &boundary_keys[..2], &boundary_keys[..]] {
        let mut input = distinct_keys.repeat(128);
        let filter = Xor8::new(&input);
        input.fill(42);
        drop(input);

        for &key in distinct_keys {
            assert!(filter.contains(key), "missing construction key {key}");
        }
    }
}

#[test]
fn concurrent_readers_find_every_construction_key() {
    const READER_COUNT: usize = 4;
    let keys: Vec<_> = (0..4_096).map(|offset| u64::MAX - offset).collect();
    let filter = Xor8::new(&keys);
    let encoded_keys: Vec<_> = keys.iter().map(|key| key.to_le_bytes()).collect();
    let byte_filter = {
        let mut input = encoded_keys.clone();
        let byte_keys: Vec<_> = input.iter().map(|key| key.as_slice()).collect();
        let filter = Xor8::from_bytes(&byte_keys);
        input.fill([0; 8]);
        filter
    };
    let start = Barrier::new(READER_COUNT);

    thread::scope(|scope| {
        for _ in 0..READER_COUNT {
            scope.spawn(|| {
                start.wait();
                for (&key, bytes) in keys.iter().zip(&encoded_keys) {
                    assert!(filter.contains(key), "missing construction key {key}");
                    assert!(
                        byte_filter.contains_bytes(bytes),
                        "missing byte construction key"
                    );
                }
            });
        }
    });
}
