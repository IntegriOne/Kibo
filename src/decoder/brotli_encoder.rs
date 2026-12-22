//! Block-based Brotli compressor from decoder.BrotliEncoder.
use std::{cmp::Reverse, collections::BinaryHeap};

const WINDOW_BITS: usize = 22;
const MAX_DISTANCE: usize = (1 << WINDOW_BITS) - 16;
const BLOCK: usize = 1 << 18;
const MIN_MATCH: usize = 4;
const HASH_BITS: u32 = 16;
const MAX_CHAIN: usize = 32;
const NONE: usize = usize::MAX;
const INSERT_EXTRA: [usize; 24] = [
    0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24,
];
const COPY_EXTRA: [usize; 24] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24,
];
const INSERT_BASE: [usize; 24] = bases(0, INSERT_EXTRA);
const COPY_BASE: [usize; 24] = bases(2, COPY_EXTRA);
const CELL: [[usize; 3]; 3] = [[2, 3, 6], [4, 5, 8], [7, 9, 10]];
const LENGTH_ORDER: [usize; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const LENGTH_CODE: [usize; 6] = [0, 7, 3, 2, 1, 15];
const LENGTH_BITS: [usize; 6] = [2, 4, 3, 2, 2, 4];

const fn bases(mut first: usize, extra: [usize; 24]) -> [usize; 24] {
    let mut base = [0; 24];
    let mut i = 0;
    while i < base.len() {
        base[i] = first;
        first += 1 << extra[i];
        i += 1;
    }
    base
}
struct Command<'a> {
    literal: &'a [u8],
    copy: usize,
    distance: usize,
}
impl Command<'_> {
    fn codes(&self) -> (usize, usize) {
        (
            INSERT_BASE.partition_point(|&x| x <= self.literal.len()) - 1,
            COPY_BASE.partition_point(|&x| x <= self.copy) - 1,
        )
    }
    fn symbol(&self) -> usize {
        let (i, c) = self.codes();
        CELL[i >> 3][c >> 3] * 64 + ((i & 7) << 3) + (c & 7)
    }
}
fn distance_code(distance: usize, last: usize) -> (usize, usize) {
    if distance == last {
        return (0, 0);
    }
    let d = distance + 3;
    let bits = d.ilog2() as usize - 1;
    (16 + 2 * (bits - 1) + ((d >> bits) & 1), bits)
}

struct Matches<'a> {
    data: &'a [u8],
    head: Vec<usize>,
    // Only the last window can ever be referenced.
    previous: Vec<usize>,
}
impl<'a> Matches<'a> {
    fn hash(&self, at: usize) -> Option<usize> {
        let word = self.data.get(at..)?.first_chunk::<4>()?;
        let v = u32::from_le_bytes(*word);
        Some((v.wrapping_mul(0x9e3779b1) >> (32 - HASH_BITS)) as usize)
    }
    fn remember(&mut self, at: usize) {
        let Some(h) = self.hash(at) else {
            return;
        };
        let slot = at % self.previous.len();
        self.previous[slot] = self.head[h];
        self.head[h] = at;
    }
    fn commands(&mut self, from: usize, to: usize) -> Vec<Command<'a>> {
        let mut result = Vec::new();
        let mut literals = from;
        let mut at = from;
        while at < to {
            let (mut best, mut distance) = (0, 0);
            if at + MIN_MATCH <= to
                && let Some(h) = self.hash(at)
            {
                let mut candidate = self.head[h];
                for _ in 0..MAX_CHAIN {
                    if candidate == NONE || at - candidate > MAX_DISTANCE {
                        break;
                    }
                    let mut n = 0;
                    while at + n < to && self.data[candidate + n] == self.data[at + n] {
                        n += 1;
                    }
                    if n > best {
                        best = n;
                        distance = at - candidate;
                        if at + n == to {
                            break;
                        }
                    }
                    candidate = self.previous[candidate % self.previous.len()];
                }
            }
            if best < MIN_MATCH {
                self.remember(at);
                at += 1;
            } else {
                result.push(Command {
                    literal: &self.data[literals..at],
                    copy: best,
                    distance,
                });
                for p in at..at + best {
                    self.remember(p);
                }
                at += best;
                literals = at;
            }
        }
        // A final insert ends the block before the copy is reached.
        if literals < to {
            result.push(Command {
                literal: &self.data[literals..to],
                copy: 2,
                distance: 0,
            });
        }
        result
    }
}

struct Code {
    length: Vec<usize>,
    bits: Vec<usize>,
}
impl Code {
    fn new(length: Vec<usize>) -> Self {
        let mut bits = vec![0; length.len()];
        let mut code = 0u32;
        for n in 1..=15 {
            for (idx, &len) in length.iter().enumerate() {
                if len == n {
                    bits[idx] = (code.reverse_bits() >> (32 - n)) as usize;
                    code += 1;
                }
            }
            code <<= 1;
        }
        Self { length, bits }
    }
}

/// Stable ties use symbol number, then merge order. Raising the minimum
/// frequency shortens overlong Huffman codes without changing the alphabet.
fn lengths(count: &[usize], limit: usize) -> Vec<usize> {
    let mut floor = 1;
    loop {
        let mut q = BinaryHeap::new();
        for (id, &n) in count.iter().enumerate() {
            if n != 0 {
                q.push(Reverse((n.max(floor), id)));
            }
        }
        let mut children = Vec::new();
        while let (Some(Reverse((a, l))), Some(Reverse((b, r)))) = (q.pop(), q.pop()) {
            q.push(Reverse((a + b, count.len() + children.len())));
            children.push((l, r));
        }
        let mut depth = vec![0; count.len() + children.len()];
        for (i, (left, right)) in children.into_iter().enumerate().rev() {
            let n = 1 + depth[count.len() + i];
            depth[left] = n;
            depth[right] = n;
        }
        depth.truncate(count.len());
        if depth.iter().all(|&n| n <= limit) {
            return depth;
        }
        floor *= 2;
    }
}
#[derive(Default)]
struct Stream {
    bytes: Vec<u8>,
    pending: u64,
    used: usize,
}
impl Stream {
    fn write(&mut self, value: usize, n: usize) {
        if n == 0 {
            return;
        }
        self.pending |= (value as u64) << self.used;
        self.used += n;
        while self.used >= 8 {
            self.bytes.push(self.pending as u8);
            self.used -= 8;
            self.pending >>= 8;
        }
    }
    fn symbol(&mut self, code: &Code, id: usize) {
        self.write(code.bits[id], code.length[id]);
    }
    fn code(&mut self, count: &[usize]) -> Code {
        let mut used: Vec<_> = count
            .iter()
            .enumerate()
            .filter_map(|(i, &n)| (n > 0).then_some(i))
            .collect();
        if used.is_empty() {
            used.push(0);
        }
        if used.len() > 4 {
            let shape = lengths(count, 15);
            self.write_lengths(&shape);
            return Code::new(shape);
        }
        let simple: [&[usize]; 4] = [&[0], &[1, 1], &[1, 2, 2], &[2, 2, 2, 2]];
        let mut shape = vec![0; count.len()];
        self.write(1, 2);
        self.write(used.len() - 1, 2);
        let bits = (count.len() - 1).ilog2() as usize + 1;
        for (&id, &n) in used.iter().zip(simple[used.len() - 1]) {
            shape[id] = n;
            self.write(id, bits);
        }
        if used.len() == 4 {
            self.write(0, 1);
        }
        Code::new(shape)
    }
    fn write_lengths(&mut self, length: &[usize]) {
        let end = length.iter().rposition(|&n| n != 0).map_or(0, |i| i + 1);
        let mut items = Vec::<(usize, usize)>::new();
        let mut i = 0;
        while i < end {
            let zeros = length[i..end]
                .iter()
                .take(10)
                .take_while(|&&n| n == 0)
                .count();
            // Consecutive run codes multiply in Brotli. Insert a plain zero between them.
            if zeros >= 3 && items.last().is_none_or(|(id, _)| *id != 17) {
                items.push((17, zeros - 3));
                i += zeros;
            } else {
                items.push((length[i], 0));
                i += 1;
            }
        }
        let mut count = [0; 18];
        for &(id, _) in &items {
            count[id] += 1;
        }
        let mut shape = lengths(&count, 5);
        let single = count.iter().filter(|&&n| n > 0).count() == 1;
        if single {
            shape[items[0].0] = 1;
        }
        self.write(0, 2);
        let mut space = 32;
        for id in LENGTH_ORDER {
            let n = shape[id];
            self.write(LENGTH_CODE[n], LENGTH_BITS[n]);
            if n > 0 {
                space -= 32 >> n;
            }
            if space == 0 {
                break;
            }
        }
        if single {
            shape.fill(0);
        }
        let code = Code::new(shape);
        for (id, extra) in items {
            self.symbol(&code, id);
            if id == 17 {
                self.write(extra, 3);
            }
        }
    }
    fn block(&mut self, commands: &[Command<'_>], size: usize, previous: usize) -> usize {
        let mut literals = [0; 256];
        let mut symbols = [0; 704];
        let mut distances = [0; 64];
        let mut last = previous;
        for c in commands {
            symbols[c.symbol()] += 1;
            for &byte in c.literal {
                literals[byte as usize] += 1;
            }
            if c.distance > 0 {
                distances[distance_code(c.distance, last).0] += 1;
                last = c.distance;
            }
        }
        self.write(0, 1);
        let nibbles = if size <= 1 << 16 { 4 } else { 5 };
        self.write(nibbles - 4, 2);
        self.write(size - 1, nibbles * 4);
        // Compressed block, one type and one prefix code per alphabet,
        // zero direct distances, postfix and context mode.
        self.write(0, 1 + 3 + 6 + 2 + 2);
        let literal = self.code(&literals);
        let command = self.code(&symbols);
        let distance = self.code(&distances);
        last = previous;
        for c in commands {
            self.symbol(&command, c.symbol());
            let (i, k) = c.codes();
            self.write(c.literal.len() - INSERT_BASE[i], INSERT_EXTRA[i]);
            self.write(c.copy - COPY_BASE[k], COPY_EXTRA[k]);
            for &byte in c.literal {
                self.symbol(&literal, byte as usize);
            }
            if c.distance > 0 {
                let (id, n) = distance_code(c.distance, last);
                self.symbol(&distance, id);
                self.write((c.distance + 3) & ((1 << n) - 1), n);
                last = c.distance;
            }
        }
        last
    }
}
pub fn encode(data: &[u8]) -> Vec<u8> {
    let mut stream = Stream::default();
    stream.write(((WINDOW_BITS - 17) << 1) | 1, 4);
    if !data.is_empty() {
        let mut finder = Matches {
            data,
            head: vec![NONE; 1 << HASH_BITS],
            previous: vec![NONE; data.len().min(MAX_DISTANCE + 1)],
        };
        let mut last = 4;
        for from in (0..data.len()).step_by(BLOCK) {
            let to = data.len().min(from + BLOCK);
            last = stream.block(&finder.commands(from, to), to - from, last);
        }
    }
    stream.write(3, 2);
    if stream.used > 0 {
        stream.bytes.push(stream.pending as u8);
    }
    stream.bytes
}
