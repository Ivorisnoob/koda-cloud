//! The blend of two people's listening (friends.md, "Blend"): the same songs
//! on both sides, from the same two samples.

use std::collections::{BTreeMap, HashMap};

use super::social::BlendSong;
use crate::live::Item;
use crate::primitives::sha256;

/// The songs in a blend.
pub const SONGS: usize = 50;
/// The most of them by one artist.
const PER_ARTIST: usize = 3;

/// Whose song it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// Both play it.
    Both,
    /// The first one's.
    First,
    /// The second one's.
    Second,
}

/// A computed blend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blend {
    /// Its songs, in order.
    pub songs: Vec<(Item, Whose)>,
    /// How alike the two listen, 0 to 100.
    pub match_percent: u32,
}

/// Computes the blend of two samples. The accounts order the two, so both
/// sides get the same whichever is given first; `Whose` follows the
/// arguments.
pub fn blend(id: &[u8; 16], week: u32, a: (&[u8; 16], &[BlendSong]), b: (&[u8; 16], &[BlendSong])) -> Blend {
    if b.0 < a.0 {
        let mut out = blend(id, week, b, a);
        for (_, w) in &mut out.songs {
            *w = match *w {
                Whose::Both => Whose::Both,
                Whose::First => Whose::Second,
                Whose::Second => Whose::First,
            };
        }
        return out;
    }
    let tie = |s: &str| sha256(&[id, &week.to_be_bytes(), s.as_bytes()]);
    // Each song once, with its higher weight.
    let index = |songs: &'_ [BlendSong]| {
        let mut m: BTreeMap<String, BlendSong> = BTreeMap::new();
        for s in songs {
            let e = m.entry(s.item.youtube_id.clone()).or_insert_with(|| s.clone());
            if s.weight > e.weight {
                *e = s.clone();
            }
        }
        m
    };
    let (first, second) = (index(a.1), index(b.1));

    let mut both = Vec::new();
    let (mut mine, mut theirs) = (Vec::new(), Vec::new());
    let (mut shared, mut all) = (0u64, 0u64);
    for (k, s) in &first {
        if let Some(o) = second.get(k) {
            shared += u64::from(s.weight.min(o.weight));
            all += u64::from(s.weight.max(o.weight));
            both.push((s.weight.min(o.weight), tie(k), s.item.clone()));
        } else {
            all += u64::from(s.weight);
            mine.push((s.weight, tie(k), s.item.clone()));
        }
    }
    for (k, s) in second.iter().filter(|(k, _)| !first.contains_key(*k)) {
        all += u64::from(s.weight);
        theirs.push((s.weight, tie(k), s.item.clone()));
    }
    for list in [&mut both, &mut mine, &mut theirs] {
        list.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)));
    }

    let mut order: Vec<(Item, Whose)> = both.into_iter().map(|s| (s.2, Whose::Both)).collect();
    let (mut mine, mut theirs) = (mine.into_iter(), theirs.into_iter());
    loop {
        let (m, t) = (mine.next(), theirs.next());
        if m.is_none() && t.is_none() {
            break;
        }
        order.extend(m.map(|s| (s.2, Whose::First)));
        order.extend(t.map(|s| (s.2, Whose::Second)));
    }
    let mut by: HashMap<String, usize> = HashMap::new();
    let mut songs = Vec::new();
    for (item, whose) in order {
        if songs.len() == SONGS {
            break;
        }
        let n = by.entry(item.artist.to_lowercase()).or_default();
        // Songs without an artist are not one artist's.
        if *n < PER_ARTIST || item.artist.is_empty() {
            *n += 1;
            songs.push((item, whose));
        }
    }
    // The square root of the weighted overlap, in whole numbers so every
    // device agrees.
    let match_percent = (shared * 10_000).checked_div(all).unwrap_or(0).isqrt();
    Blend {
        songs,
        match_percent: match_percent as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::ItemKind;

    fn song(id: &str, artist: &str, weight: u32) -> BlendSong {
        BlendSong {
            item: Item {
                kind: ItemKind::Song,
                youtube_id: id.into(),
                title: id.into(),
                artist: artist.into(),
                artwork_url: String::new(),
                duration_ms: 1,
            },
            weight,
        }
    }

    #[test]
    fn both_sides_compute_one_blend() {
        let a = [song("x", "A", 1000), song("y", "A", 500), song("m", "B", 400)];
        let b = [song("y", "A", 900), song("x", "A", 100), song("t", "C", 300)];
        let one = blend(&[1; 16], 7, (&[1; 16], &a), (&[2; 16], &b));
        let two = blend(&[1; 16], 7, (&[2; 16], &b), (&[1; 16], &a));
        let ids = |b: &Blend| b.songs.iter().map(|s| s.0.youtube_id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&one), ["y", "x", "m", "t"]);
        assert_eq!(ids(&one), ids(&two));
        assert_eq!((one.songs[2].1, two.songs[2].1), (Whose::First, Whose::Second));
        assert_eq!(one.match_percent, two.match_percent);
        // 600 shared of 2600: the root of 23%.
        assert_eq!(one.match_percent, 48);
    }

    #[test]
    fn a_blend_is_bounded_and_varied() {
        let many: Vec<_> = (0..150)
            .map(|i| song(&format!("s{i}"), &format!("artist {}", i / 10), 1 + i))
            .collect();
        let out = blend(&[1; 16], 7, (&[1; 16], &many), (&[2; 16], &[]));
        assert_eq!((out.songs.len(), out.match_percent), (45, 0));
        assert_eq!(blend(&[1; 16], 7, (&[1; 16], &[]), (&[2; 16], &[])).songs.len(), 0);
    }
}
