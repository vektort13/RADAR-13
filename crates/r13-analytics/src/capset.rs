//! A fixed-size set of [`Capability`] values, and the position of a
//! capability in [`Capability::ALL`] for per-capability arrays.

use r13_model::Capability;

/// Number of capabilities of the model.
pub(crate) const CAPABILITY_COUNT: usize = Capability::ALL.len();

/// Position of a capability in [`Capability::ALL`]: `ALL[capability_index(c)] == c`.
pub(crate) const fn capability_index(capability: Capability) -> usize {
    CapSet::bit(capability).trailing_zeros() as usize
}

/// A set of capabilities stored as one bit each. Iteration order is the order
/// of [`Capability::ALL`], so anything built from the set is deterministic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CapSet(u16);

impl CapSet {
    const fn bit(capability: Capability) -> u16 {
        match capability {
            Capability::Net => 1 << 0,
            Capability::ClipRead => 1 << 1,
            Capability::ClipWrite => 1 << 2,
            Capability::Screen => 1 << 3,
            Capability::KbdHook => 1 << 4,
            Capability::KbdPoll => 1 << 5,
            Capability::KbdRaw => 1 << 6,
            Capability::Remote => 1 << 7,
            Capability::Camera => 1 << 8,
            Capability::Microphone => 1 << 9,
            Capability::Autorun => 1 << 10,
        }
    }

    pub(crate) fn insert(&mut self, capability: Capability) {
        self.0 |= Self::bit(capability);
    }

    pub(crate) const fn contains(self, capability: Capability) -> bool {
        self.0 & Self::bit(capability) != 0
    }

    #[cfg(test)]
    pub(crate) const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.0 = 0;
    }

    /// Members in [`Capability::ALL`] order.
    pub(crate) fn to_vec(self) -> Vec<Capability> {
        Capability::ALL.into_iter().filter(|c| self.contains(*c)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_capability_has_its_own_bit() {
        let mut seen = 0u16;
        for capability in Capability::ALL {
            let bit = CapSet::bit(capability);
            assert_eq!(bit.count_ones(), 1);
            assert_eq!(seen & bit, 0, "{capability:?} shares a bit");
            seen |= bit;
        }
    }

    #[test]
    fn index_is_the_position_in_all() {
        for (position, capability) in Capability::ALL.into_iter().enumerate() {
            assert_eq!(capability_index(capability), position, "{capability:?}");
        }
        assert_eq!(CAPABILITY_COUNT, 11);
    }

    #[test]
    fn insert_contains_clear() {
        let mut set = CapSet::default();
        assert!(set.is_empty());
        set.insert(Capability::KbdPoll);
        set.insert(Capability::ClipRead);
        set.insert(Capability::ClipRead);
        assert!(set.contains(Capability::ClipRead));
        assert!(!set.contains(Capability::Net));
        assert_eq!(set.to_vec(), vec![Capability::ClipRead, Capability::KbdPoll]);
        set.clear();
        assert!(set.is_empty());
        assert!(set.to_vec().is_empty());
    }
}
