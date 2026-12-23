use std::collections::BTreeMap;

use zcash_protocol::{PoolType, consensus::BlockHeight};

/// Maps a nullifier to the block height and transaction index (NOT txid!) where it was spent.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct NullifierMap(pub(crate) BTreeMap<NullifierKey, (BlockHeight, u32)>);

impl NullifierMap {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }
    pub fn insert(&mut self, height: BlockHeight, index: u32, nullifier: Nullifier) {
        self.0.insert(nullifier.into(), (height, index));
    }

    pub fn get(&self, nullifier: &Nullifier) -> Option<&(BlockHeight, u32)> {
        self.0.get(&(*nullifier).into())
    }

    pub(crate) fn truncate_to_height(&mut self, height: BlockHeight) {
        self.0
            .retain(|_, (block_height, _)| *block_height <= height);
    }
}

// Field ordering compares canonical bytes most significant first. Store that
// order once per key so tree comparisons never repeat the field conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NullifierKey {
    Sapling(sapling::Nullifier),
    #[cfg(feature = "orchard")]
    Orchard([u8; 32]),
    #[cfg(feature = "orchard")]
    Ironwood([u8; 32]),
}

impl From<Nullifier> for NullifierKey {
    fn from(nf: Nullifier) -> Self {
        #[cfg(feature = "orchard")]
        fn ordered(nf: orchard::note::Nullifier) -> [u8; 32] {
            let mut bytes = nf.to_bytes();
            bytes.reverse();
            bytes
        }

        match nf {
            Nullifier::Sapling(n) => Self::Sapling(n),
            #[cfg(feature = "orchard")]
            Nullifier::Orchard(n) => Self::Orchard(ordered(n)),
            #[cfg(feature = "orchard")]
            Nullifier::Ironwood(n) => Self::Ironwood(ordered(n)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Nullifier {
    Sapling(sapling::Nullifier),
    #[cfg(feature = "orchard")]
    Orchard(orchard::note::Nullifier),
    #[cfg(feature = "orchard")]
    Ironwood(orchard::note::Nullifier),
}

impl Nullifier {
    pub(crate) fn _pool(&self) -> PoolType {
        match self {
            Nullifier::Sapling(_) => PoolType::SAPLING,
            #[cfg(feature = "orchard")]
            Nullifier::Orchard(_) => PoolType::ORCHARD,
            #[cfg(feature = "orchard")]
            Nullifier::Ironwood(_) => PoolType::IRONWOOD,
        }
    }
}

impl From<sapling::Nullifier> for Nullifier {
    fn from(n: sapling::Nullifier) -> Self {
        Nullifier::Sapling(n)
    }
}

#[cfg(feature = "orchard")]
mod serialization {
    use super::*;
    use crate::{Error, proto::memwallet as proto};

    impl From<Nullifier> for proto::Nullifier {
        fn from(nullifier: Nullifier) -> Self {
            NullifierKey::from(nullifier).into()
        }
    }

    impl NullifierKey {
        pub(crate) fn write_proto(self, out: &mut proto::Nullifier) {
            out.nullifier.clear();
            let (protocol, bytes) = match self {
                Self::Sapling(n) => {
                    out.protocol = proto::ShieldedProtocol::Sapling.into();
                    out.nullifier.extend_from_slice(&n.0);
                    return;
                }
                Self::Orchard(n) => (proto::ShieldedProtocol::Orchard, n),
                Self::Ironwood(n) => (proto::ShieldedProtocol::Ironwood, n),
            };
            out.protocol = protocol.into();
            out.nullifier.extend(bytes.into_iter().rev());
        }
    }

    impl From<NullifierKey> for proto::Nullifier {
        fn from(nullifier: NullifierKey) -> Self {
            let mut out = Self::default();
            nullifier.write_proto(&mut out);
            out
        }
    }

    impl TryFrom<proto::Nullifier> for Nullifier {
        type Error = Error;

        fn try_from(nullifier: proto::Nullifier) -> Result<Self, Self::Error> {
            Ok(match nullifier.protocol() {
                proto::ShieldedProtocol::Sapling => {
                    Nullifier::Sapling(sapling::Nullifier::from_slice(&nullifier.nullifier)?)
                }
                proto::ShieldedProtocol::Orchard => {
                    #[cfg(not(feature = "orchard"))]
                    return Err(Error::Other("Orchard support is not enabled".into()));
                    #[cfg(feature = "orchard")]
                    Nullifier::Orchard(
                        orchard::note::Nullifier::from_bytes(&nullifier.nullifier.try_into()?)
                            .into_option()
                            .ok_or(Error::CorruptedData("Invalid Orchard nullifier".into()))?,
                    )
                }
                proto::ShieldedProtocol::Ironwood => {
                    #[cfg(not(feature = "orchard"))]
                    return Err(Error::Other("Ironwood support is not enabled".into()));
                    #[cfg(feature = "orchard")]
                    Nullifier::Ironwood(
                        orchard::note::Nullifier::from_bytes(&nullifier.nullifier.try_into()?)
                            .into_option()
                            .ok_or(Error::CorruptedData("Invalid Ironwood nullifier".into()))?,
                    )
                }
            })
        }
    }

    #[cfg(all(test, feature = "orchard"))]
    mod tests {
        use super::*;

        #[test]
        fn ironwood_nullifier_roundtrip() {
            let nf = Nullifier::Ironwood(
                orchard::note::Nullifier::from_bytes(&[1; 32])
                    .into_option()
                    .unwrap(),
            );
            let encoded: proto::Nullifier = nf.into();
            assert_eq!(encoded.protocol(), proto::ShieldedProtocol::Ironwood);
            assert_eq!(Nullifier::try_from(encoded).unwrap(), nf);
        }

        #[test]
        fn spent_nullifiers_preserve_pool_and_snapshot_order_across_rewind() {
            let mut bytes = [0; 32];
            bytes[0] = 1;
            let one = orchard::note::Nullifier::from_bytes(&bytes).unwrap();
            bytes.swap(0, 1);
            let larger = orchard::note::Nullifier::from_bytes(&bytes).unwrap();
            let orchard = Nullifier::Orchard(one);
            let ironwood = Nullifier::Ironwood(one);
            let mut spent = NullifierMap::new();
            spent.insert(11.into(), 2, ironwood);
            spent.insert(10.into(), 1, Nullifier::Orchard(larger));
            spent.insert(10.into(), 0, orchard);

            let records: Vec<proto::Nullifier> =
                spent.0.keys().copied().map(Into::into).collect();
            assert_eq!(records.len(), 3);
            assert_eq!(records[1].nullifier, bytes);
            assert_eq!(Nullifier::try_from(records[0].clone()).unwrap(), orchard);
            assert_eq!(Nullifier::try_from(records[2].clone()).unwrap(), ironwood);
            assert_eq!(spent.get(&ironwood), Some(&(11.into(), 2)));
            spent.truncate_to_height(10.into());
            assert_eq!(spent.get(&orchard), Some(&(10.into(), 0)));
            assert_eq!(spent.get(&ironwood), None);
        }
    }
}
