//! Address / mnemonic derivation used by the fund-critical transfer path.

use super::mnemonic::*;
use super::*;
use crate::Error;
use bip0039::{English, Mnemonic};
use secrecy::Zeroize;
use wasm_bindgen::prelude::*;

pub(crate) fn unified_addresses_from_full<P>(
    address: &zcash_keys::address::UnifiedAddress,
    params: &P,
    address_index: Option<u32>,
) -> Result<UnifiedAddresses, Error>
where
    P: zcash_protocol::consensus::Parameters,
{
    use zcash_client_backend::encoding::AddressCodec;
    use zcash_keys::address::UnifiedAddress as ZcashUnifiedAddress;

    let orchard_receiver = address.orchard().cloned();
    let sapling_receiver = address.sapling().cloned();
    let expiry_height = address.expiry_height();
    let expiry_time = address.expiry_time();
    let shielded_unified =
        ZcashUnifiedAddress::from_receivers(orchard_receiver, sapling_receiver, None, expiry_height, expiry_time).ok_or(Error::MissingShieldedReceiver)?;

    let orchard = orchard_receiver
        .as_ref()
        .and_then(|receiver| ZcashUnifiedAddress::from_receivers(Some(*receiver), None, None, expiry_height, expiry_time).map(|ua| ua.encode(params)));

    let sapling = sapling_receiver
        .as_ref()
        .and_then(|receiver| ZcashUnifiedAddress::from_receivers(None, Some(*receiver), None, expiry_height, expiry_time).map(|ua| ua.encode(params)));

    let (sapling_zs, transparent) = if expiry_height.is_none() && expiry_time.is_none() {
        (
            address.sapling().map(|addr| addr.encode(params)),
            address.transparent().and_then(|receiver| receiver.legacy()).map(|addr| addr.encode(params)),
        )
    } else {
        (None, None)
    };

    Ok(UnifiedAddresses {
        unified: Some(shielded_unified.encode(params)),
        full_unified: address.encode(params),
        orchard,
        sapling,
        sapling_zs,
        transparent,
        bonsai: None,
        address_index,
    })
}

pub(crate) fn transparent_address_index(address: &zcash_keys::address::UnifiedAddress, diversifier_index: zip32::DiversifierIndex) -> Option<u32> {
    address.transparent()?.legacy()?;

    let (low_4_bytes, rest) = diversifier_index.as_bytes().split_at(4);
    if rest.iter().any(|byte| *byte != 0) {
        return None;
    }

    let index = u32::from_le_bytes(low_4_bytes.try_into().ok()?);
    zcash_keys::keys::transparent::NonHardenedChildIndex::from_index(index).map(|_| index)
}

/// Generate a UnifiedSpendingKey from a mnemonic phrase.
///
/// # Arguments
///
/// * `network` - Network name ("main" or "test")
/// * `phrase` - The mnemonic phrase
/// * `passphrase` - Optional passphrase (use empty string "" if none)
/// * `account_index` - The account index for HD derivation (usually 0)
///
/// # Returns
///
/// A UnifiedSpendingKey that can be used for signing transactions
///
/// # Example
///
/// ```javascript
/// const mnemonic = generate_mnemonic(24);
/// const usk = mnemonic_to_spending_key(
///     "main",
///     mnemonic,
///     "",  // no passphrase
///     0    // first account
/// );
/// ```
#[wasm_bindgen]
pub fn mnemonic_to_spending_key(network: &str, phrase: &str, passphrase: &str, account_index: u32) -> Result<UnifiedSpendingKey, Error> {
    // Convert mnemonic to seed
    let mnemonic: Mnemonic<English> = Mnemonic::from_phrase(phrase).map_err(|_| Error::InvalidSeedPhrase)?;

    let mut seed = mnemonic.to_seed(passphrase);

    // Create UnifiedSpendingKey from seed
    let result = UnifiedSpendingKey::new(network, seed.to_vec().into_boxed_slice(), account_index);
    seed.zeroize();
    result
}

/// Generate a SeedFingerprint from a mnemonic phrase.
///
/// # Arguments
///
/// * `phrase` - The mnemonic phrase
/// * `passphrase` - Optional passphrase (use empty string "" if none)
///
/// # Returns
///
/// A SeedFingerprint that can be used for key derivation path identification
///
/// # Example
///
/// ```javascript
/// const mnemonic = generate_mnemonic(24);
/// const seed_fp = mnemonic_to_seed_fingerprint(
///     mnemonic,
///     ""  // no passphrase
/// );
/// ```
#[wasm_bindgen]
pub fn mnemonic_to_seed_fingerprint(phrase: &str, passphrase: &str) -> Result<SeedFingerprint, Error> {
    // Convert mnemonic to seed
    let mnemonic: Mnemonic<English> = Mnemonic::from_phrase(phrase).map_err(|_| Error::InvalidSeedPhrase)?;

    let mut seed = mnemonic.to_seed(passphrase);

    // Create SeedFingerprint from seed
    let result = SeedFingerprint::new(seed.to_vec().into_boxed_slice());
    seed.zeroize();
    result
}

/// Get a transparent address and public key from a mnemonic at a specific external address index.
///
/// # Arguments
///
/// * `network` - Network name ("main" or "test")
/// * `phrase` - The mnemonic phrase
/// * `passphrase` - Optional passphrase (use empty string "" if none)
/// * `account_index` - The account index for HD derivation (usually 0)
/// * `address_index` - The external transparent child address index
#[wasm_bindgen]
pub fn mnemonic_to_transparent_address(network: &str, phrase: &str, passphrase: &str, account_index: u32, address_index: u32) -> Result<JsValue, Error> {
    use std::str::FromStr;
    use zcash_client_backend::encoding::AddressCodec;
    use zcash_keys::keys::transparent::{IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope};

    let mnemonic: Mnemonic<English> = Mnemonic::from_phrase(phrase).map_err(|_| Error::InvalidSeedPhrase)?;
    let mut seed = mnemonic.to_seed(passphrase);
    let usk = UnifiedSpendingKey::new(network, seed.to_vec().into_boxed_slice(), account_index);
    seed.zeroize();
    let usk = usk?;

    let net = crate::Network::from_str(network)?;
    let address_index = NonHardenedChildIndex::from_index(address_index).ok_or_else(|| Error::Generic("Invalid transparent child index".into()))?;
    let usk_inner: zcash_keys::keys::UnifiedSpendingKey = usk.into();
    let transparent_key = usk_inner
        .transparent()
        .ok_or_else(|| Error::Generic("Transparent spending key unavailable".into()))?;

    let address = transparent_key
        .to_account_pubkey()
        .derive_external_ivk()
        .map_err(|e| Error::Generic(format!("Failed to derive IVK: {e:?}")))?
        .derive_address(address_index)
        .map_err(|e| Error::Generic(format!("Failed to derive address: {e:?}")))?
        .encode(&net);

    let public_key = transparent_key
        .to_account_pubkey()
        .derive_address_pubkey(TransparentKeyScope::EXTERNAL, address_index)
        .map_err(|e| Error::Generic(format!("Failed to derive public key: {e:?}")))?;
    let pubkey = hex::encode(public_key.serialize_uncompressed());

    Ok(serde_wasm_bindgen::to_value(&TransparentAddressInfo { address, pubkey })?)
}

/// Get all addresses (shielded unified, orchard, sapling, transparent) from a mnemonic phrase.
///
/// # Arguments
///
/// * `network` - Network name ("main" or "test")
/// * `phrase` - The mnemonic phrase
/// * `passphrase` - Optional passphrase (use empty string "" if none)
/// * `account_index` - The account index for HD derivation (usually 0)
///
/// # Returns
///
/// A JSON object containing all address types
///
/// # Example
///
/// ```javascript
/// const mnemonic = generate_mnemonic(24);
/// const addresses = mnemonic_to_addresses(
///     "main",
///     mnemonic,
///     "",  // no passphrase
///     0    // first account
/// );
/// // Display the selected receiver in the wallet UI; avoid logging account addresses.
/// ```
#[wasm_bindgen]
pub fn mnemonic_to_addresses(network: &str, phrase: &str, passphrase: &str, account_index: u32) -> Result<JsValue, Error> {
    use std::str::FromStr;
    use zcash_keys::keys::UnifiedAddressRequest;

    // Convert mnemonic to seed
    let mnemonic: Mnemonic<English> = Mnemonic::from_phrase(phrase).map_err(|_| Error::InvalidSeedPhrase)?;

    let mut seed = mnemonic.to_seed(passphrase);

    // Create UnifiedSpendingKey from seed
    let usk = UnifiedSpendingKey::new(network, seed.to_vec().into_boxed_slice(), account_index);
    seed.zeroize();
    let usk = usk?;

    // Get UnifiedFullViewingKey
    let ufvk = usk.to_unified_full_viewing_key();

    // Get the network
    let net = crate::Network::from_str(network)?;

    // Get UIVK (unified incoming viewing key) from UFVK
    let uivk = ufvk.as_inner().to_unified_incoming_viewing_key();

    // Generate the first address that includes every receiver supported by the UIVK.
    let (address, diversifier_index) = uivk.default_address(UnifiedAddressRequest::AllAvailableKeys)?;
    let address_index = transparent_address_index(&address, diversifier_index);

    let result = unified_addresses_from_full(&address, &net, address_index)?;

    // Convert to JsValue using serde_wasm_bindgen
    Ok(serde_wasm_bindgen::to_value(&result)?)
}

#[cfg(feature = "bonsai")]
#[wasm_bindgen]
pub fn mnemonic_to_bonsai_address(network: &str, phrase: &str, passphrase: &str, account_index: u32) -> Result<String, Error> {
    use super::bonsai;

    let network = network.parse::<crate::Network>()?;
    let account = zip32::AccountId::try_from(account_index)?;
    let height = crate::wallet::nu8_activation_height(network).ok_or(Error::BonsaiActivationUnknown)?;
    let seed = bonsai::mnemonic_seed(phrase, passphrase)?;
    bonsai::receive_address(network, &seed, account, 0, height.into())
}

/// Parse a unified address string and extract individual receiver addresses.
///
/// # Arguments
///
/// * `network` - Network name ("main" or "test")
/// * `unified_address` - The unified address string to parse
///
/// # Returns
///
/// A JSON object containing individual address types extracted from the unified address.
/// Derived unified addresses retain MUST-understand metadata. Standalone Sapling and
/// transparent addresses are omitted when they cannot carry that metadata.
///
/// # Example
///
/// ```javascript
/// const addresses = parse_unified_address(
///     "main",
///     "u1..." // unified address string
/// );
/// // Select the receiver needed by the payment flow; avoid logging addresses.
/// ```
#[wasm_bindgen(unchecked_return_type = "UnifiedAddressComponents")]
pub fn parse_unified_address(network: &str, unified_address: &str) -> Result<JsValue, Error> {
    Ok(serde_wasm_bindgen::to_value(&parse_unified_address_components(network, unified_address)?)?)
}

#[wasm_bindgen(typescript_custom_section)]
const UNIFIED_ADDRESS_COMPONENTS: &str = r#"
export interface UnifiedAddressComponents {
    full_unified: string;
    unified?: string;
    orchard?: string;
    sapling?: string;
    sapling_zs?: string;
    transparent?: string;
    bonsai?: string;
    address_index?: number;
}
"#;

fn parse_unified_address_components(network: &str, unified_address: &str) -> Result<UnifiedAddresses, Error> {
    use std::str::FromStr;
    use transparent::address::TransparentAddress;
    use zcash_address::unified::{self, Container, Encoding};
    use zcash_client_backend::encoding::AddressCodec;
    use zcash_protocol::consensus::Parameters;

    // Get the network
    let net = crate::Network::from_str(network)?;

    let (parsed_net, revision, ua) = unified::Address::decode(unified_address).map_err(|_| Error::InvalidAddress)?;

    // Verify network matches
    if parsed_net != net.network_type() {
        return Err(Error::InvalidAddress);
    }

    let required_metadata: Vec<_> = ua
        .metadata_items()
        .into_iter()
        .filter(|item| item.typecode().is_must_understand())
        .cloned()
        .collect();
    // Legacy address encodings cannot carry restrictions from the unified address.
    let can_encode_legacy = required_metadata.is_empty();
    let encode_receivers = |receivers: Vec<unified::Receiver>| {
        let items = receivers
            .into_iter()
            .map(unified::Uitem::Data)
            .chain(required_metadata.iter().cloned().map(unified::Uitem::Metadata))
            .collect();
        unified::Address::try_from_items(revision, items)
            .map(|address| address.encode(&parsed_net))
            .map_err(|_| Error::InvalidAddress)
    };

    // Extract individual receivers and create single-receiver addresses
    let mut orchard_addr: Option<String> = None;
    let mut sapling_addr: Option<String> = None;
    let mut sapling_zs_addr: Option<String> = None;
    let mut transparent_addr: Option<String> = None;
    let mut bonsai_addr: Option<String> = None;
    let mut shielded_receivers = Vec::new();

    // Iterate through receivers to extract each type
    for receiver in ua.items() {
        match receiver {
            unified::Receiver::Orchard(data) => {
                shielded_receivers.push(unified::Receiver::Orchard(data));
                orchard_addr = Some(encode_receivers(vec![unified::Receiver::Orchard(data)])?);
            }
            unified::Receiver::Sapling(data) => {
                shielded_receivers.push(unified::Receiver::Sapling(data));
                sapling_addr = Some(encode_receivers(vec![unified::Receiver::Sapling(data)])?);

                if can_encode_legacy && let Some(payment_addr) = sapling::PaymentAddress::from_bytes(&data) {
                    sapling_zs_addr = Some(payment_addr.encode(&net));
                }
            }
            unified::Receiver::P2pkh(data) => {
                if can_encode_legacy {
                    transparent_addr = Some(TransparentAddress::PublicKeyHash(data).encode(&net));
                }
            }
            unified::Receiver::PqP2sh(receiver) if receiver.scheme() == unified::PqScheme::BONSAI => {
                bonsai_addr = Some(encode_receivers(vec![unified::Receiver::PqP2sh(receiver)])?);
            }
            unified::Receiver::P2sh(_) | unified::Receiver::PqP2sh(_) | unified::Receiver::Unknown { .. } => {
                return Err(Error::InvalidAddress);
            }
        }
    }

    Ok(UnifiedAddresses {
        unified: (!shielded_receivers.is_empty()).then(|| encode_receivers(shielded_receivers)).transpose()?,
        full_unified: unified_address.to_string(),
        orchard: orchard_addr,
        sapling: sapling_addr,
        sapling_zs: sapling_zs_addr,
        transparent: transparent_addr,
        bonsai: bonsai_addr,
        address_index: None,
    })
}

#[cfg(test)]
mod tests {
    use super::{parse_unified_address_components, unified_addresses_from_full};
    use zcash_keys::{
        address::UnifiedAddress,
        keys::{UnifiedAddressRequest, UnifiedSpendingKey},
    };
    use zcash_protocol::consensus::{BlockHeight, MainNetwork};

    #[test]
    fn bonsai_address_components_preserve_network_and_required_metadata() {
        use zcash_address::unified::{self, Container, Encoding, Uitem};

        let test_vector = "tutest1fqaahaf63yv5vu3w6kg3jp0u49cq3uhnc0qz98tqr3zal8adanpzgeqqum6907rcn90rnhpwe6gr9tsvnuh2utst";
        let parsed = parse_unified_address_components("test", test_vector).unwrap();
        assert_eq!(parsed.full_unified, test_vector);
        assert_eq!(parsed.bonsai.as_deref(), Some(test_vector));
        assert!(parsed.unified.is_none());
        assert!(parse_unified_address_components("main", test_vector).is_err());

        let (network, revision, source) = unified::Address::decode(test_vector).unwrap();
        let expiry = unified::MetadataItem::ExpiryHeight(4_730_000);
        let orchard = UnifiedSpendingKey::from_seed(&zcash_protocol::consensus::TestNetwork, &[0; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .default_address(UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .0;
        let mixed = unified::Address::try_from_items(
            revision,
            vec![
                Uitem::Data(source.items()[0].clone()),
                Uitem::Data(unified::Receiver::Orchard(orchard.orchard().unwrap().to_raw_address_bytes())),
                Uitem::Metadata(expiry.clone()),
            ],
        )
        .unwrap()
        .encode(&network);
        let parsed = parse_unified_address_components("test", &mixed).unwrap();
        assert_eq!(parsed.full_unified, mixed);
        let (_, _, bonsai) = unified::Address::decode(parsed.bonsai.as_deref().unwrap()).unwrap();
        assert_eq!(bonsai.items(), source.items());
        assert_eq!(bonsai.metadata_items(), vec![&expiry]);
    }

    #[test]
    fn unified_address_components_preserve_recipient_expiry() {
        let (address, _) = UnifiedSpendingKey::from_seed(&MainNetwork, &[0; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key()
            .default_address(UnifiedAddressRequest::AllAvailableKeys)
            .unwrap();
        let orchard = *address.orchard().unwrap();
        let sapling = *address.sapling().unwrap();
        let transparent = *address.transparent().unwrap().legacy().unwrap();

        for (expiry_height, expiry_time) in [(Some(BlockHeight::from_u32(4_000_000)), None), (None, Some(2_000_000_000))] {
            let full = UnifiedAddress::from_receivers(Some(orchard), Some(sapling), Some(transparent), expiry_height, expiry_time).unwrap();
            let encoded = full.encode(&MainNetwork);
            let parsed = parse_unified_address_components("main", &encoded).unwrap();
            let derived = unified_addresses_from_full(&full, &MainNetwork, None).unwrap();

            for components in [parsed, derived] {
                assert_eq!(components.full_unified, encoded);
                assert!(components.sapling_zs.is_none());
                assert!(components.transparent.is_none());

                for (encoded, has_orchard, has_sapling) in [
                    (components.unified.unwrap(), true, true),
                    (components.orchard.unwrap(), true, false),
                    (components.sapling.unwrap(), false, true),
                ] {
                    let projected = UnifiedAddress::decode(&MainNetwork, &encoded).unwrap();
                    assert_eq!(projected.expiry_height(), expiry_height);
                    assert_eq!(projected.expiry_time(), expiry_time);
                    assert_eq!(projected.orchard(), has_orchard.then_some(&orchard));
                    assert_eq!(projected.sapling(), has_sapling.then_some(&sapling));
                    assert!(!projected.has_transparent());
                }
            }
        }
    }
}
