//! SayShh encryption core: end-to-end encryption with MLS (RFC 9420)
//! via OpenMLS. It runs on the user's device only (compiled to WebAssembly
//! for the web app; natively for later apps). The server never sees keys or
//! plaintext: it only relays the opaque messages this code produces.
//!
//! One [`Device`] holds this device's signing key, its MLS groups (one per
//! chat) and its unused key packages. Its whole state can be exported as
//! bytes, which the app stores encrypted with the passcode key.
//!
//! No cryptography is written here: everything is OpenMLS with the RustCrypto
//! provider. This file only connects OpenMLS to the app.

use std::collections::HashMap;

use openmls::prelude::{tls_codec::*, *};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;

#[cfg(target_arch = "wasm32")]
mod wasm;

/// The one place the cipher suite is chosen. MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
/// is the suite every MLS implementation must support. A post-quantum hybrid
/// suite replaces it when OpenMLS supports one in a stable release.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Version of the exported state format.
const STATE_VERSION: u8 = 1;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("unknown chat group")]
    UnknownGroup,
    #[error("message could not be read")]
    BadMessage,
    #[error("saved state is damaged or from an unknown version")]
    BadState,
    #[error("{0}")]
    Mls(String),
}

fn mls<E: std::fmt::Debug>(e: E) -> CoreError {
    CoreError::Mls(format!("{e:?}"))
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// The commit and welcome produced when adding devices to a chat. The commit
/// goes to the chat's current devices, the welcome to the added ones.
#[derive(Debug)]
pub struct AddResult {
    pub commit: Vec<u8>,
    pub welcome: Vec<u8>,
}

/// What an incoming message turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum Incoming {
    /// A message for the user; the plaintext, the sender's credential
    /// identity and the signature key of the sending device (check it
    /// against the devices registered for that identity before trusting it).
    Application { plaintext: Vec<u8>, sender: Vec<u8>, sender_key: Vec<u8> },
    /// A group change was applied (devices added or removed, keys updated).
    Commit { epoch: u64 },
    /// A proposal was stored for a later commit.
    Proposal,
}

/// This device's encryption state.
pub struct Device {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    identity: Vec<u8>,
}

impl Device {
    /// Creates a new device whose MLS credential carries `identity` (the
    /// user's ID), so other members can check whose device it is.
    pub fn create(identity: &[u8]) -> Result<Self> {
        if identity.is_empty() || identity.len() > 64 {
            return Err(CoreError::Mls("identity must be 1-64 bytes".into()));
        }
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(mls)?;
        signer.store(provider.storage()).map_err(mls)?;
        Ok(Self { provider, signer, identity: identity.to_vec() })
    }

    fn credential_with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.identity.clone()).into(),
            signature_key: self.signer.public().into(),
        }
    }

    /// The credential identity and signature key inside a key package (after
    /// checking its signature), so a client can make sure it belongs to the
    /// person and device it was claimed for before adding it to a chat.
    pub fn key_package_owner(&self, key_package: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = KeyPackageIn::tls_deserialize_exact(key_package).map_err(|_| CoreError::BadMessage)?;
        let kp = kp.validate(self.provider.crypto(), ProtocolVersion::Mls10).map_err(mls)?;
        let leaf = kp.leaf_node();
        Ok((leaf.credential().serialized_content().to_vec(), leaf.signature_key().as_slice().to_vec()))
    }

    /// Every member device's (identity, signature key), to check the group
    /// holds only devices registered for the people in it.
    pub fn member_keys(&self, group_id: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self.load(group_id)?.members().map(|m| (m.credential.serialized_content().to_vec(), m.signature_key)).collect())
    }

    /// The public signing key (registered with the server, shown in safety numbers).
    pub fn signature_key(&self) -> Vec<u8> {
        self.signer.public().to_vec()
    }

    /// The credential, encoded (registered with the server).
    pub fn credential(&self) -> Result<Vec<u8>> {
        let c: Credential = BasicCredential::new(self.identity.clone()).into();
        c.tls_serialize_detached().map_err(mls)
    }

    /// The identity this device's credential carries.
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    fn key_package(&self, last_resort: bool) -> Result<Vec<u8>> {
        // Capabilities must list every extension a key package carries (the
        // last-resort marker), and only our one cipher suite.
        let caps = Capabilities::new(None, Some(&[CIPHERSUITE]), Some(&[ExtensionType::LastResort]), None, None);
        let mut b = KeyPackage::builder().leaf_node_capabilities(caps);
        if last_resort {
            b = b.mark_as_last_resort();
        }
        let bundle = b.build(CIPHERSUITE, &self.provider, &self.signer, self.credential_with_key()).map_err(mls)?;
        bundle.key_package().tls_serialize_detached().map_err(mls)
    }

    /// One-time key packages others use to add this device to a chat.
    pub fn key_packages(&self, count: usize) -> Result<Vec<Vec<u8>>> {
        (0..count).map(|_| self.key_package(false)).collect()
    }

    /// The fallback key package, used when the one-time ones run out.
    pub fn last_resort_key_package(&self) -> Result<Vec<u8>> {
        self.key_package(true)
    }

    // Messages always go out encrypted. Incoming commits may also be plain
    // (signed) MLS messages, because a new device of a member joining by
    // itself (an external commit) can't encrypt yet; application messages
    // must still be encrypted (OpenMLS refuses plain ones).
    const POLICY: WireFormatPolicy = MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY;

    fn group_create_config() -> MlsGroupCreateConfig {
        MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(Self::POLICY)
            .build()
    }

    fn join_config() -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .wire_format_policy(Self::POLICY)
            .build()
    }

    fn load(&self, group_id: &[u8]) -> Result<MlsGroup> {
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(group_id))
            .map_err(mls)?
            .ok_or(CoreError::UnknownGroup)
    }

    /// Starts the MLS group of a chat (the chat's ID as group ID), with this device alone in it.
    pub fn create_group(&mut self, group_id: &[u8]) -> Result<()> {
        MlsGroup::new_with_group_id(&self.provider, &self.signer, &Self::group_create_config(), GroupId::from_slice(group_id), self.credential_with_key())
            .map_err(mls)?;
        Ok(())
    }

    /// Drops this device's copy of a chat's group (if it has one), so the
    /// group can be started afresh: used when every device left a chat and
    /// a member re-founds it. Does nothing for an unknown group.
    pub fn forget_group(&mut self, group_id: &[u8]) -> Result<()> {
        match self.load(group_id) {
            Ok(mut group) => group.delete(self.provider.storage()).map_err(mls),
            Err(CoreError::UnknownGroup) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Adds devices (by their key packages) to a chat. The commit is held as
    /// pending until the server accepts it: then call `merge_pending_commit`;
    /// if the server refuses it (another commit won the epoch), call
    /// `discard_pending_commit`.
    pub fn add_members(&mut self, group_id: &[u8], key_packages: &[Vec<u8>]) -> Result<AddResult> {
        let mut group = self.load(group_id)?;
        let kps = key_packages
            .iter()
            .map(|raw| {
                let kp = KeyPackageIn::tls_deserialize_exact(raw).map_err(|_| CoreError::BadMessage)?;
                kp.validate(self.provider.crypto(), ProtocolVersion::Mls10).map_err(mls)
            })
            .collect::<Result<Vec<_>>>()?;
        let (commit, welcome, _info) = group.add_members(&self.provider, &self.signer, &kps).map_err(mls)?;
        Ok(AddResult { commit: commit.tls_serialize_detached().map_err(mls)?, welcome: welcome.tls_serialize_detached().map_err(mls)? })
    }

    /// The signature keys of the chat's member devices (one per device).
    pub fn member_signature_keys(&self, group_id: &[u8]) -> Result<Vec<Vec<u8>>> {
        Ok(self.load(group_id)?.members().map(|m| m.signature_key).collect())
    }

    /// Removes the devices with these signature keys (a logged-out device,
    /// say). Returns the commit, held as pending like `add_members`. This
    /// device never removes itself here.
    pub fn remove_members(&mut self, group_id: &[u8], signature_keys: &[Vec<u8>]) -> Result<Vec<u8>> {
        let mut group = self.load(group_id)?;
        let own = self.signer.public().to_vec();
        let leaves: Vec<LeafNodeIndex> = group
            .members()
            .filter(|m| m.signature_key != own && signature_keys.contains(&m.signature_key))
            .map(|m| m.index)
            .collect();
        if leaves.is_empty() {
            return Err(CoreError::Mls("no such members".into()));
        }
        let (commit, _welcome, _info) = group.remove_members(&self.provider, &self.signer, &leaves).map_err(mls)?;
        commit.tls_serialize_detached().map_err(mls)
    }

    /// Applies this device's own pending commit after the server accepted it.
    pub fn merge_pending_commit(&mut self, group_id: &[u8]) -> Result<u64> {
        let mut group = self.load(group_id)?;
        group.merge_pending_commit(&self.provider).map_err(mls)?;
        Ok(group.epoch().as_u64())
    }

    /// Drops this device's pending commit after the server refused it.
    pub fn discard_pending_commit(&mut self, group_id: &[u8]) -> Result<()> {
        let mut group = self.load(group_id)?;
        group.clear_pending_commit(self.provider.storage()).map_err(mls)?;
        Ok(())
    }

    /// Joins a chat from a welcome; returns the chat's group ID.
    pub fn join(&mut self, welcome: &[u8]) -> Result<Vec<u8>> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|_| CoreError::BadMessage)?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else { return Err(CoreError::BadMessage) };
        let staged = StagedWelcome::new_from_welcome(&self.provider, &Self::join_config(), w, None).map_err(mls)?;
        let group = staged.into_group(&self.provider).map_err(mls)?;
        Ok(group.group_id().as_slice().to_vec())
    }

    /// The chat's join details for its current epoch (a signed GroupInfo with
    /// the ratchet tree, no message keys). Members publish it after every
    /// change, so a new device of a member can join by itself
    /// (`join_external`) with no other device online.
    pub fn group_info(&self, group_id: &[u8]) -> Result<Vec<u8>> {
        let group = self.load(group_id)?;
        group.export_group_info(self.provider.crypto(), &self.signer, true).map_err(mls)?.tls_serialize_detached().map_err(mls)
    }

    /// Joins a chat by itself from its published join details (an MLS
    /// external commit); returns the chat's group ID and the commit. The
    /// commit is held as pending: `merge_pending_commit` once the server
    /// accepts it, `forget_group` if it doesn't (then try again with fresh
    /// join details). Only a leaf with this device's own signing key is ever
    /// replaced; other devices stay.
    pub fn join_external(&mut self, group_info: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let msg = MlsMessageIn::tls_deserialize_exact(group_info).map_err(|_| CoreError::BadMessage)?;
        let MlsMessageBodyIn::GroupInfo(info) = msg.extract() else { return Err(CoreError::BadMessage) };
        // Never over a chat this device already has (the caller forgets its
        // copy first): join details for another chat can't replace that one.
        if self.load(info.group_id().as_slice()).is_ok() {
            return Err(CoreError::BadMessage);
        }
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_config(Self::join_config())
            .build_group(&self.provider, info, self.credential_with_key())
            .map_err(mls)?
            .load_psks(self.provider.storage())
            .map_err(mls)?
            .build(self.provider.rand(), self.provider.crypto(), &self.signer, |_| true)
            .map_err(mls)?
            .finalize(&self.provider)
            .map_err(mls)?;
        let (commit, _, _) = bundle.into_contents();
        Ok((group.group_id().as_slice().to_vec(), commit.tls_serialize_detached().map_err(mls)?))
    }

    /// Encrypts a message for everyone in the chat.
    pub fn encrypt(&mut self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut group = self.load(group_id)?;
        let out = group.create_message(&self.provider, &self.signer, plaintext).map_err(mls)?;
        out.tls_serialize_detached().map_err(mls)
    }

    /// Decrypts and applies an incoming message (an application message, a
    /// commit or a proposal) for whichever chat it belongs to.
    pub fn process(&mut self, message: &[u8]) -> Result<(Vec<u8>, Incoming)> {
        let msg = MlsMessageIn::tls_deserialize_exact(message).map_err(|_| CoreError::BadMessage)?;
        let proto = msg.try_into_protocol_message().map_err(|_| CoreError::BadMessage)?;
        let group_id = proto.group_id().as_slice().to_vec();
        let mut group = self.load(&group_id)?;
        // Groups made before self-joining existed: accept a member's new
        // device joining by itself (a plain, signed commit).
        if group.configuration().wire_format_policy() != Self::POLICY {
            group.set_configuration(self.provider.storage(), &Self::join_config()).map_err(mls)?;
        }
        let processed = group.process_message(&self.provider, proto).map_err(mls)?;
        let sender = processed.credential().serialized_content().to_vec();
        let sender_key = match processed.sender() {
            Sender::Member(leaf) => group.member_at(*leaf).map(|m| m.signature_key).unwrap_or_default(),
            _ => Vec::new(),
        };
        let result = match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => Incoming::Application { plaintext: m.into_bytes(), sender, sender_key },
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group.merge_staged_commit(&self.provider, *staged).map_err(mls)?;
                Incoming::Commit { epoch: group.epoch().as_u64() }
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                group.store_pending_proposal(self.provider.storage(), *p).map_err(mls)?;
                Incoming::Proposal
            }
            // This device's own commits and messages are applied when the
            // server accepts them, never by processing an echo of them.
            _ => return Err(CoreError::BadMessage),
        };
        Ok((group_id, result))
    }

    /// The chat's current epoch (it rises with every commit).
    pub fn epoch(&self, group_id: &[u8]) -> Result<u64> {
        Ok(self.load(group_id)?.epoch().as_u64())
    }

    /// A secret derived from the chat's current epoch (MLS exporter), for
    /// data that is not an MLS message, such as live typing signals. It
    /// changes with every epoch; only current members can derive it.
    pub fn export_secret(&self, group_id: &[u8], label: &str, length: usize) -> Result<Vec<u8>> {
        if label.is_empty() || label.len() > 64 || length == 0 || length > 64 {
            return Err(CoreError::Mls("bad export request".into()));
        }
        self.load(group_id)?.export_secret(self.provider.crypto(), label, &[], length).map_err(mls)
    }

    /// The credential identities of the chat's members (one per device).
    pub fn members(&self, group_id: &[u8]) -> Result<Vec<Vec<u8>>> {
        Ok(self.load(group_id)?.members().map(|m| m.credential.serialized_content().to_vec()).collect())
    }

    /// The whole device state as bytes: keys, groups, key packages. Store it
    /// only encrypted (the app encrypts it with the passcode key).
    pub fn export_state(&self) -> Vec<u8> {
        let mut out = vec![STATE_VERSION];
        put(&mut out, &self.identity);
        put(&mut out, self.signer.public());
        let values = self.provider.storage().values.read().expect("storage lock");
        let mut entries: Vec<_> = values.iter().collect();
        entries.sort(); // deterministic output
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (k, v) in entries {
            put(&mut out, k);
            put(&mut out, v);
        }
        out
    }

    /// Restores a device from `export_state` bytes.
    pub fn restore(state: &[u8]) -> Result<Self> {
        let mut r = Reader(state);
        if r.byte()? != STATE_VERSION {
            return Err(CoreError::BadState);
        }
        let identity = r.field()?.to_vec();
        let public = r.field()?.to_vec();
        let n = r.u32()? as usize;
        let mut values = HashMap::with_capacity(n.min(1 << 16));
        for _ in 0..n {
            let k = r.field()?.to_vec();
            let v = r.field()?.to_vec();
            values.insert(k, v);
        }
        if !r.0.is_empty() {
            return Err(CoreError::BadState);
        }
        let provider = OpenMlsRustCrypto::default();
        *provider.storage().values.write().expect("storage lock") = values;
        let signer = SignatureKeyPair::read(provider.storage(), &public, CIPHERSUITE.signature_algorithm()).ok_or(CoreError::BadState)?;
        Ok(Self { provider, signer, identity })
    }
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(CoreError::BadState);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn field(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

#[cfg(test)]
mod tests;
