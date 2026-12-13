//! The browser's view of the core (wasm-bindgen). Byte arrays travel as
//! Uint8Array; lists of them as arrays. Errors become JavaScript Errors with
//! a short, fixed message: never key material.
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

use crate::{CoreError, Device as Core, Incoming};

impl From<CoreError> for JsValue {
    fn from(e: CoreError) -> Self {
        js_sys::Error::new(&e.to_string()).into()
    }
}

fn bytes_list(list: Vec<Vec<u8>>) -> Array {
    list.into_iter().map(|b| JsValue::from(Uint8Array::from(b.as_slice()))).collect()
}

fn set(o: &Object, k: &str, v: impl Into<JsValue>) {
    let _ = Reflect::set(o, &JsValue::from_str(k), &v.into());
}

/// This device's encryption state.
#[wasm_bindgen]
pub struct Device(Core);

#[wasm_bindgen]
impl Device {
    /// A new device whose credential carries the user's ID.
    pub fn create(identity: &[u8]) -> Result<Device, JsValue> {
        Ok(Device(Core::create(identity)?))
    }

    /// Restores a device from `exportState()` bytes.
    pub fn restore(state: &[u8]) -> Result<Device, JsValue> {
        Ok(Device(Core::restore(state)?))
    }

    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Vec<u8> {
        self.0.export_state()
    }

    #[wasm_bindgen(js_name = signatureKey)]
    pub fn signature_key(&self) -> Vec<u8> {
        self.0.signature_key()
    }

    pub fn credential(&self) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.credential()?)
    }

    #[wasm_bindgen(js_name = keyPackages)]
    pub fn key_packages(&self, count: u32) -> Result<Array, JsValue> {
        Ok(bytes_list(self.0.key_packages(count.min(100) as usize)?))
    }

    #[wasm_bindgen(js_name = lastResortKeyPackage)]
    pub fn last_resort_key_package(&self) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.last_resort_key_package()?)
    }

    #[wasm_bindgen(js_name = createGroup)]
    pub fn create_group(&mut self, group_id: &[u8]) -> Result<(), JsValue> {
        Ok(self.0.create_group(group_id)?)
    }

    #[wasm_bindgen(js_name = forgetGroup)]
    pub fn forget_group(&mut self, group_id: &[u8]) -> Result<(), JsValue> {
        Ok(self.0.forget_group(group_id)?)
    }

    /// Returns { commit, welcome } as Uint8Arrays.
    #[wasm_bindgen(js_name = addMembers)]
    pub fn add_members(&mut self, group_id: &[u8], key_packages: Array) -> Result<Object, JsValue> {
        let kps: Vec<Vec<u8>> = key_packages.iter().map(|v| Uint8Array::new(&v).to_vec()).collect();
        let r = self.0.add_members(group_id, &kps)?;
        let o = Object::new();
        set(&o, "commit", Uint8Array::from(r.commit.as_slice()));
        set(&o, "welcome", Uint8Array::from(r.welcome.as_slice()));
        Ok(o)
    }

    /// Returns [identity, signatureKey] of a validated key package.
    #[wasm_bindgen(js_name = keyPackageOwner)]
    pub fn key_package_owner(&self, key_package: &[u8]) -> Result<Array, JsValue> {
        let (who, key) = self.0.key_package_owner(key_package)?;
        Ok(bytes_list(vec![who, key]))
    }

    /// Every member device as [identity, signatureKey].
    #[wasm_bindgen(js_name = memberKeys)]
    pub fn member_keys(&self, group_id: &[u8]) -> Result<Array, JsValue> {
        Ok(self.0.member_keys(group_id)?.into_iter().map(|(who, key)| JsValue::from(bytes_list(vec![who, key]))).collect())
    }

    #[wasm_bindgen(js_name = memberSignatureKeys)]
    pub fn member_signature_keys(&self, group_id: &[u8]) -> Result<Array, JsValue> {
        Ok(bytes_list(self.0.member_signature_keys(group_id)?))
    }

    /// Returns the commit (pending until merged or discarded).
    #[wasm_bindgen(js_name = removeMembers)]
    pub fn remove_members(&mut self, group_id: &[u8], signature_keys: Array) -> Result<Vec<u8>, JsValue> {
        let keys: Vec<Vec<u8>> = signature_keys.iter().map(|v| Uint8Array::new(&v).to_vec()).collect();
        Ok(self.0.remove_members(group_id, &keys)?)
    }

    #[wasm_bindgen(js_name = mergePendingCommit)]
    pub fn merge_pending_commit(&mut self, group_id: &[u8]) -> Result<f64, JsValue> {
        Ok(self.0.merge_pending_commit(group_id)? as f64)
    }

    #[wasm_bindgen(js_name = discardPendingCommit)]
    pub fn discard_pending_commit(&mut self, group_id: &[u8]) -> Result<(), JsValue> {
        Ok(self.0.discard_pending_commit(group_id)?)
    }

    /// Joins from a welcome; returns the group ID.
    pub fn join(&mut self, welcome: &[u8]) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.join(welcome)?)
    }

    /// The chat's join details for its current epoch (publish after every change).
    #[wasm_bindgen(js_name = groupInfo)]
    pub fn group_info(&self, group_id: &[u8]) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.group_info(group_id)?)
    }

    /// Joins a chat by itself from its join details; returns [groupId, commit] (commit pending).
    #[wasm_bindgen(js_name = joinExternal)]
    pub fn join_external(&mut self, group_info: &[u8]) -> Result<Array, JsValue> {
        let (gid, commit) = self.0.join_external(group_info)?;
        Ok(bytes_list(vec![gid, commit]))
    }

    pub fn encrypt(&mut self, group_id: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.encrypt(group_id, plaintext)?)
    }

    /// Returns { groupId, kind: "application" | "commit" | "proposal", plaintext?, sender?, epoch? }.
    pub fn process(&mut self, message: &[u8]) -> Result<Object, JsValue> {
        let (gid, inc) = self.0.process(message)?;
        let o = Object::new();
        set(&o, "groupId", Uint8Array::from(gid.as_slice()));
        match inc {
            Incoming::Application { plaintext, sender, sender_key } => {
                set(&o, "kind", "application");
                set(&o, "plaintext", Uint8Array::from(plaintext.as_slice()));
                set(&o, "sender", Uint8Array::from(sender.as_slice()));
                set(&o, "senderKey", Uint8Array::from(sender_key.as_slice()));
            }
            Incoming::Commit { epoch } => {
                set(&o, "kind", "commit");
                set(&o, "epoch", epoch as f64);
            }
            Incoming::Proposal => set(&o, "kind", "proposal"),
        }
        Ok(o)
    }

    pub fn epoch(&self, group_id: &[u8]) -> Result<f64, JsValue> {
        Ok(self.0.epoch(group_id)? as f64)
    }

    #[wasm_bindgen(js_name = exportSecret)]
    pub fn export_secret(&self, group_id: &[u8], label: &str, length: u32) -> Result<Vec<u8>, JsValue> {
        Ok(self.0.export_secret(group_id, label, length as usize)?)
    }

    pub fn members(&self, group_id: &[u8]) -> Result<Array, JsValue> {
        Ok(bytes_list(self.0.members(group_id)?))
    }
}
