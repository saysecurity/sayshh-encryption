//! Native tests: real OpenMLS, two and three devices talking through bytes
//! only (as they would through the server).
use super::*;

const CHAT: &[u8] = b"chat-0123456789ab"; // stands in for a chat UUID

fn pair() -> (Device, Device) {
    let mut alice = Device::create(b"user-alice").unwrap();
    let mut bob = Device::create(b"user-bob").unwrap();
    alice.create_group(CHAT).unwrap();
    let kp = bob.key_packages(1).unwrap();
    let add = alice.add_members(CHAT, &kp).unwrap();
    assert_eq!(alice.merge_pending_commit(CHAT).unwrap(), 1);
    assert_eq!(bob.join(&add.welcome).unwrap(), CHAT);
    (alice, bob)
}

#[test]
fn two_devices_exchange_messages() {
    let (mut alice, mut bob) = pair();
    let ct = alice.encrypt(CHAT, b"hello bob").unwrap();
    assert!(!ct.windows(9).any(|w| w == b"hello bob"), "plaintext visible in ciphertext");
    let (gid, got) = bob.process(&ct).unwrap();
    assert_eq!(gid, CHAT);
    assert_eq!(got, Incoming::Application { plaintext: b"hello bob".to_vec(), sender: b"user-alice".to_vec(), sender_key: alice.signature_key() });

    let back = bob.encrypt(CHAT, b"hi alice").unwrap();
    let (_, got) = alice.process(&back).unwrap();
    assert_eq!(got, Incoming::Application { plaintext: b"hi alice".to_vec(), sender: b"user-bob".to_vec(), sender_key: bob.signature_key() });
    assert_eq!(alice.epoch(CHAT).unwrap(), bob.epoch(CHAT).unwrap());
    let mut members = alice.members(CHAT).unwrap();
    members.sort();
    assert_eq!(members, vec![b"user-alice".to_vec(), b"user-bob".to_vec()]);
}

#[test]
fn a_message_cannot_be_read_twice_or_tampered() {
    let (mut alice, mut bob) = pair();
    let ct = alice.encrypt(CHAT, b"once").unwrap();
    bob.process(&ct).unwrap();
    assert!(bob.process(&ct).is_err(), "replayed message accepted");
    let mut bad = alice.encrypt(CHAT, b"tamper me").unwrap();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(bob.process(&bad).is_err(), "tampered message accepted");
}

#[test]
fn state_survives_export_and_restore() {
    let (alice, mut bob) = pair();
    let saved = alice.export_state();
    drop(alice);
    let mut alice = Device::restore(&saved).unwrap();
    assert_eq!(alice.identity(), b"user-alice");
    let ct = alice.encrypt(CHAT, b"after restore").unwrap();
    let (_, got) = bob.process(&ct).unwrap();
    assert!(matches!(got, Incoming::Application { ref plaintext, .. } if plaintext == b"after restore"));
    // Damaged or unknown state is refused, never half-loaded.
    assert!(Device::restore(&saved[..saved.len() - 3]).is_err());
    let mut wrong = saved.clone();
    wrong[0] = 99;
    assert!(Device::restore(&wrong).is_err());
}

#[test]
fn a_one_time_key_package_works_once() {
    let mut alice = Device::create(b"user-alice").unwrap();
    let mut bob = Device::create(b"user-bob").unwrap();
    let kp = bob.key_packages(1).unwrap();
    alice.create_group(b"chat-1").unwrap();
    let a1 = alice.add_members(b"chat-1", &kp).unwrap();
    alice.merge_pending_commit(b"chat-1").unwrap();
    bob.join(&a1.welcome).unwrap();
    // The same key package again, in another chat: its private key is gone.
    alice.create_group(b"chat-2").unwrap();
    let a2 = alice.add_members(b"chat-2", &kp).unwrap();
    alice.merge_pending_commit(b"chat-2").unwrap();
    assert!(bob.join(&a2.welcome).is_err(), "one-time key package reused");
    // The last-resort key package keeps working.
    let lr = bob.last_resort_key_package().unwrap();
    alice.create_group(b"chat-3").unwrap();
    let a3 = alice.add_members(b"chat-3", &[lr]).unwrap();
    alice.merge_pending_commit(b"chat-3").unwrap();
    assert_eq!(bob.join(&a3.welcome).unwrap(), b"chat-3");
}

#[test]
fn a_third_device_joins_and_everyone_agrees() {
    let (mut alice, mut bob) = pair();
    let mut carol = Device::create(b"user-carol").unwrap();
    let before = alice.encrypt(CHAT, b"before carol").unwrap();
    bob.process(&before).unwrap();

    let add = alice.add_members(CHAT, &carol.key_packages(1).unwrap()).unwrap();
    alice.merge_pending_commit(CHAT).unwrap();
    let (_, c) = bob.process(&add.commit).unwrap();
    assert_eq!(c, Incoming::Commit { epoch: 2 });
    carol.join(&add.welcome).unwrap();
    // Carol cannot read what was sent before she joined.
    assert!(carol.process(&before).is_err());

    let ct = carol.encrypt(CHAT, b"hi all").unwrap();
    for d in [&mut alice, &mut bob] {
        let (_, got) = d.process(&ct).unwrap();
        assert!(matches!(got, Incoming::Application { ref plaintext, .. } if plaintext == b"hi all"));
    }
}

#[test]
fn a_refused_commit_can_be_discarded() {
    let (mut alice, mut bob) = pair();
    let carol = Device::create(b"user-carol").unwrap();
    let epoch = alice.epoch(CHAT).unwrap();
    alice.add_members(CHAT, &carol.key_packages(1).unwrap()).unwrap();
    alice.discard_pending_commit(CHAT).unwrap(); // the server said another commit won
    assert_eq!(alice.epoch(CHAT).unwrap(), epoch);
    let ct = alice.encrypt(CHAT, b"still fine").unwrap();
    assert!(bob.process(&ct).is_ok());
}

#[test]
fn members_share_an_exported_secret_that_changes_each_epoch() {
    let (mut alice, mut bob) = pair();
    let a1 = alice.export_secret(CHAT, "typing", 32).unwrap();
    assert_eq!(a1, bob.export_secret(CHAT, "typing", 32).unwrap());
    assert_ne!(a1, alice.export_secret(CHAT, "other", 32).unwrap());
    let carol = Device::create(b"user-carol").unwrap();
    let add = alice.add_members(CHAT, &carol.key_packages(1).unwrap()).unwrap();
    alice.merge_pending_commit(CHAT).unwrap();
    bob.process(&add.commit).unwrap();
    let a2 = alice.export_secret(CHAT, "typing", 32).unwrap();
    assert_ne!(a1, a2);
    assert_eq!(a2, bob.export_secret(CHAT, "typing", 32).unwrap());
}

#[test]
fn a_logged_out_device_is_removed_and_cannot_read_on() {
    let (mut alice, mut bob) = pair();
    let mut carol = Device::create(b"user-carol").unwrap();
    let add = alice.add_members(CHAT, &carol.key_packages(1).unwrap()).unwrap();
    alice.merge_pending_commit(CHAT).unwrap();
    bob.process(&add.commit).unwrap();
    carol.join(&add.welcome).unwrap();
    assert_eq!(alice.member_signature_keys(CHAT).unwrap().len(), 3);

    let commit = alice.remove_members(CHAT, &[carol.signature_key()]).unwrap();
    alice.merge_pending_commit(CHAT).unwrap();
    bob.process(&commit).unwrap();
    assert_eq!(bob.member_signature_keys(CHAT).unwrap().len(), 2);
    // Messages after the removal are unreadable for the removed device.
    let after = alice.encrypt(CHAT, b"carol is gone").unwrap();
    assert!(bob.process(&after).is_ok());
    let _ = carol.process(&commit);
    assert!(carol.process(&after).is_err());
    // A device never removes itself this way.
    assert!(alice.remove_members(CHAT, &[alice.signature_key()]).is_err());
}

#[test]
fn key_package_owner_and_credential_encoding() {
    // The server checks registrations against exactly this encoding:
    // credential type 1 (basic), then the identity with a one-byte length.
    let id = b"0b0e8d58-6f7e-4a2b-9c7e-3c2f8a1d5e6b";
    let d = Device::create(id).unwrap();
    let mut want = vec![0u8, 1, id.len() as u8];
    want.extend_from_slice(id);
    assert_eq!(d.credential().unwrap(), want);
    let kp = d.key_packages(1).unwrap().remove(0);
    let (who, key) = d.key_package_owner(&kp).unwrap();
    assert_eq!(who, id.to_vec());
    assert_eq!(key, d.signature_key());
    let mut bad = kp.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(d.key_package_owner(&bad).is_err());
}

#[test]
fn member_keys_list_every_device() {
    let (alice, _bob) = pair();
    let keys = alice.member_keys(CHAT).unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&(b"user-alice".to_vec(), alice.signature_key())));
}

#[test]
fn a_forgotten_group_can_be_started_again() {
    let (mut alice, bob) = pair();
    let gid = b"0123456789abcdef";
    alice.create_group(gid).unwrap();
    let kp = bob.key_packages(1).unwrap().remove(0);
    alice.add_members(gid, &[kp]).unwrap();
    alice.merge_pending_commit(gid).unwrap();
    assert_eq!(alice.epoch(gid).unwrap(), 1);
    // Every other device left: Alice re-founds the chat from scratch.
    alice.forget_group(gid).unwrap();
    assert!(alice.epoch(gid).is_err());
    alice.forget_group(gid).unwrap(); // forgetting twice is fine
    alice.create_group(gid).unwrap();
    assert_eq!(alice.epoch(gid).unwrap(), 0);
    // The state survives a save and restore without the old group.
    let restored = Device::restore(&alice.export_state()).unwrap();
    assert_eq!(restored.epoch(gid).unwrap(), 0);
}

#[test]
fn a_new_device_joins_by_itself_with_nobody_online() {
    let (mut alice, mut bob) = pair();
    // Alice publishes the chat's join details; then everyone goes offline.
    let info = alice.group_info(CHAT).unwrap();
    assert!(!info.windows(5).any(|w| w == b"hello"), "join details hold no messages");
    // Bob signs in on a new device: it joins the chat by itself.
    let mut bob2 = Device::create(b"user-bob").unwrap();
    let (gid, commit) = bob2.join_external(&info).unwrap();
    assert_eq!(gid, CHAT);
    assert_eq!(bob2.merge_pending_commit(CHAT).unwrap(), 2);
    // The others apply the join when they come back; nobody else is removed.
    assert!(matches!(alice.process(&commit).unwrap().1, Incoming::Commit { epoch: 2 }));
    assert!(matches!(bob.process(&commit).unwrap().1, Incoming::Commit { epoch: 2 }));
    assert_eq!(alice.members(CHAT).unwrap().len(), 3);
    // Everyone can talk to everyone.
    let ct = bob2.encrypt(CHAT, b"from my new phone").unwrap();
    assert!(matches!(alice.process(&ct).unwrap().1, Incoming::Application { ref plaintext, ref sender_key, .. } if plaintext == b"from my new phone" && *sender_key == bob2.signature_key()));
    assert!(matches!(bob.process(&ct).unwrap().1, Incoming::Application { .. }));
    let back = alice.encrypt(CHAT, b"welcome").unwrap();
    assert!(matches!(bob2.process(&back).unwrap().1, Incoming::Application { ref plaintext, .. } if plaintext == b"welcome"));
}

#[test]
fn stale_or_forged_join_details_fail() {
    let (mut alice, _bob) = pair();
    let old = alice.group_info(CHAT).unwrap();
    // The chat moves on (another device joins); the old details no longer fit.
    let mut carol = Device::create(b"user-alice").unwrap();
    let (_, c) = carol.join_external(&old).unwrap();
    carol.merge_pending_commit(CHAT).unwrap();
    alice.process(&c).unwrap();
    let mut late = Device::create(b"user-bob").unwrap();
    let (_, stale) = late.join_external(&old).unwrap();
    assert!(alice.process(&stale).is_err(), "a join from old details was accepted");
    // Tampered details are refused.
    let mut bad = alice.group_info(CHAT).unwrap();
    let n = bad.len() - 10;
    bad[n] ^= 1;
    assert!(Device::create(b"user-x").unwrap().join_external(&bad).is_err(), "forged join details accepted");
    // Garbage is refused.
    assert!(Device::create(b"user-x").unwrap().join_external(b"nope").is_err());
}

#[test]
fn a_device_that_lost_its_copy_rejoins_in_its_own_place() {
    let (mut alice, mut bob) = pair();
    bob.forget_group(CHAT).unwrap();
    let info = alice.group_info(CHAT).unwrap();
    let (_, commit) = bob.join_external(&info).unwrap();
    bob.merge_pending_commit(CHAT).unwrap();
    alice.process(&commit).unwrap();
    // Its old place was replaced, not doubled.
    assert_eq!(alice.members(CHAT).unwrap().len(), 2);
    let ct = alice.encrypt(CHAT, b"back in step").unwrap();
    assert!(matches!(bob.process(&ct).unwrap().1, Incoming::Application { ref plaintext, .. } if plaintext == b"back in step"));
}

#[test]
fn join_details_never_replace_a_chat_this_device_has() {
    let (mut alice, mut bob) = pair();
    let info = alice.group_info(CHAT).unwrap();
    // Bob already has the chat: the same (or any other chat's) details are refused, and his copy still works.
    assert!(bob.join_external(&info).is_err());
    let ct = alice.encrypt(CHAT, b"still here").unwrap();
    assert!(matches!(bob.process(&ct).unwrap().1, Incoming::Application { ref plaintext, .. } if plaintext == b"still here"));
}
