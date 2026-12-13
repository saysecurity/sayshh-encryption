# SayShh encryption code

This is the code that encrypts your messages in [SayShh](https://sayshh.com).
It runs only on your device. Our server receives only what this code outputs,
and it can't read any of it.

## What's here

| Folder | What it does |
|---|---|
| `core/` | The encryption core, in Rust. Messages use MLS ([RFC 9420](https://www.rfc-editor.org/rfc/rfc9420)) through [OpenMLS](https://github.com/openmls/openmls). It includes its tests. |
| `app/crypto/core.ts` | How the app loads the core. It checks the core's SHA-256 before running it. |
| `app/features/e2ee/device.ts` | Each device makes its own keys. Only public keys go to the server. |
| `app/features/vault/` | How keys are stored on the device: AES-256-GCM, optionally locked with a passcode (Argon2id). |
| `app/features/files/crypto.ts` | Files are encrypted before upload, each with its own key. |
| `app/features/auth/historyKey.ts`, `recovery.ts` | The key for your message history. The server keeps only locked copies of it. |
| `app/features/profile/crypto.ts` | Your name, bio and photo are encrypted too. |
| `app/features/safety/safety.ts` | Safety numbers, to check no one is in the middle. |
| `app/features/messaging/` | Sending and receiving: every message, edit, reaction and read receipt is encrypted before it leaves the device, and every sender's device is checked before a message is shown. |

The files in `app/` are copied unchanged from the SayShh apps. They import
other parts of the apps (screens, the connection to the server) that aren't
in this repository.

## Check that the apps run this code

The apps load the core as one WebAssembly file. Build it yourself and compare
it with the one the apps use. You need [Docker](https://docs.docker.com/get-docker/):

```bash
./build.sh
```

The build runs in a pinned container (`rust:1.99.0-alpine` on linux/amd64,
named by its digest in `build-wasm.sh`), the same one our own builds use, so it
makes the same file on any computer. The script prints the file's SHA-256 and
its name, for example `/wasm/sc_core-5f4016174ab91e66.wasm`. Download that
file from `https://web.sayshh.com` plus that name, and compare:

```bash
curl -s https://web.sayshh.com/wasm/sc_core-5f4016174ab91e66.wasm | shasum -a 256
```

The two hashes should be the same. Each release of this repository is tagged
with the app version it matches.

## Running the tests

```bash
cd core && cargo test --locked
```

## Reporting a problem

See [SECURITY.md](SECURITY.md).

## Licence

[AGPL-3.0](LICENSE). The SayShh name and logo are not covered by this licence.
