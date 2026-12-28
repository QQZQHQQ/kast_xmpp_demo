# KAST XMPP Demo

An unofficial learning prototype for Season of KDE 2027, exploring the integration of ElectionGuard Core2 and QXmpp for encrypted online voting.

## Features

- Client-side ElGamal ballot encryption
- Zero-knowledge proof generation and verification
- Encrypted ballot transmission over XMPP
- Voter eligibility checks using JIDs
- Invalid and duplicate ballot rejection
- Homomorphic tallying

## Architecture

```text
Voter
  |
  | Encrypt ballot and generate proof
  v
XMPP Server
  |
  | Encrypted ballot + proof
  v
Collector
  |
  | Verify and accumulate ciphertexts
  v
Decrypt Final Tally
```

Bare JIDs are used for voter identification and eligibility checks, while full JIDs are used for session-specific replies.

## Requirements

- Ubuntu Linux
- CMake 4.2+
- C++20
- Qt 6
- QXmpp
- ElectionGuard Core2 (revision `fa487c5`)

## Build

```bash
cmake -S . -B build
cmake --build build
```

Configure `EG_ROOT` and `EG_LIB_DIR` if ElectionGuard is installed in a different location.

## Usage

Run local tests:

```bash
./build/kast_xmpp_demo --self-test
```

Start the collector:

```bash
./build/kast_xmpp_demo collect collector@xmpp.jp voter@xmpp.jp
```

Start a voter:

```bash
./build/kast_xmpp_demo vote voter@xmpp.jp collector@xmpp.jp 1
```

Use `--exercise` to test invalid and duplicate ballots.

Passwords can be supplied through the `KAST_XMPP_PASSWORD` environment variable or entered interactively.

## Test Results

Successfully built and tested on Ubuntu 26.04.

| Test | Result |
|------|--------|
| Ballot JSON serialization | Passed |
| Zero-knowledge proof verification | Passed |
| Invalid ballot rejection | Passed |
| Wrong election context rejection | Passed |
| Malformed payload rejection | Passed |
| XMPP ballot transmission | Passed |
| Duplicate ballot rejection | Passed |
| Three-voter homomorphic tally | Passed |

Three-voter experiment:

```text
Votes: 1, 0, 1
Accepted 3 / 3
FINAL TALLY: YES = 2, NO = 1
```

## Future Work

- Multi-guardian key ceremony and threshold decryption
- Independent election verification
- XMPP session recovery and message retry
- Qt Quick graphical interface

## Limitations

The collector currently holds the entire private key and could decrypt individual ballots. Threshold decryption, coercion resistance and a specification-compliant election record are not implemented.

XMPP servers may retain encrypted messages and sender metadata. The demo uses a simplified election context and in-memory state.

## References

- [ElectionGuard Core2](https://github.com/Election-Tech-Initiative/electionguard-core2)
- [ElectionGuard Documentation](https://electionguard.vote/)
- [QXmpp Documentation](https://doc.qxmpp.org/qxmpp-1/)

## Disclaimer

This is an unofficial educational prototype developed with AI assistance. It is not an official KDE contribution and does not claim ElectionGuard compliance.

Do not use this prototype for real elections. Any future contribution should follow KDE's applicable AI and licensing policies.