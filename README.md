# KAST XMPP learning demo (unofficial)

Private educational prototype, not an official KDE deliverable. AI-assisted source draft.
Do not use for actual elections. Review and follow the project's eventual AI and
licensing policy before publishing any code.

## Requirements

- Ubuntu Linux, CMake 4.2, C++20, Qt 6 Core/Network and QXmppQt6.
- ElectionGuard Core2 revision fa487c5 built as a shared library.
- At least two separate test XMPP accounts; three accounts allow two voters and a collector.

The collector makes a new random key and test election context on each launch.
No plaintext selections, nonces or secret keys are sent in the XMPP ballot protocol.
The context is a random demo value, NOT a specification-compliant election extended base hash.

## Build

Open this folder in CLion using your Ubuntu toolchain or run:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

If your ElectionGuard build location differs, set EG_ROOT and EG_LIB_DIR in CMake.
The source was reviewed against Core2 header declarations but has not been built
or tested against the actual Qt/QXmpp and Core2 libraries in the user's VM yet.

## Run

First start the collector (replace all example addresses with your own):

```sh
./build/kast_xmpp_demo collect collector@xmpp.jp voter@xmpp.jp
```

In another terminal:

```sh
./build/kast_xmpp_demo vote voter@xmpp.jp collector@xmpp.jp 1 --exercise
```

Each process asks for its own XMPP password (not echoed). You can also supply it
as the KAST_XMPP_PASSWORD environment variable privately. Do not put credentials
in source code, terminal command history, or screenshots.

Expected collector output (not an observed test result):
- REJECT_INVALID_PROOF_OR_PAYLOAD
- ACCEPTED
- FINAL TALLY: YES = 1, NO = 0
- REJECT_DUPLICATE

The exercise option sends an illegal ciphertext with a mismatched proof, an honest
ballot, then a replay. Without it, one honest ballot is sent. Stop processes with
CLion's Stop button or Ctrl+C.

For a two-voter run, start a fresh collector:
```sh
./build/kast_xmpp_demo collect collector@xmpp.jp voter1@xmpp.jp voter2@xmpp.jp
```
Launch a separate voter process for each configured address. Choose 1 and 0,
respectively. The expected final aggregate is YES=1, NO=1.

## Architecture

ballot.cpp implements the public cryptographic API calls and JSON serialization.
main.cpp handles XMPP direct messages, a public-key request/offer, allowlisted
JIDs, in-memory duplicate checks, receipt and final homomorphic tally.

The nine public proof fields plus ciphertext pad/data are serialized as hex.
The receiving process reconstructs them and verifies against the collector's
own election key and context. It validates before accumulation.

References:
- https://github.com/Election-Tech-Initiative/electionguard-core2/blob/fa487c5/include/electionguard/chaum_pedersen.hpp
- https://github.com/Election-Tech-Initiative/electionguard-core2/blob/fa487c5/include/electionguard/elgamal.hpp
- https://github.com/Election-Tech-Initiative/electionguard-core2/blob/fa487c5/test/electionguard/test_chaum_pedersen.cpp
- https://doc.qxmpp.org/qxmpp-1/

## Limitations

Single collector possesses the whole key and could decrypt any intercepted ballot.
A one-voter result reveals that individual's vote; even larger tallies may reveal
votes in some situations. No threshold ceremony, independent decryption proofs,
verifiable election record, coercion resistance, independent ballot inclusion
verification, hardened authentication, recovery, MUC, or GUI is implemented.

TLS is required for the XMPP client-to-server link. XMPP servers and other XMPP
clients may retain encrypted messages and sender/timing metadata. JIDs and an
in-memory allowlist are not a complete eligibility or anonymity system. The
collector is trusted and the server can affect availability. A restart loses
state. The custom JSON is not the ElectionGuard election record format. Do not
use real votes or personal data. No claim of ElectionGuard compliance is made.
