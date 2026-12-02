# Certificate under Section 63(4)(c) of the Bharatiya Sakshya Adhiniyam, 2023 — Indelix template

> **The tool pre-fills; a human party and a human expert sign.** Fields marked ⟨auto⟩ are filled by the Indelix
> court verifier / SOC API from the evidence bundle and the public ledger. Everything else is completed by people.
> The Supreme Court declined to strike down s.63(4) (*Pune Bar Association v. Union of India*, order of 22 May 2026);
> that is not a final authoritative ruling.

## PART A — to be filled by the party

I, ____________________, son/daughter/spouse of ____________________, residing at ____________________,
employed as ____________________ at ____________________, do hereby solemnly affirm and sincerely state and submit:

1. I have produced the electronic record **⟨auto: "Indelix evidence bundle — host victim-01, epochs A–B"⟩**,
   obtained from the following device / digital record source: ☑ Server — **⟨auto: node id, role, ledger contract, chainId⟩**.
2. Make & model: ____________ Serial number: ____________ Identifier: **⟨auto: nodeId (bytes32)⟩** Signer: **⟨auto⟩**
3. The device was under the lawful control of ____________________ during the relevant period.
4. The hash value of the electronic record, obtained through the **SHA-256** algorithm, is:
   **⟨auto: SHA-256 of the `.indelix.json` file⟩**

Place: __________  Date: __________  Signature: __________

## PART B — to be filled by the expert

I, ____________________, employed as ____________________ at ____________________, do hereby solemnly affirm:

1. I examined the electronic record above using the Indelix court verifier (a single static HTML file) against the
   ledger at RPC **⟨auto⟩** on **⟨auto: date/time IST⟩**, without relying on the producing party's systems.
2. The verifier independently recomputed: the chain-hash sequence of every epoch; the RFC 9162 Merkle inclusion proof
   of every disclosed line; the inclusion proof and on-chain `TamperReceipt` event of every receipt; and every
   ML-DSA-44 (FIPS 204) epoch seal. Result: **⟨auto: VERIFIED n/n or FAILED with the failing checks⟩**.
3. Hash value (SHA-256): **⟨auto⟩**

Place: __________  Date: __________  Signature: __________

---
Generated live: dashboard → Court & compliance → *BSA s.63(4) certificate*, or the court verifier after verification
(`verifier/dist/index.html`). API: `GET /cert-63`.
