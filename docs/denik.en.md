# Operations journal

The program writes every operation with keys into a **signed journal** in the [PREMIS 3.0](https://www.loc.gov/standards/premis/) format (XML, the `event` element). The journal is local, written into the `--denik` folder (default: user data, `LogicFlow-Klice/denik`). Czech: [denik.md](denik.md).

## Files

Two files per year (no thousands of small files):

- `denik-<year>.premis.xml` – the records (`premis:event`), new ones appended at the end,
- `denik-<year>.podpisy` – the signatures, one JSON per line: `uuid`, `klic` (ID), `verejny` (public key), `podpis` (Minisign).

## A record

A record has a **UUID version 7** identifier (`eventIdentifier`), the event type (`eventType`), the UTC time (`eventDateTime`), a description (`eventDetail`), the outcome (`success` / `failure`), the key that performed the operation (`linkingAgentIdentifier`), the affected objects (`linkingObjectIdentifier`) and, in the custom extension `lf:zaznam`:

- `lf:predchozi` – the digest of the previous record (`-` for the very first; at the turn of the year it links to the last record of the previous year),
- `lf:otisk` – the SHA-256 digest of this record's data.

The **digest** is computed from the bytes of the `<premis:event>…</premis:event>` block without the `lf:otisk` line. There is no XML canonicalisation: the program accepts only exactly the shape it writes itself (another serialisation of the same XML is refused) and the file must be well-formed XML.

## The signature

The signature is in the signatures file, not in the record. The signed message is `LF-denik-1`, the UUID and the digest of the record (each on its own line); the trusted comment is `timestamp:<unix> denik:<uuid>`. It is signed by the key that performed the operation: the root key when creating the root, certifying and revoking, the publisher's key when signing a file. Records of verification and errors are not signed; the chain of digests covers them.

## Event types

`lf:koren-vytvoren`, `lf:klic-vytvoren`, `lf:certifikat-vydan`, `lf:odvolani-vydano`, `lf:podpis-vytvoren`, `lf:token-ulozen`, `lf:github-nahrano` and `digital signature validation` (from the Library of Congress vocabulary) for signature verification.

## What the check detects

`logicflow-klice denik overit` verifies the shape of the files, the digest of every record, the chain between records and all signatures. It detects a changed byte, a dropped or swapped record and a signature that does not belong to the record. It does **not** detect truncation of the end of the file (the last records would vanish together with their signatures). The digest of the last record stored on GitHub serves for that (`klice/denik-otisk.json`, uploaded by `github nahrat`): `denik overit --github` verifies that the journal contains a record with this digest. It protects only up to the last upload; records truncated later are detected only after the next upload.

## What is not written

Passwords, private keys, tokens or personal data.
