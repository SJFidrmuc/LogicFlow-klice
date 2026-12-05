//! LogicFlow Klíče: správa klíčů a certifikátů simulátoru LogicFlow.
//!
//! Program vytváří kořenové klíče, certifikuje klíče vydání a knihovny obvodů, odvolává klíče,
//! podepisuje a ověřuje soubory a vede **podepsaný deník** ve formátu PREMIS 3.0. Formáty
//! certifikátů, seznamu odvolaných klíčů a podpisů a ověřování jsou v knihovně
//! `logicflow-podpis` z repozitáře LogicFlow; tady je správa klíčů, příkazová řádka a deník.
//! Podepisování i důvěra jsou za rozhraními [`Podepisovac`] a [`ZdrojDuvery`], aby šly později
//! doplnit jiné druhy klíčů (karta, úložiště systému) a řetězy důvěry.
//!
//! [en] LogicFlow Keys: management of keys and certificates of the LogicFlow simulator.
//!
//! The program creates root keys, certifies release keys and circuit-library keys, revokes
//! keys, signs and verifies files and keeps a **signed journal** in the PREMIS 3.0 format. The
//! formats of certificates, the revocation list and signatures and the verification are in
//! the `logicflow-podpis` library from the LogicFlow repository; here are the key management,
//! the command line and the journal. Signing and trust sit behind the [`Podepisovac`] and
//! [`ZdrojDuvery`] interfaces so that other kinds of keys (a card, the system store) and
//! chains of trust can be added later.

pub mod cas;
pub mod chyba;
pub mod cli;
pub mod denik;
pub mod duvera;
pub mod github;
pub mod gui;
pub mod heslo;
pub mod jazyk;
pub mod operace;
pub mod podepisovac;
pub mod slozka;
pub mod trezor;
pub mod vydani;

pub use chyba::Chyba;
pub use duvera::{Overeni, VlastniDuvera, ZdrojDuvery};
pub use jazyk::Jazyk;
pub use podepisovac::{Podepisovac, SouborovyKlic};
