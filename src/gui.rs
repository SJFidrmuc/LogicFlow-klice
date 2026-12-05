//! Grafické rozhraní ve vzhledu LogicFlow: plochy **Kořen a vydání**, **Odvolání** a **Deník**.
//!
//! Okno volá stejné operace jako příkazová řádka ([`crate::operace`]). Operace s klíči trvají
//! kolem sekundy (scrypt), proto běží ve vlákně a okno mezitím reaguje. Hesla se zadávají do
//! polí s hvězdičkami, drží se jen v paměti a po použití se vymažou.
//!
//! [en] The graphical interface in the LogicFlow look: the **Root and release**,
//! **Revocation** and **Journal** workspaces.
//!
//! The window calls the same operations as the command line ([`crate::operace`]). Key
//! operations take about a second (scrypt), so they run in a thread and the window stays
//! responsive. Passwords go into masked fields, are held only in memory and are wiped after
//! use.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

use eframe::egui;
use egui::RichText;
use logicflow_podpis::Role;
use logicflow_vzhled::{self as theme, ThemeChoice, colors};
use zeroize::Zeroizing;

use crate::chyba::Chyba;
use crate::denik::{Denik, Zaznam};
use crate::heslo::ZdrojHesla;
use crate::jazyk::Jazyk;
use crate::operace::{self, Kontext, Radek, Vystup};
use crate::slozka::Slozka;

/// Pracovní plocha.
///
/// [en] A workspace.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Plocha {
    KorenVydani,
    Odvolani,
    Denik,
    Github,
}

/// Výsledek běžící operace: zda se povedla a její výpis.
///
/// [en] The result of a running operation: whether it succeeded and its output.
type Hotovo = (bool, Vec<Radek>);

/// Všechna pole formulářů (texty a hesla).
///
/// [en] All the form fields (texts and passwords).
#[derive(Default)]
struct Pole {
    kam_koren: String,
    heslo_koren: Zeroizing<String>,
    heslo_zalozni: Zeroizing<String>,
    kam_klic: String,
    nazev_klice: String,
    heslo_klic: Zeroizing<String>,
    koren_soubor: String,
    heslo_certifikat: Zeroizing<String>,
    verejny_soubor: String,
    jmeno: String,
    skola: String,
    email: String,
    od: String,
    do_: String,
    podepsat_soubor: String,
    klic_soubor: String,
    heslo_podpis: Zeroizing<String>,
    overit_soubor: String,
    certifikat_soubor: String,
    odvolat_koren: String,
    heslo_odvolat: Zeroizing<String>,
    odvolat_id: String,
    odvolat_duvod: String,
    odvolat_od: String,
    heslo_trezor: Zeroizing<String>,
    token: Zeroizing<String>,
}

/// Aplikace.
///
/// [en] The application.
struct App {
    jazyk: Jazyk,
    motiv: ThemeChoice,
    plocha: Plocha,
    repo: String,
    denik_slozka: String,
    role: Role,
    pole: Pole,
    vystup: Vec<Radek>,
    posledni_ok: Option<bool>,
    bezi: Option<Receiver<Hotovo>>,
    zaznamy: Vec<Zaznam>,
    github: operace::NastaveniGithubu,
}

/// Výchozí složka deníku (jako u příkazové řádky).
///
/// [en] The default journal folder (as for the command line).
fn vychozi_denik() -> String {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("LogicFlow-Klice")
        .join("denik")
        .display()
        .to_string()
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply(&cc.egui_ctx);
        Self {
            jazyk: Jazyk::ze_systemu(),
            motiv: ThemeChoice::default(),
            plocha: Plocha::KorenVydani,
            repo: ".".into(),
            denik_slozka: vychozi_denik(),
            role: Role::Vydani,
            pole: Pole::default(),
            vystup: Vec::new(),
            posledni_ok: None,
            bezi: None,
            zaznamy: Vec::new(),
            github: operace::NastaveniGithubu::default(),
        }
    }

    fn t<'a>(&self, cs: &'a str, en: &'a str) -> &'a str {
        self.jazyk.vyber(cs, en)
    }

    /// Spustí operaci ve vlákně. Kontext se v něm sestaví znovu z hodnot v okně.
    ///
    /// [en] Runs an operation in a thread. The context is built again in it from the values
    /// in the window.
    fn spustit<F>(&mut self, ctx: &egui::Context, heslo: ZdrojHesla, uloha: F)
    where
        F: FnOnce(&Kontext, &mut Vystup) -> Result<bool, Chyba> + Send + 'static,
    {
        if self.bezi.is_some() {
            return;
        }
        let github = self.github.clone();
        let (repo, denik, jazyk) = (
            PathBuf::from(&self.repo),
            PathBuf::from(&self.denik_slozka),
            self.jazyk,
        );
        let (odeslat, prijmout) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut v = Vystup::default();
            let vysledek = Denik::otevrit(&denik).and_then(|d| {
                let k = Kontext {
                    jazyk,
                    slozka: Slozka::v_repozitari(&repo),
                    denik: d,
                    heslo,
                    github,
                };
                uloha(&k, &mut v)
            });
            let ok = match vysledek {
                Ok(ok) => ok,
                Err(e) => {
                    v.radky.push(Radek {
                        chyba: true,
                        text: format!("{}: {}", jazyk.vyber("Chyba", "Error"), e.text(jazyk)),
                    });
                    false
                }
            };
            let _ = odeslat.send((ok, v.radky));
            ctx.request_repaint();
        });
        self.bezi = Some(prijmout);
    }

    /// Převezme výsledek dokončené operace.
    ///
    /// [en] Takes over the result of a finished operation.
    fn prevzit_vysledek(&mut self) {
        if let Some(prijmout) = &self.bezi
            && let Ok((ok, radky)) = prijmout.try_recv()
        {
            self.vystup = radky;
            self.posledni_ok = Some(ok);
            self.bezi = None;
            self.obnovit_denik();
        }
    }

    /// Znovu načte záznamy posledního roku deníku do tabulky.
    ///
    /// [en] Reloads the records of the journal's last year into the table.
    fn obnovit_denik(&mut self) {
        self.zaznamy = Denik::otevrit(&PathBuf::from(&self.denik_slozka))
            .and_then(|d| match d.roky()?.last() {
                Some(rok) => d.nacist_rok(*rok),
                None => Ok(Vec::new()),
            })
            .unwrap_or_default();
        self.zaznamy.reverse();
    }

    fn horni_lista(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("horni_lista")
            .frame(
                egui::Frame::new()
                    .fill(colors::header())
                    .inner_margin(egui::Margin::symmetric(8, 4)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("LogicFlow Klíče")
                            .strong()
                            .color(colors::brand()),
                    );
                    ui.add_space(8.0);
                    for (plocha, cs, en) in [
                        (Plocha::KorenVydani, "Kořen a vydání", "Root and release"),
                        (Plocha::Odvolani, "Odvolání", "Revocation"),
                        (Plocha::Denik, "Deník", "Journal"),
                        (Plocha::Github, "GitHub", "GitHub"),
                    ] {
                        let text = self.t(cs, en);
                        if ui.selectable_label(self.plocha == plocha, text).clicked() {
                            self.plocha = plocha;
                            if plocha == Plocha::Denik {
                                self.obnovit_denik();
                            }
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let cs = self.jazyk == Jazyk::Cs;
                        if ui.selectable_label(!cs, "EN").clicked() {
                            self.jazyk = Jazyk::En;
                        }
                        if ui.selectable_label(cs, "CS").clicked() {
                            self.jazyk = Jazyk::Cs;
                        }
                        ui.add_space(8.0);
                        egui::ComboBox::from_id_salt("motiv")
                            .selected_text(match self.motiv {
                                ThemeChoice::Dark => self.t("Tmavý", "Dark"),
                                ThemeChoice::Light => self.t("Světlý", "Light"),
                                ThemeChoice::System => self.t("Podle systému", "System"),
                            })
                            .show_ui(ui, |ui| {
                                for m in ThemeChoice::ALL {
                                    let nazev = match m {
                                        ThemeChoice::Dark => self.jazyk.vyber("Tmavý", "Dark"),
                                        ThemeChoice::Light => self.jazyk.vyber("Světlý", "Light"),
                                        ThemeChoice::System => {
                                            self.jazyk.vyber("Podle systému", "System")
                                        }
                                    };
                                    ui.selectable_value(&mut self.motiv, m, nazev);
                                }
                            });
                    });
                });
            });
    }

    fn stavovy_radek(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("vystup")
            .resizable(true)
            .min_size(80.0)
            .default_size(150.0)
            .frame(
                egui::Frame::new()
                    .fill(colors::panel())
                    .inner_margin(egui::Margin::same(8)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(self.t("Výpis", "Output")).strong());
                    if self.bezi.is_some() {
                        ui.spinner();
                        ui.label(self.t("Pracuji…", "Working…"));
                    } else if let Some(ok) = self.posledni_ok {
                        let (text, barva) = if ok {
                            (self.t("Hotovo", "Done"), colors::simulation())
                        } else {
                            (self.t("Nepovedlo se", "Failed"), colors::error())
                        };
                        ui.label(RichText::new(text).color(barva));
                    }
                });
                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for r in &self.vystup {
                            let t = RichText::new(&r.text).monospace();
                            ui.label(if r.chyba { t.color(colors::error()) } else { t });
                        }
                    });
            });
    }

    fn spolecne(&mut self, ui: &mut egui::Ui) {
        let (repo, denik) = (
            self.t("Klon LogicFlow", "LogicFlow clone"),
            self.t("Složka deníku", "Journal folder"),
        );
        egui::Grid::new("spolecne").num_columns(2).show(ui, |ui| {
            ui.label(repo);
            ui.text_edit_singleline(&mut self.repo);
            ui.end_row();
            ui.label(denik);
            ui.text_edit_singleline(&mut self.denik_slozka);
            ui.end_row();
        });
    }

    fn koren_a_vydani(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let cs = self.jazyk == Jazyk::Cs;
        let t = |a: &'static str, b: &'static str| if cs { a } else { b };
        ui.add_enabled_ui(self.bezi.is_none(), |ui| {
            if ui
                .button(t("Otisky kořenových klíčů", "Root key fingerprints"))
                .clicked()
            {
                self.spustit(ctx, ZdrojHesla::Dotaz, operace::koren_otisk);
            }
            ui.separator();
            ui.collapsing(t("Vytvořit kořenové klíče", "Create root keys"), |ui| {
                pole(
                    ui,
                    t(
                        "Složka pro soukromé klíče (offline)",
                        "Folder for private keys (offline)",
                    ),
                    &mut self.pole.kam_koren,
                );
                heslo(
                    ui,
                    t("Heslo hlavního klíče", "Main key password"),
                    &mut self.pole.heslo_koren,
                );
                heslo(
                    ui,
                    t(
                        "Heslo záložního klíče (jiné)",
                        "Backup key password (different)",
                    ),
                    &mut self.pole.heslo_zalozni,
                );
                if ui.button(t("Vytvořit", "Create")).clicked() {
                    let kam = PathBuf::from(&self.pole.kam_koren);
                    let h = ZdrojHesla::Zadana {
                        prvni: self.pole.heslo_koren.clone(),
                        druhe: self.pole.heslo_zalozni.clone(),
                    };
                    self.spustit(ctx, h, move |k, v| operace::koren_vytvorit(k, v, &kam));
                    self.pole.heslo_koren.clear();
                    self.pole.heslo_zalozni.clear();
                }
            });
            ui.collapsing(t("Nový klíč vydavatele", "New publisher key"), |ui| {
                pole(ui, t("Složka", "Folder"), &mut self.pole.kam_klic);
                pole(
                    ui,
                    t("Název souborů", "File name base"),
                    &mut self.pole.nazev_klice,
                );
                heslo(
                    ui,
                    t("Heslo klíče", "Key password"),
                    &mut self.pole.heslo_klic,
                );
                if ui.button(t("Vytvořit", "Create")).clicked() {
                    let (kam, nazev) = (
                        PathBuf::from(&self.pole.kam_klic),
                        self.pole.nazev_klice.clone(),
                    );
                    let h = ZdrojHesla::Dane(self.pole.heslo_klic.to_string());
                    self.spustit(ctx, h, move |k, v| {
                        operace::klic_vytvorit(k, v, &kam, &nazev)
                    });
                    self.pole.heslo_klic.clear();
                }
            });
            ui.collapsing(t("Vydat certifikát", "Issue certificate"), |ui| {
                pole(
                    ui,
                    t(
                        "Soubor kořenového klíče (.lfkoren)",
                        "Root key file (.lfkoren)",
                    ),
                    &mut self.pole.koren_soubor,
                );
                heslo(
                    ui,
                    t("Heslo kořenového klíče", "Root key password"),
                    &mut self.pole.heslo_certifikat,
                );
                pole(
                    ui,
                    t(
                        "Veřejný klíč žadatele (.pub)",
                        "Applicant's public key (.pub)",
                    ),
                    &mut self.pole.verejny_soubor,
                );
                role_vyber(ui, &mut self.role, cs);
                pole(ui, t("Jméno", "Name"), &mut self.pole.jmeno);
                pole(ui, t("Škola", "School"), &mut self.pole.skola);
                pole(
                    ui,
                    t("E-mail (jen se souhlasem)", "E-mail (only with consent)"),
                    &mut self.pole.email,
                );
                pole(
                    ui,
                    t(
                        "Od (RRRR-MM-DD, prázdné = dnes)",
                        "From (YYYY-MM-DD, empty = today)",
                    ),
                    &mut self.pole.od,
                );
                pole(
                    ui,
                    t("Do (prázdné = 3 roky)", "To (empty = 3 years)"),
                    &mut self.pole.do_,
                );
                if ui.button(t("Vydat", "Issue")).clicked() {
                    let p = &self.pole;
                    let (koren, klic, role, jmeno) = (
                        PathBuf::from(&p.koren_soubor),
                        PathBuf::from(&p.verejny_soubor),
                        self.role,
                        p.jmeno.clone(),
                    );
                    let (skola, email, od, do_) = (
                        neprazdne(&p.skola),
                        neprazdne(&p.email),
                        neprazdne(&p.od),
                        neprazdne(&p.do_),
                    );
                    let h = ZdrojHesla::Dane(p.heslo_certifikat.to_string());
                    self.spustit(ctx, h, move |k, v| {
                        operace::certifikovat(
                            k, v, &koren, &klic, role, jmeno, skola, email, od, do_,
                        )
                    });
                    self.pole.heslo_certifikat.clear();
                }
            });
            ui.collapsing(t("Podepsat soubor", "Sign a file"), |ui| {
                pole(ui, t("Soubor", "File"), &mut self.pole.podepsat_soubor);
                pole(
                    ui,
                    t("Klíč (.lfklic)", "Key (.lfklic)"),
                    &mut self.pole.klic_soubor,
                );
                heslo(
                    ui,
                    t("Heslo klíče", "Key password"),
                    &mut self.pole.heslo_podpis,
                );
                if ui.button(t("Podepsat", "Sign")).clicked() {
                    let (soubor, klic) = (
                        PathBuf::from(&self.pole.podepsat_soubor),
                        PathBuf::from(&self.pole.klic_soubor),
                    );
                    let h = ZdrojHesla::Dane(self.pole.heslo_podpis.to_string());
                    self.spustit(ctx, h, move |k, v| operace::podepsat(k, v, &soubor, &klic));
                    self.pole.heslo_podpis.clear();
                }
            });
            ui.collapsing(t("Ověřit podpis", "Verify a signature"), |ui| {
                pole(
                    ui,
                    t(
                        "Soubor (podpis je vedle něj, .minisig)",
                        "File (signature beside it, .minisig)",
                    ),
                    &mut self.pole.overit_soubor,
                );
                pole(
                    ui,
                    t(
                        "Certifikát (.lfcert, prázdné = přímo kořenem)",
                        "Certificate (.lfcert, empty = directly by a root)",
                    ),
                    &mut self.pole.certifikat_soubor,
                );
                if ui.button(t("Ověřit", "Verify")).clicked() {
                    let soubor = PathBuf::from(&self.pole.overit_soubor);
                    let cert = neprazdne(&self.pole.certifikat_soubor).map(PathBuf::from);
                    self.spustit(ctx, ZdrojHesla::Dotaz, move |k, v| {
                        operace::overit(k, v, &soubor, None, cert, Vec::new())
                    });
                }
            });
        });
    }

    fn odvolani(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let cs = self.jazyk == Jazyk::Cs;
        let t = |a: &'static str, b: &'static str| if cs { a } else { b };
        let slozka = Slozka::v_repozitari(&PathBuf::from(&self.repo));
        let odvolane = slozka.koreny().and_then(|k| slozka.odvolane(&k));
        ui.label(RichText::new(t("Odvolané klíče", "Revoked keys")).strong());
        match &odvolane {
            Ok(o) if o.klice().is_empty() => {
                ui.label(t("Žádný klíč není odvolaný.", "No key is revoked."));
            }
            Ok(o) => {
                egui::Grid::new("odvolane").striped(true).show(ui, |ui| {
                    for h in [
                        t("ID", "ID"),
                        t("Odvoláno", "Revoked"),
                        t("Neplatný od", "Invalid from"),
                        t("Důvod", "Reason"),
                    ] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for o in o.klice() {
                        ui.label(&o.id);
                        ui.label(o.datum.to_string());
                        ui.label(o.neplatne_od().to_string());
                        ui.label(&o.duvod);
                        ui.end_row();
                    }
                });
            }
            Err(e) => {
                ui.label(RichText::new(e.text(self.jazyk)).color(colors::error()));
            }
        }
        ui.separator();
        ui.add_enabled_ui(self.bezi.is_none(), |ui| {
            ui.label(RichText::new(t("Odvolat klíč", "Revoke a key")).strong());
            pole(
                ui,
                t(
                    "Soubor kořenového klíče (.lfkoren)",
                    "Root key file (.lfkoren)",
                ),
                &mut self.pole.odvolat_koren,
            );
            heslo(
                ui,
                t("Heslo kořenového klíče", "Root key password"),
                &mut self.pole.heslo_odvolat,
            );
            pole(
                ui,
                t("ID odvolávaného klíče", "ID of the key to revoke"),
                &mut self.pole.odvolat_id,
            );
            pole(
                ui,
                t("Důvod (zveřejní se)", "Reason (it is published)"),
                &mut self.pole.odvolat_duvod,
            );
            pole(
                ui,
                t(
                    "Neplatný od (prázdné = od začátku)",
                    "Invalid from (empty = from the start)",
                ),
                &mut self.pole.odvolat_od,
            );
            if ui.button(t("Odvolat", "Revoke")).clicked() {
                let p = &self.pole;
                let (koren, id, duvod, od) = (
                    PathBuf::from(&p.odvolat_koren),
                    p.odvolat_id.clone(),
                    p.odvolat_duvod.clone(),
                    neprazdne(&p.odvolat_od),
                );
                let h = ZdrojHesla::Dane(p.heslo_odvolat.to_string());
                self.spustit(ctx, h, move |k, v| {
                    operace::odvolat(k, v, &koren, &id, &duvod, od)
                });
                self.pole.heslo_odvolat.clear();
            }
        });
    }

    fn github_plocha(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let cs = self.jazyk == Jazyk::Cs;
        let t = |a: &'static str, b: &'static str| if cs { a } else { b };
        pole(
            ui,
            t("Repozitář (vlastník/název)", "Repository (owner/name)"),
            &mut self.github.repo,
        );
        let mut trezor = self.github.trezor.display().to_string();
        pole(
            ui,
            t("Soubor trezoru tokenů", "Token vault file"),
            &mut trezor,
        );
        self.github.trezor = PathBuf::from(trezor);
        heslo(
            ui,
            t("Heslo trezoru", "Vault password"),
            &mut self.pole.heslo_trezor,
        );
        ui.separator();
        ui.add_enabled_ui(self.bezi.is_none(), |ui| {
            ui.label(
                RichText::new(t("Token GitHubu do trezoru", "GitHub token into the vault"))
                    .strong(),
            );
            heslo(ui, "Token", &mut self.pole.token);
            if ui.button(t("Uložit token", "Store token")).clicked() {
                let h = ZdrojHesla::Zadana {
                    prvni: self.pole.heslo_trezor.clone(),
                    druhe: self.pole.token.clone(),
                };
                self.spustit(ctx, h, |k, v| operace::trezor_ulozit_token(k, v, "github"));
                self.pole.token.clear();
            }
            ui.separator();
            ui.horizontal(|ui| {
                let trezor_heslo = self.pole.heslo_trezor.clone();
                let h = || ZdrojHesla::Zadana {
                    prvni: trezor_heslo.clone(),
                    druhe: Zeroizing::default(),
                };
                if ui
                    .button(t(
                        "Zkontrolovat kořen proti GitHubu",
                        "Check the root against GitHub",
                    ))
                    .clicked()
                {
                    self.spustit(ctx, h(), operace::github_kontrola);
                }
                if ui
                    .button(t("Nahrát klice/ na GitHub", "Upload klice/ to GitHub"))
                    .clicked()
                {
                    self.spustit(ctx, h(), operace::github_nahrat);
                }
                if ui
                    .button(t(
                        "Zkontrolovat deník proti GitHubu",
                        "Check the journal against GitHub",
                    ))
                    .clicked()
                {
                    self.spustit(ctx, h(), operace::denik_overit_github);
                }
            });
        });
    }

    fn denik(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let cs = self.jazyk == Jazyk::Cs;
        let t = |a: &'static str, b: &'static str| if cs { a } else { b };
        ui.horizontal(|ui| {
            if ui
                .button(t("Zkontrolovat deník", "Check the journal"))
                .clicked()
            {
                self.spustit(ctx, ZdrojHesla::Dotaz, operace::denik_overit);
            }
            if ui.button(t("Obnovit", "Refresh")).clicked() {
                self.obnovit_denik();
            }
        });
        ui.separator();
        egui::ScrollArea::both().show(ui, |ui| {
            egui::Grid::new("denik").striped(true).show(ui, |ui| {
                for h in [
                    t("Čas", "Time"),
                    t("Událost", "Event"),
                    t("Výsledek", "Outcome"),
                    t("Klíč", "Key"),
                    t("Popis", "Description"),
                ] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for z in &self.zaznamy {
                    ui.label(&z.cas);
                    ui.label(&z.typ);
                    ui.label(&z.vysledek);
                    ui.label(z.agent.as_deref().unwrap_or("-"));
                    ui.label(&z.detail);
                    ui.end_row();
                }
            });
        });
    }
}

/// Prázdný text jako `None`.
///
/// [en] An empty text as `None`.
fn neprazdne(t: &str) -> Option<String> {
    let t = t.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// Řádek formuláře s textovým polem.
///
/// [en] A form row with a text field.
fn pole(ui: &mut egui::Ui, popis: &str, hodnota: &mut String) {
    ui.horizontal(|ui| {
        ui.label(popis);
        ui.text_edit_singleline(hodnota);
    });
}

/// Řádek formuláře s polem pro heslo (hvězdičky).
///
/// [en] A form row with a password field (masked).
fn heslo(ui: &mut egui::Ui, popis: &str, hodnota: &mut Zeroizing<String>) {
    ui.horizontal(|ui| {
        ui.label(popis);
        ui.add(egui::TextEdit::singleline(&mut **hodnota).password(true));
    });
}

/// Výběr role certifikátu.
///
/// [en] The choice of the certificate's role.
fn role_vyber(ui: &mut egui::Ui, role: &mut Role, cs: bool) {
    let nazev = |r: Role| match (r, cs) {
        (Role::Vydani, true) => "Vydání",
        (Role::Vydani, false) => "Release",
        (Role::KnihovnaObvodu, true) => "Knihovna obvodů",
        (Role::KnihovnaObvodu, false) => "Circuit library",
        (Role::Ucitel, true) => "Učitel",
        (Role::Ucitel, false) => "Teacher",
    };
    ui.horizontal(|ui| {
        ui.label("Role");
        egui::ComboBox::from_id_salt("role")
            .selected_text(nazev(*role))
            .show_ui(ui, |ui| {
                for r in [Role::Vydani, Role::KnihovnaObvodu, Role::Ucitel] {
                    ui.selectable_value(role, r, nazev(r));
                }
            });
    });
}

impl eframe::App for App {
    /// Jeden snímek: motiv, lišty a aktuální plocha.
    ///
    /// [en] One frame: the theme, bars and the current workspace.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        theme::sync(ui.ctx(), self.motiv);
        let ctx = ui.ctx().clone();
        self.prevzit_vysledek();
        self.horni_lista(ui);
        self.stavovy_radek(ui);
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                self.spolecne(ui);
                ui.separator();
                match self.plocha {
                    Plocha::KorenVydani => self.koren_a_vydani(ui, &ctx),
                    Plocha::Odvolani => self.odvolani(ui, &ctx),
                    Plocha::Denik => self.denik(ui, &ctx),
                    Plocha::Github => self.github_plocha(ui, &ctx),
                }
            });
        });
    }
}

/// Otevře okno programu.
///
/// [en] Opens the program's window.
pub fn spustit() -> eframe::Result {
    let moznosti = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("LogicFlow Klíče")
            .with_app_id("logicflow-klice")
            .with_inner_size([1000.0, 720.0])
            .with_min_inner_size([700.0, 480.0]),
        ..Default::default()
    };
    eframe::run_native(
        "LogicFlow Klíče",
        moznosti,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
