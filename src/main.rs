//! Spustitelný program `logicflow-klice`: příkazová řádka (grafické rozhraní přibude později).
//!
//! [en] The `logicflow-klice` executable: the command line (the graphical interface comes
//! later).

fn main() -> std::process::ExitCode {
    // Bez argumentů se otevře okno, s argumenty běží příkazová řádka.
    // [en] Without arguments the window opens, with arguments the command line runs.
    if std::env::args_os().len() <= 1 {
        return match logicflow_klice::gui::spustit() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    logicflow_klice::cli::spustit(std::env::args_os())
}
