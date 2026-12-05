//! Spustitelný program `logicflow-klice`: příkazová řádka (grafické rozhraní přibude později).
//!
//! [en] The `logicflow-klice` executable: the command line (the graphical interface comes
//! later).

fn main() -> std::process::ExitCode {
    logicflow_klice::cli::spustit(std::env::args_os())
}
