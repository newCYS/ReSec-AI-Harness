fn main() {
    // Allocator tuning before any thread spawns: the session-load and
    // attach-snapshot phases are large transient bursts, and glibc's
    // per-thread arenas otherwise keep each burst's high-water pages
    // resident for the process lifetime.
    resec_types::memory_release::cap_thread_arenas();
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Run the CLI runtime on a dedicated 16 MiB stack OS thread so Windows
    // builds never hit the default executable main-thread stack ceiling on
    // deep async/UI call trees.
    let code = if let Ok(handle) = std::thread::Builder::new()
        .name("resec-main".to_string())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || resec_cli::main_with_runtime(&args, &resec_cli::PrintRuntime))
    {
        if let Ok(code) = handle.join() {
            code
        } else {
            resec_types::platform::console_restore();
            eprintln!("Error: ReSec AI main thread panicked");
            1
        }
    } else {
        let args: Vec<String> = std::env::args().skip(1).collect();
        resec_cli::main_with_runtime(&args, &resec_cli::PrintRuntime)
    };
    // Restore the Windows VT bit before process exit.
    resec_types::platform::console_restore();
    std::process::exit(code);
}
