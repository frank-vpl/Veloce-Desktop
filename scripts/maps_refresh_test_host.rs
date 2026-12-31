//! Standalone host for testing the production page without Tauri or a VPN.
#[path = "../src-tauri/src/maps_refresh.rs"]
mod maps_refresh;

fn main() -> std::io::Result<()> {
    use std::io::Write;
    let page = maps_refresh::Page::start()?;
    assert!(page.alive());
    println!("{}", page.url("en"));
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(())
}
