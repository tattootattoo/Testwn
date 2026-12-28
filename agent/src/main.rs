//! Usage: wm-agent <rules.txt>  (run elevated)
#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os().nth(1).ok_or("usage: wm-agent <rules.txt>")?;
    let text = std::fs::read_to_string(path)?;
    let mut driver = win::Device::open()?;
    let n = wm_agent::apply(&text, &mut driver).map_err(|e| format!("{e:?}"))?;
    println!("applied {n} rules");
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("wm-agent runs on Windows only");
    std::process::exit(1);
}
