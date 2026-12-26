//! Bounded anonymous pipes created by the local parent. Never write messages to the terminal.
use anyhow::{ensure, Result};
use serde_json::Value;
use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt;
fn pipe(n:u32) -> Result<std::path::PathBuf> {
    let path=format!("/proc/self/fd/{n}");
    ensure!(std::fs::metadata(&path)?.file_type().is_fifo());
    let target=std::fs::read_link(path)?;
    ensure!(target.to_string_lossy().starts_with("pipe:["));
    Ok(target)
}
fn run(limit:usize, f:fn(&[u8])->Result<Value>) -> Result<()> {
    ensure!(std::env::args_os().count()==1 && pipe(0)?!=pipe(1)?);
    let mut input=Vec::new();
    std::io::stdin().lock().take(1+limit as u64).read_to_end(&mut input)?;
    ensure!(!input.is_empty() && input.len()<=limit);
    let result=serde_json::to_vec(&f(&input)?)?;
    std::io::stdout().lock().write_all(&result)?;
    Ok(())
}
pub fn serve(limit:usize, f:fn(&[u8])->Result<Value>) {
    std::panic::set_hook(Box::new(|_|{}));
    if run(limit,f).is_err() { std::process::exit(2); }
}
