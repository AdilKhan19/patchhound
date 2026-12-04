use goblin::Object;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::process;

#[derive(Serialize)]
struct BinaryFingerprint {
    file: String,
    format: String,
    architecture: String,
    entry_point: String,
    text_section_size: usize,
    text_sha256: String,
    exported_symbols: Vec<String>,
    block_signatures: Vec<String>,
}

fn compute_block_signatures(code: &[u8], window_size: usize) -> Vec<String> {
    if code.len() < window_size {
        return vec![];
    }
    code.chunks(window_size)
        .map(|chunk| {
            let mut hasher = Sha256::new();
            hasher.update(chunk);
            hex::encode(&hasher.finalize()[..8])
        })
        .collect()
}

fn analyze_binary(path: &str) -> Result<BinaryFingerprint, Box<dyn std::error::Error>> {
    let buffer = fs::read(path)?;
    match Object::parse(&buffer)? {
        Object::PE(pe) => {
            let mut text_bytes: &[u8] = &[];
            for section in &pe.sections {
                if let Ok(name) = section.name() {
                    if name == ".text" {
                        let start = section.pointer_to_raw_data as usize;
                        let size = section.size_of_raw_data as usize;
                        if start + size <= buffer.len() {
                            text_bytes = &buffer[start..start + size];
                        }
                    }
                }
            }

            let mut hasher = Sha256::new();
            hasher.update(text_bytes);
            let text_hash = hex::encode(hasher.finalize());

            let exports: Vec<String> = pe
                .exports
                .iter()
                .filter_map(|e| e.name.map(|s| s.to_string()))
                .collect();

            Ok(BinaryFingerprint {
                file: path.to_string(),
                format: "PE (Windows)".to_string(),
                architecture: if pe.is_64 { "x86_64" } else { "x86" }.to_string(),
                entry_point: format!("0x{:x}", pe.entry),
                text_section_size: text_bytes.len(),
                text_sha256: text_hash,
                exported_symbols: exports,
                block_signatures: compute_block_signatures(text_bytes, 64),
            })
        }
        Object::Elf(elf) => {
            let mut text_bytes: &[u8] = &[];
            for sh in &elf.section_headers {
                if let Some(name) = elf.shdr_strtab.get_at(sh.sh_name) {
                    if name == ".text" {
                        let start = sh.sh_offset as usize;
                        let size = sh.sh_size as usize;
                        if start + size <= buffer.len() {
                            text_bytes = &buffer[start..start + size];
                        }
                    }
                }
            }

            let mut hasher = Sha256::new();
            hasher.update(text_bytes);
            let text_hash = hex::encode(hasher.finalize());

            let syms: Vec<String> = elf
                .syms
                .iter()
                .filter_map(|s| elf.strtab.get_at(s.st_name).map(|n| n.to_string()))
                .filter(|n| !n.is_empty())
                .collect();

            Ok(BinaryFingerprint {
                file: path.to_string(),
                format: "ELF (Unix/Linux)".to_string(),
                architecture: if elf.is_64 { "x86_64" } else { "x86" }.to_string(),
                entry_point: format!("0x{:x}", elf.entry),
                text_section_size: text_bytes.len(),
                text_sha256: text_hash,
                exported_symbols: syms,
                block_signatures: compute_block_signatures(text_bytes, 64),
            })
        }
        _ => Err("Unsupported binary format (currently supports PE and ELF)".into()),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: patchhound-core <path_to_binary>");
        process::exit(1);
    }

    match analyze_binary(&args[1]) {
        Ok(fp) => {
            println!("{}", serde_json::to_string_pretty(&fp).unwrap());
        }
        Err(e) => {
            eprintln!("Error analyzing binary: {}", e);
            process::exit(1);
        }
    }
}
