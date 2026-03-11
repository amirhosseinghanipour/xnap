use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn compute_file_hash(path: &Path) -> anyhow::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

pub fn verify_file_hash(path: &Path, expected: &str) -> anyhow::Result<bool> {
    let actual = compute_file_hash(path)?;
    Ok(actual == expected)
}

pub struct HashChain {
    blocks: Vec<ChainBlock>,
}

struct ChainBlock {
    data_hash: String,
    chain_hash: String,
}

impl HashChain {
    pub fn new() -> Self {
        Self { blocks: Vec::new() }
    }

    pub fn add_block(&mut self, data: &[u8]) -> String {
        let data_hash = blake3::hash(data).to_hex().to_string();

        let prev_chain_hash = self
            .blocks
            .last()
            .map(|b| b.chain_hash.as_str())
            .unwrap_or("");

        let mut hasher = blake3::Hasher::new();
        hasher.update(prev_chain_hash.as_bytes());
        hasher.update(data_hash.as_bytes());
        let chain_hash = hasher.finalize().to_hex().to_string();

        self.blocks.push(ChainBlock {
            data_hash,
            chain_hash: chain_hash.clone(),
        });

        chain_hash
    }

    pub fn verify_chain(&self) -> bool {
        let mut prev_chain_hash = String::new();
        for block in &self.blocks {
            let mut hasher = blake3::Hasher::new();
            hasher.update(prev_chain_hash.as_bytes());
            hasher.update(block.data_hash.as_bytes());
            let expected = hasher.finalize().to_hex().to_string();
            if expected != block.chain_hash {
                return false;
            }
            prev_chain_hash.clone_from(&block.chain_hash);
        }
        true
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub fn latest_hash(&self) -> Option<&str> {
        self.blocks.last().map(|b| b.chain_hash.as_str())
    }
}

impl Default for HashChain {
    fn default() -> Self {
        Self::new()
    }
}
