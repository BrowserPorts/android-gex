//! fs-verity's file digest (`fs/verity` at android17-6.18, and
//! Documentation/filesystems/fsverity.rst): the Merkle tree over a file's
//! blocks, its root hash, the descriptor that names the tree, and the
//! digest of that descriptor, which is what `FS_IOC_MEASURE_VERITY`
//! answers. SHA-256 only (`FS_VERITY_HASH_ALG_SHA256`); SHA-512 is refused.

use crate::errno::Errno;
use gex_key::sha256::Sha256;

pub const HASH_ALG_SHA256: u8 = 1;
pub const HASH_ALG_SHA512: u8 = 2;
/// SHA-256's digest, and the block its compression function takes (what
/// a salt is padded to).
const DIGEST: usize = 32;
const HASH_BLOCK: usize = 64;
/// `sizeof(struct fsverity_descriptor)` without its signature.
pub const DESCRIPTOR_SIZE: usize = 256;

/// The tree's parameters as `fsverity_init_merkle_tree_params` checks
/// them: SHA-256, a block of 1024 bytes up to the page (4096 here) that
/// holds at least two digests, a salt of up to 32 bytes.
pub fn check(hash_algorithm: u32, log_blocksize: u32, salt_len: usize) -> Result<(), Errno> {
    if hash_algorithm == HASH_ALG_SHA512 as u32 {
        crate::bpf::say_once("fs-verity with SHA-512 (only SHA-256 is here)");
        return Err(Errno::EINVAL);
    }
    if hash_algorithm != HASH_ALG_SHA256 as u32 {
        return Err(Errno::EINVAL);
    }
    if !(10..=12).contains(&log_blocksize) {
        return Err(Errno::EINVAL);
    }
    if salt_len > 32 {
        return Err(Errno::EMSGSIZE);
    }
    Ok(())
}

/// The salt as it is prepended to every hashed block: zero-padded to a
/// multiple of the compression function's input.
fn padded_salt(salt: &[u8]) -> Vec<u8> {
    let mut s = salt.to_vec();
    s.resize(salt.len().next_multiple_of(HASH_BLOCK), 0);
    s
}

fn hash_block(salt: &[u8], block: &[u8]) -> [u8; DIGEST] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(block);
    h.finish()
}

/// The Merkle tree's levels, bottom first (each level's blocks one after
/// another, its last block zero-padded), and its root hash: all zeroes for
/// an empty file, the one block's hash for a file of one block.
pub fn tree(data: &[u8], log_blocksize: u32, salt: &[u8]) -> (Vec<Vec<u8>>, [u8; DIGEST]) {
    let bs = 1usize << log_blocksize;
    let salt = padded_salt(salt);
    if data.is_empty() {
        return (Vec::new(), [0; DIGEST]);
    }
    let mut levels = Vec::new();
    let mut cur: Vec<u8> = data.to_vec();
    // While a level is more than one block, its blocks' hashes are the
    // next; the root is the hash of the one block left.
    while cur.len() > bs {
        let mut next = Vec::with_capacity(cur.len().div_ceil(bs) * DIGEST);
        for chunk in cur.chunks(bs) {
            let mut block = chunk.to_vec();
            block.resize(bs, 0);
            next.extend_from_slice(&hash_block(&salt, &block));
        }
        let mut stored = next.clone();
        stored.resize(next.len().next_multiple_of(bs), 0);
        levels.push(stored);
        cur = next;
    }
    cur.resize(bs, 0);
    (levels, hash_block(&salt, &cur))
}

/// `struct fsverity_descriptor` as it is hashed for the digest: its
/// signature size (the word at 4) zero.
pub fn descriptor(log_blocksize: u32, data_size: u64, root: &[u8; DIGEST], salt: &[u8]) -> [u8; DESCRIPTOR_SIZE] {
    let mut d = [0u8; DESCRIPTOR_SIZE];
    d[0] = 1;
    d[1] = HASH_ALG_SHA256;
    d[2] = log_blocksize as u8;
    d[3] = salt.len() as u8;
    d[8..16].copy_from_slice(&data_size.to_le_bytes());
    d[16..16 + DIGEST].copy_from_slice(root);
    d[80..80 + salt.len()].copy_from_slice(salt);
    d
}

/// The file digest: the descriptor's hash.
pub fn digest(desc: &[u8; DESCRIPTOR_SIZE]) -> [u8; DIGEST] {
    let mut h = Sha256::new();
    h.update(desc);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_of_an_empty_file_is_zeroes_and_of_one_block_its_hash() {
        assert_eq!(tree(&[], 12, &[]).1, [0; 32]);
        let one = vec![0x5a; 100];
        let mut block = one.clone();
        block.resize(4096, 0);
        let (levels, root) = tree(&one, 12, &[]);
        assert!(levels.is_empty());
        assert_eq!(root, hash_block(&[], &block));
    }

    /// Two blocks: one level of two hashes in a padded block, and the root
    /// that block's hash; a salt is padded to 64 and prepended to each.
    #[test]
    fn a_two_block_file_has_one_level() {
        let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let salt = [7u8; 5];
        let ps = padded_salt(&salt);
        assert_eq!(ps.len(), 64);
        let (levels, root) = tree(&data, 12, &salt);
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0].len(), 4096);
        let mut b1 = data[4096..].to_vec();
        b1.resize(4096, 0);
        assert_eq!(&levels[0][..32], &hash_block(&ps, &data[..4096]));
        assert_eq!(&levels[0][32..64], &hash_block(&ps, &b1));
        assert_eq!(root, hash_block(&ps, &levels[0]));
        let d = descriptor(12, data.len() as u64, &root, &salt);
        assert_eq!((d[0], d[1], d[2], d[3]), (1, 1, 12, 5));
        assert_eq!(&d[8..16], &5000u64.to_le_bytes());
        assert_eq!(digest(&d), {
            let mut h = Sha256::new();
            h.update(&d);
            h.finish()
        });
    }

    /// 129 blocks of 4096 need two levels: 129 hashes fill a block and a
    /// little, so the second level is one block of two hashes.
    #[test]
    fn a_larger_file_has_two_levels() {
        let data = vec![1u8; 129 * 4096];
        let (levels, _) = tree(&data, 12, &[]);
        assert_eq!(levels.len(), 2);
        assert_eq!(levels[0].len(), 2 * 4096);
        assert_eq!(levels[1].len(), 4096);
    }

    #[test]
    fn parameters_are_held_to_the_kernels_limits() {
        assert_eq!(check(1, 12, 0), Ok(()));
        assert_eq!(check(1, 9, 0), Err(Errno::EINVAL));
        assert_eq!(check(1, 13, 0), Err(Errno::EINVAL));
        assert_eq!(check(3, 12, 0), Err(Errno::EINVAL));
        assert_eq!(check(1, 12, 33), Err(Errno::EMSGSIZE));
    }
}
