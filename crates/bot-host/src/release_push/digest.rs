//! 发版文件的增量哈希：一次流式读取同时得到 QQ 分片上传所需的 MD5 / SHA1 / `md5_10m`
//! 与校验 GitHub `.sha256` 所需的 SHA-256，避免对上百 MB 的 APK 反复读盘。

use std::path::Path;

use md5::{Digest as _, Md5};
use qq_official_types::MD5_10M_PREFIX_BYTES;
use sha1::Sha1;
use sha2::Sha256;
use tokio::io::AsyncReadExt;

/// 读文件计算哈希时的缓冲大小。
const READ_CHUNK_BYTES: usize = 1024 * 1024;

/// 文件全量摘要（全部为小写 hex）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileDigests {
    pub size: u64,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub md5_10m: String,
}

/// 增量摘要器：边下载边喂数据。
pub(crate) struct DigestState {
    md5: Md5,
    sha1: Sha1,
    sha256: Sha256,
    md5_10m: Md5,
    size: u64,
}

impl DigestState {
    pub(crate) fn new() -> Self {
        Self {
            md5: Md5::new(),
            sha1: Sha1::new(),
            sha256: Sha256::new(),
            md5_10m: Md5::new(),
            size: 0,
        }
    }

    pub(crate) fn update(&mut self, chunk: &[u8]) {
        self.md5.update(chunk);
        self.sha1.update(chunk);
        self.sha256.update(chunk);
        // 只把落在前 10002432 字节内的部分喂给 md5_10m；文件更小时它自然等于全文件 MD5。
        if self.size < MD5_10M_PREFIX_BYTES {
            let remaining = MD5_10M_PREFIX_BYTES - self.size;
            let take = usize::try_from(remaining).map_or(chunk.len(), |r| r.min(chunk.len()));
            self.md5_10m.update(&chunk[..take]);
        }
        self.size += chunk.len() as u64;
    }

    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    pub(crate) fn finish(self) -> FileDigests {
        FileDigests {
            size: self.size,
            md5: hex::encode(self.md5.finalize()),
            sha1: hex::encode(self.sha1.finalize()),
            sha256: hex::encode(self.sha256.finalize()),
            md5_10m: hex::encode(self.md5_10m.finalize()),
        }
    }
}

/// 流式读取本地文件计算全部摘要（ZIP 降级后重算用）。
pub(crate) async fn digest_file(path: &Path) -> std::io::Result<FileDigests> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut state = DigestState::new();
    let mut buf = vec![0u8; READ_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        state.update(&buf[..n]);
    }
    Ok(state.finish())
}

/// 单个分片的 MD5（`upload_part_finish` 需要）。
pub(crate) fn md5_hex(bytes: &[u8]) -> String {
    hex::encode(Md5::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest_of(data: &[u8], chunk: usize) -> FileDigests {
        let mut st = DigestState::new();
        for c in data.chunks(chunk.max(1)) {
            st.update(c);
        }
        st.finish()
    }

    #[test]
    fn known_vectors_for_abc() {
        let d = digest_of(b"abc", 1);
        assert_eq!(d.md5, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(d.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            d.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(d.md5_10m, d.md5);
    }

    #[test]
    fn md5_10m_boundaries() {
        let limit = usize::try_from(MD5_10M_PREFIX_BYTES).unwrap();
        // 小于、等于上限：md5_10m == 全文件 MD5。
        for len in [limit - 1, limit] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let d = digest_of(&data, 777_777);
            assert_eq!(d.md5_10m, d.md5, "len={len}");
            assert_eq!(d.size, len as u64);
        }
        // 大于上限：md5_10m 只覆盖前 10002432 字节，且与分块边界无关。
        let data: Vec<u8> = (0..limit + 4096).map(|i| (i % 253) as u8).collect();
        let d = digest_of(&data, 1_000_000);
        assert_ne!(d.md5_10m, d.md5);
        assert_eq!(d.md5_10m, md5_hex(&data[..limit]));
        assert_eq!(digest_of(&data, 4096).md5_10m, d.md5_10m);
    }
}
