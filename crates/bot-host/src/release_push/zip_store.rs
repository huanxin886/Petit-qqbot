//! 最小 ZIP 写入器（单条目、ZIP_STORED 不压缩），用于 `.apk` 被 QQ 拒收时的降级重传。
//!
//! 为什么自己写：只需要「把一个文件原样装进 zip」，引入完整 zip crate 不划算。
//! 为什么先算 CRC 再写：STORED + data descriptor（flag bit 3）组合在 Java `ZipInputStream`
//! 等安卓常见解压实现里不被支持，所以先完整读一遍算 CRC32，再写带真实 CRC 的本地头。
//! 文件上限 200 MiB，远小于 4 GiB，无需 ZIP64。
//! 格式出处：PKWARE APPNOTE.TXT 4.3.7（local header）/ 4.3.12（central directory）/ 4.3.16（EOCD）。

use std::path::Path;

use chrono::{Datelike, Timelike, Utc};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};

const COPY_CHUNK_BYTES: usize = 1024 * 1024;
const LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;
/// version needed to extract = 1.0（STORED 即可）。
const VERSION_NEEDED: u16 = 10;
/// general purpose bit 11：文件名为 UTF-8。
const FLAG_UTF8: u16 = 0x0800;

/// 固定开销：local header(30) + central header(46) + EOCD(22)，另加两份文件名。
#[must_use]
pub(crate) fn stored_zip_size(content_len: u64, entry_name: &str) -> u64 {
    content_len + 30 + 46 + 22 + 2 * entry_name.len() as u64
}

/// 把 `src` 原样（不压缩）打包为只含一个条目 `entry_name` 的 `dest` ZIP。
pub(crate) async fn write_stored_zip(
    src: &Path,
    entry_name: &str,
    dest: &Path,
) -> std::io::Result<()> {
    let name = entry_name.as_bytes();
    let name_len = u16::try_from(name.len()).map_err(|_| invalid("zip entry name too long"))?;
    let (crc, size) = crc32_file(src).await?;
    let size32 =
        u32::try_from(size).map_err(|_| invalid("file too large for non-ZIP64 archive"))?;
    let flags = if entry_name.is_ascii() { 0 } else { FLAG_UTF8 };
    let (dos_time, dos_date) = dos_datetime_now();

    let mut out = BufWriter::new(tokio::fs::File::create(dest).await?);
    let mut local = Vec::with_capacity(30 + name.len());
    put_u32(&mut local, LOCAL_HEADER_SIG);
    put_u16(&mut local, VERSION_NEEDED);
    put_u16(&mut local, flags);
    put_u16(&mut local, 0); // method = STORED
    put_u16(&mut local, dos_time);
    put_u16(&mut local, dos_date);
    put_u32(&mut local, crc);
    put_u32(&mut local, size32); // compressed size
    put_u32(&mut local, size32); // uncompressed size
    put_u16(&mut local, name_len);
    put_u16(&mut local, 0); // extra len
    local.extend_from_slice(name);
    out.write_all(&local).await?;

    let mut input = tokio::fs::File::open(src).await?;
    let mut buf = vec![0u8; COPY_CHUNK_BYTES];
    let mut copied = 0u64;
    loop {
        let n = input.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).await?;
        copied += n as u64;
    }
    if copied != size {
        return Err(invalid("source file changed while zipping"));
    }

    let cd_offset = u32::try_from(local.len() as u64 + size)
        .map_err(|_| invalid("archive too large for non-ZIP64"))?;
    let mut central = Vec::with_capacity(46 + name.len());
    put_u32(&mut central, CENTRAL_HEADER_SIG);
    put_u16(&mut central, 20); // version made by: MS-DOS, 2.0
    put_u16(&mut central, VERSION_NEEDED);
    put_u16(&mut central, flags);
    put_u16(&mut central, 0);
    put_u16(&mut central, dos_time);
    put_u16(&mut central, dos_date);
    put_u32(&mut central, crc);
    put_u32(&mut central, size32);
    put_u32(&mut central, size32);
    put_u16(&mut central, name_len);
    put_u16(&mut central, 0); // extra len
    put_u16(&mut central, 0); // comment len
    put_u16(&mut central, 0); // disk number start
    put_u16(&mut central, 0); // internal attrs
    put_u32(&mut central, 0); // external attrs
    put_u32(&mut central, 0); // local header offset
    central.extend_from_slice(name);
    out.write_all(&central).await?;

    let cd_size =
        u32::try_from(central.len()).map_err(|_| invalid("central directory too large"))?;
    let mut eocd = Vec::with_capacity(22);
    put_u32(&mut eocd, EOCD_SIG);
    put_u16(&mut eocd, 0); // this disk
    put_u16(&mut eocd, 0); // disk with central directory
    put_u16(&mut eocd, 1); // entries on this disk
    put_u16(&mut eocd, 1); // total entries
    put_u32(&mut eocd, cd_size);
    put_u32(&mut eocd, cd_offset);
    put_u16(&mut eocd, 0); // comment len
    out.write_all(&eocd).await?;
    out.flush().await?;
    out.into_inner().sync_all().await
}

/// IEEE 802.3 CRC-32（反射多项式 0xEDB88320），与 zip/gzip/png 相同。
pub(crate) struct Crc32(u32);

const CRC_TABLE: [u32; 256] = build_crc_table();

const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

impl Crc32 {
    pub(crate) const fn new() -> Self {
        Self(0xFFFF_FFFF)
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let mut c = self.0;
        for &b in bytes {
            c = CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
        }
        self.0 = c;
    }

    pub(crate) const fn finish(&self) -> u32 {
        self.0 ^ 0xFFFF_FFFF
    }
}

async fn crc32_file(path: &Path) -> std::io::Result<(u32, u64)> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut crc = Crc32::new();
    let mut buf = vec![0u8; COPY_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        crc.update(&buf[..n]);
        total += n as u64;
    }
    Ok((crc.finish(), total))
}

/// MS-DOS 日期时间（本地时区语义不重要，这里用 UTC，秒精度 2s）。
fn dos_datetime_now() -> (u16, u16) {
    let now = Utc::now();
    let year = u16::try_from(now.year().clamp(1980, 2107) - 1980).unwrap_or(0);
    let time = (u16::try_from(now.hour()).unwrap_or(0) << 11)
        | (u16::try_from(now.minute()).unwrap_or(0) << 5)
        | (u16::try_from(now.second() / 2).unwrap_or(0));
    let date = (year << 9)
        | (u16::try_from(now.month()).unwrap_or(1) << 5)
        | u16::try_from(now.day()).unwrap_or(1);
    (time, date)
}

fn put_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd_u16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([b[off], b[off + 1]])
    }
    fn rd_u32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    #[test]
    fn crc32_check_value() {
        let mut c = Crc32::new();
        c.update(b"123456789");
        assert_eq!(c.finish(), 0xCBF4_3926);
        assert_eq!(Crc32::new().finish(), 0);
    }

    #[tokio::test]
    async fn stored_zip_round_trips() {
        let dir = std::env::temp_dir().join(format!("rp_zip_{}", uuid::Uuid::new_v4().simple()));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let src = dir.join("a.apk");
        let content: Vec<u8> = (0..300_000u32).map(|i| (i % 241) as u8).collect();
        tokio::fs::write(&src, &content).await.unwrap();
        let dest = dir.join("a.apk.zip");
        write_stored_zip(&src, "ExampleApp-0.3.2-arm64-v8a.apk", &dest)
            .await
            .unwrap();
        let zip = tokio::fs::read(&dest).await.unwrap();
        let name = b"ExampleApp-0.3.2-arm64-v8a.apk";
        assert_eq!(
            zip.len() as u64,
            stored_zip_size(content.len() as u64, "ExampleApp-0.3.2-arm64-v8a.apk")
        );

        // 本地头
        assert_eq!(rd_u32(&zip, 0), LOCAL_HEADER_SIG);
        assert_eq!(rd_u16(&zip, 8), 0, "method must be STORED");
        let crc = rd_u32(&zip, 14);
        let mut expect = Crc32::new();
        expect.update(&content);
        assert_eq!(crc, expect.finish());
        assert_eq!(rd_u32(&zip, 18) as usize, content.len());
        assert_eq!(rd_u32(&zip, 22) as usize, content.len());
        let nlen = rd_u16(&zip, 26) as usize;
        assert_eq!(&zip[30..30 + nlen], name);
        let data_start = 30 + nlen;
        assert_eq!(&zip[data_start..data_start + content.len()], &content[..]);

        // EOCD → 中央目录
        let eocd = zip.len() - 22;
        assert_eq!(rd_u32(&zip, eocd), EOCD_SIG);
        assert_eq!(rd_u16(&zip, eocd + 10), 1);
        let cd_off = rd_u32(&zip, eocd + 16) as usize;
        assert_eq!(cd_off, data_start + content.len());
        assert_eq!(rd_u32(&zip, cd_off), CENTRAL_HEADER_SIG);
        assert_eq!(rd_u32(&zip, cd_off + 16), crc);
        assert_eq!(rd_u32(&zip, cd_off + 42), 0, "local header offset");
        assert_eq!(&zip[cd_off + 46..cd_off + 46 + nlen], name);

        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
