use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

use sha1::{Digest, Sha1};

use crate::metainfo::MetaInfo;

const VERIFY_CHUNK: u32 = crate::wire::BLOCK_LEN;

struct Region {
    file: File,
    global_start: u64,
    length: u64,
}

pub struct Storage {
    regions: Vec<Region>,
    piece_length: u64,
    total_length: u64,
    piece_hashes: Arc<[[u8; 20]]>,
}

impl Storage {
    pub fn create(meta: &MetaInfo, root: &Path, preallocate: bool) -> io::Result<Self> {
        let mut regions = Vec::with_capacity(meta.files.len());
        let mut global = 0u64;
        for entry in &meta.files {
            let file = open_beneath(root, &entry.path)?;
            if preallocate && entry.length > 0 {
                claim_blocks(&file, entry.length, &entry.path)?;
            }
            regions.push(Region {
                file,
                global_start: global,
                length: entry.length,
            });
            global += entry.length;
        }
        Ok(Storage {
            regions,
            piece_length: u64::from(meta.piece_length),
            total_length: meta.total_length,
            piece_hashes: Arc::clone(&meta.pieces),
        })
    }

    #[must_use]
    pub fn num_pieces(&self) -> u32 {
        u32::try_from(self.piece_hashes.len()).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn piece_len(&self, index: u32) -> u32 {
        let start = u64::from(index) * self.piece_length;
        if start >= self.total_length {
            return 0;
        }
        let remaining = self.total_length - start;
        u32::try_from(remaining.min(self.piece_length)).unwrap_or(u32::MAX)
    }

    pub fn write_block(&self, index: u32, begin: u32, data: &[u8]) -> io::Result<()> {
        let start = u64::from(index) * self.piece_length + u64::from(begin);
        self.for_each_segment(start, data.len(), |file, file_off, seg| {
            let lo = usize::try_from(seg.start).unwrap_or(usize::MAX);
            let hi = usize::try_from(seg.end).unwrap_or(usize::MAX);
            file.write_all_at(&data[lo..hi], file_off)
        })
    }

    pub fn read_block(&self, index: u32, begin: u32, len: u32) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.read_block_into(index, begin, len, &mut out)?;
        Ok(out)
    }

    pub fn read_block_into(
        &self,
        index: u32,
        begin: u32,
        len: u32,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let start = u64::from(index) * self.piece_length + u64::from(begin);
        self.check_range(start, u64::from(len))?;
        out.clear();
        out.resize(len as usize, 0);
        self.for_each_segment(start, out.len(), |file, file_off, seg| {
            let lo = usize::try_from(seg.start).unwrap_or(usize::MAX);
            let hi = usize::try_from(seg.end).unwrap_or(usize::MAX);
            file.read_exact_at(&mut out[lo..hi], file_off)
        })
    }

    pub fn verify_piece(&self, index: u32) -> io::Result<bool> {
        let mut scratch = Vec::new();
        self.verify_piece_into(index, &mut scratch)
    }

    pub fn verify_piece_into(&self, index: u32, scratch: &mut Vec<u8>) -> io::Result<bool> {
        let len = self.piece_len(index);
        if len == 0 {
            return Ok(false);
        }
        let Some(expected) = self.piece_hashes.get(index as usize) else {
            return Ok(false);
        };
        let mut hasher = Sha1::new();
        let mut done = 0u32;
        while done < len {
            let chunk = (len - done).min(VERIFY_CHUNK);
            match self.read_block_into(index, done, chunk, scratch) {
                Ok(()) => hasher.update(&scratch[..chunk as usize]),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                Err(e) => return Err(e),
            }
            done += chunk;
        }
        let got: [u8; 20] = hasher.finalize().into();
        Ok(*expected == got)
    }

    pub fn verify_all(&self) -> io::Result<crate::bitfield::Bitfield> {
        let mut have = crate::bitfield::Bitfield::empty(self.num_pieces());
        let mut scratch = Vec::new();
        for index in 0..self.num_pieces() {
            if self.verify_piece_into(index, &mut scratch)? {
                have.set(index);
            }
        }
        Ok(have)
    }

    pub fn sync_all(&self) -> io::Result<()> {
        for region in &self.regions {
            region.file.sync_all()?;
        }
        Ok(())
    }

    fn check_range(&self, global_start: u64, len: u64) -> io::Result<u64> {
        global_start
            .checked_add(len)
            .filter(|&e| e <= self.total_length)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "storage: range outside torrent",
                )
            })
    }

    fn for_each_segment(
        &self,
        global_start: u64,
        len: usize,
        mut op: impl FnMut(&File, u64, std::ops::Range<u64>) -> io::Result<()>,
    ) -> io::Result<()> {
        let len = len as u64;
        let end = self.check_range(global_start, len)?;
        if len == 0 {
            return Ok(());
        }
        for region in &self.regions {
            if region.length == 0 {
                continue;
            }
            let region_end = region.global_start + region.length;
            let lo = global_start.max(region.global_start);
            let hi = end.min(region_end);
            if lo >= hi {
                continue;
            }
            let file_off = lo - region.global_start;
            let buf_range = (lo - global_start)..(hi - global_start);
            op(&region.file, file_off, buf_range)?;
        }
        Ok(())
    }
}

fn walk_beneath<'a>(
    root: &Path,
    components: &'a [String],
    create: bool,
) -> io::Result<(rustix::fd::OwnedFd, &'a str)> {
    use rustix::fs::{CWD, Mode, OFlags, mkdirat, openat};

    let Some((last, parents)) = components.split_last() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a file entry with no path components",
        ));
    };
    for component in components {
        check_component(component)?;
    }

    if create {
        std::fs::create_dir_all(root)?;
    }
    let mut dir = openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;

    for component in parents {
        if create {
            match mkdirat(&dir, component.as_str(), Mode::from_bits_truncate(0o755)) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(refused(component, e)),
            }
        }
        dir = openat(
            &dir,
            component.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| refused(component, e))?;
    }
    Ok((dir, last.as_str()))
}

fn check_component(component: &str) -> io::Result<()> {
    let bad = component.is_empty()
        || component == "."
        || component == ".."
        || component.contains('/')
        || component.contains('\\')
        || component.contains('\0');
    if bad {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: unsafe path component", crate::text::scrub(component)),
        ));
    }
    Ok(())
}

fn refused(component: &str, e: rustix::io::Errno) -> io::Error {
    let why = match e {
        rustix::io::Errno::LOOP => "path component is a symbolic link",
        rustix::io::Errno::NOTDIR => "path component is not a directory",
        _ => return io::Error::from(e),
    };
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{}: {why}", crate::text::scrub(component)),
    )
}

fn open_beneath(root: &Path, components: &[String]) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};

    let (dir, last) = walk_beneath(root, components, true)?;
    let fd = openat(
        &dir,
        last,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o644),
    )
    .map_err(|e| refused(last, e))?;
    Ok(File::from(fd))
}

fn claim_blocks(file: &File, length: u64, components: &[String]) -> io::Result<()> {
    use rustix::fs::{FallocateFlags, fallocate};

    match fallocate(file, FallocateFlags::empty(), 0, length) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::OPNOTSUPP) => {
            eprintln!(
                "clove: {}: this filesystem cannot reserve space; the file is sparse and the \
                 download can still run out of disk",
                crate::text::scrub(&components.join("/"))
            );
            file.set_len(length)
        }
        Err(e) => Err(io::Error::from(e)),
    }
}

#[must_use]
pub fn files_cover(meta: &MetaInfo, root: &Path, held: &crate::bitfield::Bitfield) -> bool {
    let piece_length = u64::from(meta.piece_length);
    let mut start = 0u64;
    for entry in &meta.files {
        let end = start.saturating_add(entry.length);
        let needed = held_bytes_in(held, piece_length, start, end);
        if needed > 0 && length_beneath(root, &entry.path).is_none_or(|len| len < needed) {
            return false;
        }
        start = end;
    }
    true
}

fn held_bytes_in(held: &crate::bitfield::Bitfield, piece_length: u64, start: u64, end: u64) -> u64 {
    if end <= start || piece_length == 0 {
        return 0;
    }
    let first = start / piece_length;
    let last = (end - 1) / piece_length;
    (first..=last)
        .rev()
        .find(|&piece| u32::try_from(piece).is_ok_and(|index| held.has(index)))
        .map_or(0, |piece| {
            piece
                .saturating_add(1)
                .saturating_mul(piece_length)
                .min(end)
                - start
        })
}

fn length_beneath(root: &Path, components: &[String]) -> Option<u64> {
    use rustix::fs::{AtFlags, FileType, statat};

    let (dir, last) = walk_beneath(root, components, false).ok()?;
    let stat = statat(&dir, last, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return None;
    }
    u64::try_from(stat.st_size).ok()
}

pub fn remove_beneath(root: &Path, components: &[String]) -> io::Result<()> {
    use rustix::fs::{AtFlags, unlinkat};

    let (dir, last) = match walk_beneath(root, components, false) {
        Ok(pair) => pair,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match unlinkat(&dir, last, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(io::Error::from(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metainfo::{FileEntry, InfoHash, MetaInfo};
    use sha1::{Digest, Sha1};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("clove-storage-test-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            TempDir(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn piece_hash(data: &[u8]) -> [u8; 20] {
        Sha1::digest(data).into()
    }

    fn meta_for(files: Vec<FileEntry>, piece_length: u32, content: &[u8]) -> MetaInfo {
        let total: u64 = files.iter().map(|f| f.length).sum();
        assert_eq!(total, content.len() as u64);
        let pieces: Vec<[u8; 20]> = content
            .chunks(piece_length as usize)
            .map(piece_hash)
            .collect();
        MetaInfo {
            info_hash: InfoHash([0; 20]),
            name: "t".into(),
            piece_length,
            pieces: pieces.into(),
            files,
            total_length: total,
            private: true,
            trackers: vec![],
            skipped_trackers: 0,
            raw_info: Arc::from([].as_slice()),
        }
    }

    type CoverCase = (&'static [u32], Option<u64>, Option<u64>, bool);

    fn two_files_spanning_a_piece() -> MetaInfo {
        let content: Vec<u8> = (0..50u8).collect();
        meta_for(
            vec![
                FileEntry {
                    path: vec!["d".into(), "a.bin".into()],
                    length: 20,
                },
                FileEntry {
                    path: vec!["d".into(), "b.bin".into()],
                    length: 30,
                },
            ],
            16,
            &content,
        )
    }

    fn holding(pieces: &[u32]) -> crate::bitfield::Bitfield {
        let mut held = crate::bitfield::Bitfield::empty(4);
        for &piece in pieces {
            held.set(piece);
        }
        held
    }

    fn sized(dir: &TempDir, a: Option<u64>, b: Option<u64>) {
        let sub = dir.0.join("d");
        let _ = std::fs::remove_dir_all(&sub);
        std::fs::create_dir_all(&sub).unwrap();
        for (name, len) in [("a.bin", a), ("b.bin", b)] {
            if let Some(len) = len {
                File::create(sub.join(name)).unwrap().set_len(len).unwrap();
            }
        }
    }

    #[test]
    fn files_cover_only_the_bytes_of_held_pieces() {
        let dir = TempDir::new();
        let meta = two_files_spanning_a_piece();
        let cases: &[CoverCase] = &[
            (&[], None, None, true),
            (&[0], Some(16), None, true),
            (&[0], Some(15), None, false),
            (&[0], None, Some(30), false),
            (&[1], Some(20), Some(12), true),
            (&[1], Some(19), Some(12), false),
            (&[1], Some(20), Some(11), false),
            (&[1], Some(20), None, false),
            (&[2], None, Some(28), true),
            (&[2], None, Some(27), false),
            (&[3], Some(0), Some(30), true),
            (&[3], Some(0), Some(29), false),
            (&[0, 3], Some(16), Some(30), true),
            (&[0, 3], Some(16), Some(12), false),
        ];
        for &(held, a, b, covered) in cases {
            sized(&dir, a, b);
            assert_eq!(
                files_cover(&meta, &dir.0, &holding(held)),
                covered,
                "held {held:?}, a.bin {a:?}, b.bin {b:?}"
            );
        }
    }

    #[test]
    fn a_file_ending_on_a_piece_boundary_does_not_back_the_next_piece() {
        let dir = TempDir::new();
        let content: Vec<u8> = (0..50u8).collect();
        let meta = meta_for(
            vec![
                FileEntry {
                    path: vec!["d".into(), "a.bin".into()],
                    length: 16,
                },
                FileEntry {
                    path: vec!["d".into(), "b.bin".into()],
                    length: 34,
                },
            ],
            16,
            &content,
        );
        sized(&dir, None, Some(16));
        assert!(files_cover(&meta, &dir.0, &holding(&[1])));
        assert!(!files_cover(&meta, &dir.0, &holding(&[0, 1])));
    }

    #[test]
    fn files_cover_counts_only_a_regular_file_reached_without_links() {
        let dir = TempDir::new();
        let meta = two_files_spanning_a_piece();
        let held = holding(&[0]);
        let a = dir.0.join("d").join("a.bin");

        sized(&dir, Some(20), None);
        assert!(files_cover(&meta, &dir.0, &held));

        sized(&dir, None, None);
        std::fs::create_dir(&a).unwrap();
        assert!(!files_cover(&meta, &dir.0, &held), "a directory");

        sized(&dir, None, Some(30));
        std::os::unix::fs::symlink(dir.0.join("d").join("b.bin"), &a).unwrap();
        assert!(
            !files_cover(&meta, &dir.0, &held),
            "a symlink to a long file"
        );

        let _ = std::fs::remove_dir_all(dir.0.join("d"));
        let elsewhere = TempDir::new();
        std::fs::create_dir(elsewhere.0.join("d")).unwrap();
        File::create(elsewhere.0.join("d").join("a.bin"))
            .unwrap()
            .set_len(20)
            .unwrap();
        std::os::unix::fs::symlink(elsewhere.0.join("d"), dir.0.join("d")).unwrap();
        assert!(!files_cover(&meta, &dir.0, &held), "a symlinked directory");
    }

    #[test]
    fn preallocation_reserves_blocks_rather_than_leaving_a_hole() {
        use std::os::unix::fs::MetadataExt;

        const LEN: u64 = 1 << 20;
        let content = vec![0u8; usize::try_from(LEN).unwrap()];

        for (preallocate, why) in [(true, "reserved"), (false, "sparse")] {
            let dir = TempDir::new();
            let meta = meta_for(
                vec![FileEntry {
                    path: vec!["big.bin".into()],
                    length: LEN,
                }],
                1 << 14,
                &content,
            );
            Storage::create(&meta, &dir.0, preallocate).unwrap();

            let md = std::fs::metadata(dir.0.join("big.bin")).unwrap();
            assert_eq!(md.len(), if preallocate { LEN } else { 0 }, "{why}: length");
            let claimed = md.blocks() * 512;
            if preallocate {
                assert!(
                    claimed >= LEN,
                    "{why}: {claimed} bytes of blocks for a {LEN}-byte file — \
                     the space was not actually claimed"
                );
            } else {
                assert_eq!(claimed, 0, "{why}: an untouched file took disk");
            }
        }
    }

    #[test]
    fn single_file_write_read_verify() {
        let dir = TempDir::new();
        let content: Vec<u8> = (0..50u8).collect();
        let meta = meta_for(
            vec![FileEntry {
                path: vec!["a.bin".into()],
                length: 50,
            }],
            16,
            &content,
        );
        let st = Storage::create(&meta, &dir.0, false).unwrap();

        assert_eq!(st.num_pieces(), 4);
        assert_eq!(st.piece_len(0), 16);
        assert_eq!(st.piece_len(3), 2);

        assert!(!st.verify_piece(0).unwrap());

        for p in 0..st.num_pieces() {
            let len = st.piece_len(p);
            let start = (p as usize) * 16;
            st.write_block(p, 0, &content[start..start + len as usize])
                .unwrap();
        }
        for p in 0..st.num_pieces() {
            assert!(st.verify_piece(p).unwrap(), "piece {p}");
        }
        assert!(st.verify_all().unwrap().is_full());

        assert_eq!(st.read_block(0, 4, 4).unwrap(), vec![4, 5, 6, 7]);
    }

    #[test]
    fn piece_spanning_multiple_files() {
        let dir = TempDir::new();
        let content: Vec<u8> = (0..30u8).collect();
        let files = vec![
            FileEntry {
                path: vec!["d".into(), "a".into()],
                length: 10,
            },
            FileEntry {
                path: vec!["d".into(), "b".into()],
                length: 10,
            },
            FileEntry {
                path: vec!["c".into()],
                length: 10,
            },
        ];
        let meta = meta_for(files, 15, &content);
        let st = Storage::create(&meta, &dir.0, true).unwrap();
        assert_eq!(st.num_pieces(), 2);

        st.write_block(0, 0, &content[0..15]).unwrap();
        st.write_block(1, 0, &content[15..30]).unwrap();
        assert!(st.verify_piece(0).unwrap());
        assert!(st.verify_piece(1).unwrap());

        assert_eq!(st.read_block(0, 8, 4).unwrap(), vec![8, 9, 10, 11]);

        assert_eq!(std::fs::metadata(dir.0.join("c")).unwrap().len(), 10);
    }

    #[test]
    fn corrupt_block_fails_verification() {
        let dir = TempDir::new();
        let content: Vec<u8> = vec![7; 20];
        let meta = meta_for(
            vec![FileEntry {
                path: vec!["a".into()],
                length: 20,
            }],
            16,
            &content,
        );
        let st = Storage::create(&meta, &dir.0, false).unwrap();
        st.write_block(0, 0, &[7; 16]).unwrap();
        assert!(st.verify_piece(0).unwrap());
        st.write_block(0, 5, &[0]).unwrap();
        assert!(!st.verify_piece(0).unwrap());
    }

    #[test]
    fn a_piece_longer_than_one_chunk_verifies_chunk_by_chunk() {
        let dir = TempDir::new();
        let piece_length = VERIFY_CHUNK * 3 + 1024;
        let total = piece_length as usize * 2 + 777;
        let content: Vec<u8> = (0..total).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let meta = meta_for(
            vec![FileEntry {
                path: vec!["big.bin".into()],
                length: total as u64,
            }],
            piece_length,
            &content,
        );
        let st = Storage::create(&meta, &dir.0, false).unwrap();
        assert_eq!(st.num_pieces(), 3);

        st.write_block(0, 0, &content[..VERIFY_CHUNK as usize])
            .unwrap();
        assert!(!st.verify_piece(0).unwrap(), "a partial piece is not held");

        for p in 0..st.num_pieces() {
            let start = p as usize * piece_length as usize;
            let len = st.piece_len(p) as usize;
            st.write_block(p, 0, &content[start..start + len]).unwrap();
        }
        assert!(st.verify_all().unwrap().is_full());

        let last_chunk_start = piece_length - 1;
        st.write_block(0, last_chunk_start, &[0xFF]).unwrap();
        assert!(
            !st.verify_piece(0).unwrap(),
            "corruption in a piece's final chunk went unnoticed"
        );
    }

    #[test]
    fn a_reused_verify_buffer_does_not_leak_the_previous_piece() {
        let dir = TempDir::new();
        let content: Vec<u8> = (0..50u8).collect();
        let meta = meta_for(
            vec![FileEntry {
                path: vec!["a.bin".into()],
                length: 50,
            }],
            16,
            &content,
        );
        let st = Storage::create(&meta, &dir.0, false).unwrap();
        for p in 0..st.num_pieces() {
            let start = p as usize * 16;
            let len = st.piece_len(p) as usize;
            st.write_block(p, 0, &content[start..start + len]).unwrap();
        }
        let mut scratch = Vec::new();
        for p in 0..st.num_pieces() {
            assert!(
                st.verify_piece_into(p, &mut scratch).unwrap(),
                "piece {p} through a reused buffer"
            );
        }
        for p in (0..st.num_pieces()).rev() {
            assert!(
                st.verify_piece_into(p, &mut scratch).unwrap(),
                "piece {p} through an oversized reused buffer"
            );
        }
    }

    #[test]
    fn an_absurd_read_length_is_refused_before_it_is_allocated() {
        let dir = TempDir::new();
        let content: Vec<u8> = vec![0; 10];
        let meta = meta_for(
            vec![FileEntry {
                path: vec!["a".into()],
                length: 10,
            }],
            16,
            &content,
        );
        let st = Storage::create(&meta, &dir.0, false).unwrap();
        let err = st.read_block(0, 0, u32::MAX).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        st.write_block(0, 0, &content).unwrap();
        assert_eq!(st.read_block(0, 0, 10).unwrap().len(), 10);
    }

    #[test]
    fn out_of_range_access_is_rejected() {
        let dir = TempDir::new();
        let content: Vec<u8> = vec![0; 10];
        let meta = meta_for(
            vec![FileEntry {
                path: vec!["a".into()],
                length: 10,
            }],
            16,
            &content,
        );
        let st = Storage::create(&meta, &dir.0, false).unwrap();
        let err = st.write_block(0, 8, &[1, 2, 3, 4]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_symlinked_directory_component_is_refused() {
        let dir = TempDir::new();
        let root = dir.0.join("downloads");
        let outside = dir.0.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("demo")).unwrap();

        let content: Vec<u8> = vec![7; 10];
        let meta = meta_for(
            vec![FileEntry {
                path: vec!["demo".into(), "escaped.bin".into()],
                length: 10,
            }],
            16,
            &content,
        );

        let Err(err) = Storage::create(&meta, &root, false) else {
            panic!("a symlinked component must not be written through");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(
            !outside.join("escaped.bin").exists(),
            "a file was created outside the download root"
        );
    }

    #[test]
    fn a_refused_component_reaches_the_error_scrubbed() {
        let dir = TempDir::new();
        let root = dir.0.join("downloads");
        let outside = dir.0.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let evil = "\u{1b}]0;pwned\u{7}";
        std::os::unix::fs::symlink(&outside, root.join(evil)).unwrap();

        let content: Vec<u8> = vec![7; 10];
        let meta = meta_for(
            vec![FileEntry {
                path: vec![evil.into(), "a.bin".into()],
                length: 10,
            }],
            16,
            &content,
        );
        let Err(err) = Storage::create(&meta, &root, false) else {
            panic!("a symlinked component must be refused");
        };
        let text = err.to_string();
        assert!(
            !text.chars().any(char::is_control),
            "a control character reached the error text: {text:?}"
        );
        assert!(
            text.starts_with(".]0;pwned.: path component is"),
            "the component is still named, scrubbed: {text}"
        );
    }

    #[test]
    fn a_symlinked_file_is_refused_rather_than_written_through() {
        let dir = TempDir::new();
        let root = dir.0.join("downloads");
        std::fs::create_dir_all(root.join("demo")).unwrap();
        let victim = dir.0.join("victim.txt");
        std::fs::write(&victim, b"original").unwrap();
        std::os::unix::fs::symlink(&victim, root.join("demo").join("a.bin")).unwrap();

        let content: Vec<u8> = vec![7; 10];
        let meta = meta_for(
            vec![FileEntry {
                path: vec!["demo".into(), "a.bin".into()],
                length: 10,
            }],
            16,
            &content,
        );

        let Err(err) = Storage::create(&meta, &root, false) else {
            panic!("a symlinked file must be refused");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"original",
            "the linked-to file was written through"
        );
    }

    #[test]
    fn nested_directories_are_still_created() {
        let dir = TempDir::new();
        let content: Vec<u8> = vec![3; 10];
        let meta = meta_for(
            vec![FileEntry {
                path: vec![
                    "demo".into(),
                    "deep".into(),
                    "deeper".into(),
                    "a.bin".into(),
                ],
                length: 10,
            }],
            16,
            &content,
        );
        let st = Storage::create(&meta, &dir.0, false).expect("nested layout");
        st.write_block(0, 0, &content).unwrap();
        assert!(dir.0.join("demo/deep/deeper/a.bin").is_file());
        let again = Storage::create(&meta, &dir.0, false).expect("reopen");
        assert!(again.verify_all().unwrap().has(0));
    }

    #[test]
    fn lexically_unsafe_components_are_refused_without_metainfo() {
        let dir = TempDir::new();
        let root = dir.0.join("downloads");
        std::fs::create_dir_all(&root).unwrap();
        let victim = dir.0.join("victim.bin");
        std::fs::write(&victim, b"keep").unwrap();

        let bad: [Vec<String>; 6] = [
            vec!["..".into(), "victim.bin".into()],
            vec!["demo".into(), "..".into(), "..".into(), "victim.bin".into()],
            vec![".".into(), "x.bin".into()],
            vec!["a/b".into(), "x.bin".into()],
            vec![String::new(), "x.bin".into()],
            vec!["demo".into(), "x\0y".into()],
        ];
        for path in &bad {
            let meta = meta_for(
                vec![FileEntry {
                    path: path.clone(),
                    length: 4,
                }],
                16,
                b"keep",
            );
            let Err(err) = Storage::create(&meta, &root, false) else {
                panic!("{path:?} was opened");
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{path:?}: {err}");
            let err = remove_beneath(&root, path).expect_err("deleting through it");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{path:?}: {err}");
        }
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert!(
            !dir.0.join("x.bin").exists() && !root.join("x.bin").exists(),
            "a file was created through a refused component"
        );
    }

    #[test]
    fn remove_beneath_creates_nothing() {
        let dir = TempDir::new();
        let root = dir.0.join("downloads");
        let path: Vec<String> = vec!["demo".into(), "deep".into(), "a.bin".into()];

        remove_beneath(&root, &path).expect("absent is success");
        assert!(!root.exists(), "the download root was created by a removal");

        std::fs::create_dir_all(&root).unwrap();
        remove_beneath(&root, &path).expect("absent is success");
        assert!(
            !root.join("demo").exists(),
            "a removal created the directory it was asked to delete from"
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    }

    #[test]
    fn remove_beneath_refuses_links_and_tolerates_absence() {
        let dir = TempDir::new();
        let root = dir.0.join("downloads");
        std::fs::create_dir_all(root.join("demo")).unwrap();

        remove_beneath(&root, &["demo".into(), "absent.bin".into()])
            .expect("an absent file is not an error for a deletion");

        let real = root.join("demo").join("real.bin");
        std::fs::write(&real, b"x").unwrap();
        remove_beneath(&root, &["demo".into(), "real.bin".into()]).expect("remove a real file");
        assert!(!real.exists(), "the file was not removed");

        let outside = dir.0.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let keep = outside.join("keep.txt");
        std::fs::write(&keep, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
        let err = remove_beneath(&root, &["linked".into(), "keep.txt".into()])
            .expect_err("deleting through a link must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        assert!(keep.exists(), "a file outside the root was deleted");

        let target = dir.0.join("target.txt");
        std::fs::write(&target, b"target").unwrap();
        std::os::unix::fs::symlink(&target, root.join("demo").join("link.bin")).unwrap();
        remove_beneath(&root, &["demo".into(), "link.bin".into()]).expect("unlink the link itself");
        assert!(target.exists(), "unlinkat followed the link");
        assert!(!root.join("demo").join("link.bin").exists());
    }
}
