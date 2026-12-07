//! Read only the top-level title from agy's per-conversation annotation file.
use std::path::Path;

pub(super) fn resolve_conversation_title(dir: Option<&Path>, id: &str, db_title: String) -> String {
    dir.filter(|_| super::canonical_uuid(id))
        .and_then(|dir| read_annotation(dir, id))
        .filter(|title| !title.is_empty())
        .unwrap_or(db_title)
}

#[cfg(unix)]
const MAX_BYTES: u64 = 64 * 1024;

#[cfg(unix)]
fn read_annotation(dir: &Path, id: &str) -> Option<String> {
    use std::{
        ffi::{CStr, CString},
        fs::{File, OpenOptions},
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::OpenOptionsExt,
        },
    };

    fn child(dir: &File, name: &CStr, flags: libc::c_int) -> Option<File> {
        // Each name is one component; anchor it to the already-open directory.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
    }

    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir.canonicalize().ok()?)
        .ok()?;
    let annotations = child(&root, c"annotations", libc::O_DIRECTORY)?;
    let name = CString::new(format!("{id}.pbtxt")).ok()?;
    let file = child(&annotations, &name, libc::O_NONBLOCK)?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_BYTES {
        return None;
    }
    parse_title(&bytes)
}

#[cfg(not(unix))]
fn read_annotation(_: &Path, _: &str) -> Option<String> {
    None
}

#[cfg(unix)]
fn parse_title(input: &[u8]) -> Option<String> {
    std::str::from_utf8(input).ok()?;
    let mut title = None;
    Text(input).message(None, 0, &mut title)?;
    String::from_utf8(title?).ok()
}

#[cfg(unix)]
struct Text<'a>(&'a [u8]);

#[cfg(unix)]
impl<'a> Text<'a> {
    fn take(&mut self) -> Option<u8> {
        let (&b, tail) = self.0.split_first()?;
        self.0 = tail;
        Some(b)
    }

    fn peek(&mut self) -> Option<u8> {
        loop {
            match *self.0.first()? {
                b if b.is_ascii_whitespace() => {
                    self.take();
                }
                b'#' => self.0 = self.0.splitn(2, |&b| b == b'\n').nth(1).unwrap_or_default(),
                b => return Some(b),
            }
        }
    }

    fn eat(&mut self, expected: u8) -> bool {
        if self.peek() != Some(expected) {
            return false;
        }
        self.take();
        true
    }

    fn field(&mut self) -> Option<&'a [u8]> {
        let first = self.peek()?;
        let len = if first == b'[' {
            let end = self.0.iter().position(|&b| b == b']')?;
            if end <= 1
                || !self.0[1..end]
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
            {
                return None;
            }
            end + 1
        } else {
            if !first.is_ascii_alphabetic() && first != b'_' {
                return None;
            }
            self.0
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_')
                .count()
        };
        let (name, tail) = self.0.split_at(len);
        self.0 = tail;
        Some(name)
    }

    fn digits(&mut self, base: u32, min: usize, max: usize) -> Option<u32> {
        let mut value = 0;
        let mut len = 0;
        while len < max {
            let Some(digit) = self.0.first().and_then(|&b| (b as char).to_digit(base)) else {
                break;
            };
            self.take();
            value = value * base + digit;
            len += 1;
        }
        (len >= min).then_some(value)
    }

    fn strings(&mut self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        while let Some(quote @ (b'"' | b'\'')) = self.peek() {
            self.take();
            loop {
                match self.take()? {
                    b if b == quote => break,
                    b'\n' | b'\r' | 0 => return None,
                    b'\\' => self.escape(&mut bytes)?,
                    b => bytes.push(b),
                }
            }
        }
        Some(bytes)
    }

    fn escape(&mut self, bytes: &mut Vec<u8>) -> Option<()> {
        if matches!(self.0.first()?, b'0'..=b'7') {
            bytes.push(u8::try_from(self.digits(8, 1, 3)?).ok()?);
            return Some(());
        }
        let byte = match self.take()? {
            b'x' | b'X' => self.digits(16, 1, 2)? as u8,
            b'u' => {
                let c = char::from_u32(self.digits(16, 4, 4)?)?;
                bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                return Some(());
            }
            b'U' => {
                let c = char::from_u32(self.digits(16, 8, 8)?)?;
                bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                return Some(());
            }
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            byte @ (b'\\' | b'"' | b'\'' | b'?') => byte,
            _ => return None,
        };
        bytes.push(byte);
        Some(())
    }

    fn atom(&mut self) -> Option<()> {
        let len = self
            .0
            .iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || b"_.+-".contains(&b))
            .count();
        let (atom, tail) = self.0.split_at(len);
        let first = *atom.first()?;
        let valid = if first.is_ascii_alphabetic() || first == b'_' {
            atom.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        } else {
            let text = std::str::from_utf8(atom).ok()?;
            let signed = text.trim_start_matches(['+', '-']);
            if let Some(hex) = signed
                .strip_prefix("0x")
                .or_else(|| signed.strip_prefix("0X"))
            {
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else {
                text.trim_end_matches(['f', 'F']).parse::<f64>().is_ok()
                    || matches!(signed, "inf" | "nan")
            }
        };
        if !valid {
            return None;
        }
        self.0 = tail;
        Some(())
    }

    fn value(&mut self, colon: bool, depth: u8, title: &mut Option<Vec<u8>>) -> Option<()> {
        if depth > 32 {
            return None;
        }
        match self.peek()? {
            open @ (b'{' | b'<') => {
                self.take();
                self.message(Some(if open == b'{' { b'}' } else { b'>' }), depth, title)
            }
            b'[' if colon => {
                self.take();
                if self.eat(b']') {
                    return Some(());
                }
                loop {
                    self.value(true, depth + 1, title)?;
                    if self.eat(b']') {
                        return Some(());
                    }
                    if !self.eat(b',') {
                        return None;
                    }
                    if self.eat(b']') {
                        return Some(());
                    }
                }
            }
            b'"' | b'\'' if colon => self.strings().map(|_| ()),
            _ if colon => self.atom(),
            _ => None,
        }
    }

    fn message(&mut self, close: Option<u8>, depth: u8, title: &mut Option<Vec<u8>>) -> Option<()> {
        loop {
            if self.peek() == close {
                if close.is_some() {
                    self.take();
                }
                return Some(());
            }
            let name = self.field()?;
            let colon = self.eat(b':');
            if depth == 0 && name == b"title" {
                if !colon || title.is_some() || !matches!(self.peek(), Some(b'"' | b'\'')) {
                    return None;
                }
                *title = Some(self.strings()?);
            } else {
                self.value(colon, depth + 1, title)?;
            }
            if matches!(self.peek(), Some(b';' | b',')) {
                self.take();
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;

    const ID: &str = "12345678-1234-4000-8000-123456789abc";
    const DB: &str = "fallback";

    #[test]
    fn only_top_level_title_supports_real_prototext_literals() {
        let input = r#"
            # title: "comment is not a name"
            info { title: 'not the top-level name' nested: [<title: "also not">] }
            title: "\345\256\211\xE5\x8D\x93" ' "quoted" \'single\' \\ '
                   "\u4E2D\U0001F680\n\t" 'raw UTF-8 你好'
            last_user_view_time:{seconds: 1760000000 nanos: 2}
        "#;
        assert_eq!(
            parse_title(input.as_bytes()).as_deref(),
            Some("安卓 \"quoted\" 'single' \\ 中🚀\n\traw UTF-8 你好")
        );
        assert_eq!(parse_title(b"title: '  '").as_deref(), Some("  "));
        for malformed in [
            r#"title: "one" title: "two""#,
            r#"title: "bad\q""#,
            r#"title: "x" field: {"#,
            r#"title: "x" field: ]"#,
            r#"title: 4"#,
        ] {
            assert_eq!(parse_title(malformed.as_bytes()), None, "{malformed}");
        }
    }

    #[test]
    fn opens_only_bounded_regular_files_without_links_or_writes() {
        use std::{ffi::CString, os::unix::ffi::OsStrExt, os::unix::fs::symlink};
        let root = tempfile::tempdir().unwrap();
        let base = root.path();
        let dir = base.join("annotations");
        fs::create_dir(&dir).unwrap();
        let safe = dir.join(format!("{ID}.pbtxt"));
        let name = || resolve_conversation_title(Some(base), ID, DB.into());
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join(format!("{ID}.pbtxt"));
        fs::write(&target, b"title: 'outside'").unwrap();
        assert_eq!(name(), DB);
        for (text, expected) in [
            (b"title: ''".as_slice(), DB),
            (b"title: 'new'", "new"),
            (b"title: 'bad\\q'", DB),
        ] {
            fs::write(&safe, text).unwrap();
            assert_eq!(name(), expected);
        }
        fs::write(&safe, vec![b' '; MAX_BYTES as usize + 1]).unwrap();
        assert_eq!(name(), DB);
        fs::remove_file(&safe).unwrap();
        let fifo = CString::new(safe.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(name(), DB);
        fs::remove_file(&safe).unwrap();
        symlink(&target, &safe).unwrap();
        assert_eq!(name(), DB);
        fs::remove_file(&safe).unwrap();
        fs::write(base.join("internal.pbtxt"), b"title: 'inside symlink'").unwrap();
        symlink(base.join("internal.pbtxt"), &safe).unwrap();
        assert_eq!(name(), DB);
        fs::remove_dir_all(&dir).unwrap();
        symlink(outside.path(), &dir).unwrap();
        assert_eq!(name(), DB);
        assert_eq!(
            resolve_conversation_title(Some(base), "../../bad", DB.into()),
            DB
        );
    }
}
