//! Checks that look for a text in a log file. Only files in the directories
//! that `agent.toml` allows are opened, and no line of them leaves the host.

use std::collections::HashMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};

use invoker_agent_protocol::monitor::{CheckPlan, Probe};
use memchr::memmem::Finder;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Most that one run reads of a file. What a file grew by beyond that is
/// skipped, and the result says so.
const MOST: u64 = 16 * 1024 * 1024;
const CHUNK: usize = 128 * 1024;
/// Names looked at to find a file again that was renamed.
const NAMES: usize = 10_000;

/// Looks that stay failed after a find, however long the time between two is:
/// a failed check is looked at twice in a run, and an alert needs two runs.
const LOOKS: u8 = 4;

/// Up to where a file was read.
#[derive(Clone, Serialize, Deserialize)]
struct Place {
    file: (u64, u64),
    /// Without links. Not the name in the check when that is a link.
    path: String,
    /// Where to go on. The last bytes can be the start of the text.
    at: u64,
    /// How long the file was. A shorter one was emptied.
    len: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Tail {
    /// `None` until the first look, which only notes where the file ends.
    place: Option<Place>,
    /// When the text was last found, in Unix time.
    found: Option<i64>,
    /// How many looks more fail because of it at least.
    looks: u8,
    /// When part of the file was last skipped.
    skipped: Option<i64>,
}

/// What a check looks for, and up to where it has read.
type Watched = (Probe, Arc<Mutex<Tail>>);

/// Where each check has read up to.
#[derive(Default)]
pub struct Logs {
    dirs: Vec<PathBuf>,
    /// Keeps [`Tail`]s across a restart of the agent.
    store: Option<PathBuf>,
    tails: Mutex<HashMap<Uuid, Watched>>,
}

impl Logs {
    pub fn new(dirs: Vec<PathBuf>, store: PathBuf) -> Self {
        let kept: HashMap<Uuid, (Probe, Tail)> = std::fs::read(&store)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let tails = kept
            .into_iter()
            .map(|(id, (probe, tail))| (id, (probe, Arc::new(Mutex::new(tail)))))
            .collect();
        Self {
            dirs,
            store: Some(store),
            tails: Mutex::new(tails),
        }
    }

    /// Take over the checks of log files. One that is the same as before goes
    /// on where it is; what is left of the others is forgotten.
    pub fn set_plan(&self, plan: &CheckPlan) {
        let mut tails = self.tails.lock().unwrap_or_else(PoisonError::into_inner);
        let mut old = std::mem::take(&mut *tails);
        for c in &plan.checks {
            let Some(probe @ Probe::Log { .. }) = c.probe() else {
                continue;
            };
            let tail = old.remove(&c.id).filter(|(p, _)| *p == probe);
            let tail = tail.map(|(_, t)| t).unwrap_or_default();
            tails.insert(c.id, (probe, tail));
        }
    }

    /// Remember where the checks are. Losing it only means to start again.
    pub fn save(&self) {
        let Some(store) = &self.store else { return };
        let tails: HashMap<Uuid, (Probe, Tail)> = self
            .tails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(|(id, (p, t))| Some((*id, (p.clone(), t.try_lock().ok()?.clone()))))
            .collect();
        if tails.is_empty() && !store.exists() {
            return;
        }
        let new = store.with_extension("new");
        let done = serde_json::to_vec(&tails)
            .map_err(std::io::Error::from)
            .and_then(|b| std::fs::write(&new, b))
            .and_then(|()| std::fs::rename(&new, store));
        if let Err(e) = done {
            tracing::warn!(error = %e, "cannot store where log files were read up to");
        }
    }

    /// `Err` says why the check fails, `Ok` may hold a note.
    pub fn look(&self, id: Uuid, probe: &Probe) -> Result<Option<String>, String> {
        let Probe::Log {
            path,
            text,
            ignore_case,
            minutes,
        } = probe
        else {
            return Err("not a check of a log file".into());
        };
        let tail = self
            .tails
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .filter(|(p, _)| p == probe)
            .map(|(_, t)| t.clone())
            .ok_or("the check was changed")?;
        // A file system that hangs holds up one thread, not one more each time.
        let mut tail = match tail.try_lock() {
            Ok(t) => t,
            Err(TryLockError::Poisoned(t)) => t.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err("reading the file has not ended yet".into());
            }
        };
        let opened = self.open(Path::new(path.as_str()));
        if let Err(Refused::Missing) = opened {
            // Written from now on, so all of it is new.
            tail.place.get_or_insert(Place {
                file: (0, 0),
                path: String::new(),
                at: 0,
                len: 0,
            });
        }
        let (file, meta, real) = opened.map_err(|e| e.to_string())?;
        let search = Search::new(text.as_str(), *ignore_case);
        let read = self
            .read_new(&search, file, &meta, tail.place.as_ref())
            .map_err(|e| format!("the file cannot be read: {e}"))?;
        tail.place = Some(Place {
            file: (meta.dev(), meta.ino()),
            path: real.to_string_lossy().into_owned(),
            at: read.up_to,
            len: meta.len(),
        });
        let now = crate::client::now_unix();
        if read.skipped {
            tail.skipped = Some(now);
        }
        if read.found {
            tail.found = Some(now);
            tail.looks = LOOKS;
        }
        // A clock that was set back does not keep it for longer.
        let recent = |t: i64| (0..i64::from(*minutes) * 60).contains(&(now - t));
        let due = tail.looks > 0;
        tail.looks = tail.looks.saturating_sub(1);
        match tail.found {
            Some(t) if due || recent(t) => {
                let at = time::OffsetDateTime::from_unix_timestamp(t)
                    .map(|t| {
                        format!(
                            ", last found {} {:02}:{:02} UTC",
                            t.date(),
                            t.hour(),
                            t.minute()
                        )
                    })
                    .unwrap_or_default();
                Err(format!("the text is in the log{at}"))
            }
            _ => Ok(tail.skipped.filter(|t| recent(*t)).map(|_| {
                format!(
                    "part of the file was skipped: it grew by more than {} MB between two checks",
                    MOST / 1024 / 1024
                )
            })),
        }
    }

    /// The file, if it is a regular one in an allowed directory, and its path
    /// without links.
    fn open(&self, path: &Path) -> Result<(File, Metadata, PathBuf), Refused> {
        // Said before the file is looked at, so that the answer does not tell
        // what exists elsewhere.
        if !self.dirs.iter().any(|d| path.starts_with(d)) {
            return Err(Refused::Elsewhere(self.allowed()));
        }
        let real = match path.canonicalize() {
            Err(e) if e.kind() == ErrorKind::NotFound && !self.would_contain(path) => {
                return Err(Refused::Elsewhere(self.allowed()));
            }
            r => r?,
        };
        if !self.contains(&real) {
            return Err(Refused::Elsewhere(self.allowed()));
        }
        let file = OpenOptions::new()
            .read(true)
            // A pipe or device must not hold up the agent.
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::NOCTTY)
                    .bits() as i32,
            )
            .open(&real)?;
        // A directory on the way can have become a link since.
        let opened = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        if !self.contains(&opened) {
            return Err(Refused::Elsewhere(self.allowed()));
        }
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(Refused::NoFile);
        }
        Ok((file, meta, real))
    }

    fn contains(&self, real: &Path) -> bool {
        self.dirs
            .iter()
            .filter_map(|d| d.canonicalize().ok())
            .any(|d| real.starts_with(d))
    }

    /// Whether a file that does not exist would be in an allowed directory.
    /// Its path can go through links that lead elsewhere.
    fn would_contain(&self, path: &Path) -> bool {
        let mut path = path.to_owned();
        for _ in 0..16 {
            let Some(there) = path.ancestors().find(|a| a.symlink_metadata().is_ok()) else {
                return false;
            };
            let Ok(target) = there.read_link() else {
                return there.canonicalize().is_ok_and(|d| self.contains(&d));
            };
            let rest = path.strip_prefix(there).unwrap_or(Path::new(""));
            path = there.parent().unwrap_or(there).join(target).join(rest);
        }
        false
    }

    fn allowed(&self) -> String {
        let dirs: Vec<_> = self.dirs.iter().map(|d| d.display().to_string()).collect();
        dirs.join(", ")
    }

    /// Search what was written since `last`.
    fn read_new(
        &self,
        search: &Search,
        file: File,
        meta: &Metadata,
        last: Option<&Place>,
    ) -> std::io::Result<Part> {
        let same = |p: &Place| p.file == (meta.dev(), meta.ino());
        match last {
            None => Ok(Part {
                found: false,
                skipped: false,
                up_to: meta.len(),
            }),
            Some(p) if same(p) => {
                let from = if p.len > meta.len() { 0 } else { p.at };
                search.read(file, from, meta.len())
            }
            // Another file has the name now. First the end of the old one.
            Some(p) => {
                let old = self
                    .renamed(p)
                    .and_then(|(f, len)| search.read(f, p.at.min(len), len).ok());
                let mut new = search.read(file, 0, meta.len())?;
                if let Some(old) = old {
                    new.found |= old.found;
                    new.skipped |= old.skipped;
                }
                Ok(new)
            }
        }
    }

    /// The file read last: where it was, if a link in the path of the check
    /// leads elsewhere now, or beside it as `messages.1`, `messages-20261228`.
    fn renamed(&self, last: &Place) -> Option<(File, u64)> {
        let path = Path::new(&last.path);
        let name = path.file_name()?.as_encoded_bytes();
        let is_it = |p: &Path| {
            let (f, m, _) = self.open(p).ok()?;
            ((m.dev(), m.ino()) == last.file).then_some((f, m.len()))
        };
        is_it(path).or_else(|| {
            std::fs::read_dir(path.parent()?)
                .ok()?
                .take(NAMES)
                .flatten()
                .filter(|e| e.file_name().as_encoded_bytes().starts_with(name))
                .find_map(|e| is_it(&e.path()))
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum Refused {
    #[error("the file does not exist")]
    Missing,
    #[error("this is not a file")]
    NoFile,
    #[error("this host allows only files in: {0} (log_dirs in agent.toml)")]
    Elsewhere(String),
    #[error("the file cannot be opened: {0}")]
    Io(std::io::Error),
}

impl From<std::io::Error> for Refused {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            ErrorKind::NotFound => Self::Missing,
            _ => Self::Io(e),
        }
    }
}

struct Part {
    found: bool,
    skipped: bool,
    up_to: u64,
}

struct Search {
    finder: Finder<'static>,
    len: usize,
    ignore_case: bool,
}

impl Search {
    fn new(text: &str, ignore_case: bool) -> Self {
        let mut text = text.as_bytes().to_vec();
        if ignore_case {
            text.make_ascii_lowercase();
        }
        Self {
            finder: Finder::new(&text).into_owned(),
            len: text.len(),
            ignore_case,
        }
    }

    /// Read `from` to `to`. What could be the start of the text at the end is
    /// read again next time.
    fn read(&self, mut file: File, from: u64, to: u64) -> std::io::Result<Part> {
        let start = from.max(to.saturating_sub(MOST));
        let keep = self.len - 1;
        file.seek(SeekFrom::Start(start))?;
        let mut rest = file.take(to - start);
        let mut buf = Vec::with_capacity(CHUNK + keep);
        let (mut found, mut at) = (false, start);
        loop {
            let had = buf.len();
            let n = rest.by_ref().take(CHUNK as u64).read_to_end(&mut buf)?;
            if n == 0 {
                break;
            }
            at += n as u64;
            if self.ignore_case {
                buf[had..].make_ascii_lowercase();
            }
            if !found && self.finder.find(&buf).is_some() {
                found = true;
            }
            let cut = buf.len().saturating_sub(keep);
            buf.drain(..cut);
        }
        Ok(Part {
            found,
            skipped: start > from,
            up_to: at - buf.len() as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;

    struct Log {
        _dir: tempfile::TempDir,
        root: PathBuf,
        path: PathBuf,
        logs: Logs,
        probe: Probe,
    }

    fn probe(path: &Path, text: &str, ignore_case: bool) -> Probe {
        serde_json::from_value(json!({"kind": "log", "path": path, "text": text,
            "ignore_case": ignore_case, "minutes": 5}))
        .expect("probe")
    }

    fn plan(p: &Probe) -> CheckPlan {
        CheckPlan {
            version: "v".into(),
            checks: vec![invoker_agent_protocol::monitor::PlannedCheck {
                id: Uuid::nil(),
                probe: serde_json::to_value(p).expect("json"),
            }],
        }
    }

    impl Log {
        fn new(text: &str, ignore_case: bool) -> Self {
            let dir = tempfile::tempdir().expect("dir");
            let root = dir.path().canonicalize().expect("path");
            let path = root.join("app.log");
            let logs = Logs::new(vec![root.clone()], root.join("state.json"));
            let probe = probe(&path, text, ignore_case);
            logs.set_plan(&plan(&probe));
            Self {
                logs,
                probe,
                path,
                root,
                _dir: dir,
            }
        }

        fn write(&self, text: &str) {
            let mut f = OpenOptions::new()
                .append(true)
                .create(true)
                .open(&self.path)
                .expect("open");
            f.write_all(text.as_bytes()).expect("write");
        }

        fn tail<T>(&self, f: impl FnOnce(&mut Tail) -> T) -> T {
            let tails = self.logs.tails.lock().expect("lock");
            f(&mut tails[&Uuid::nil()].1.lock().expect("lock"))
        }

        /// Another check that looks once.
        fn other(&self, p: &Path) -> Result<Option<String>, String> {
            let probe = probe(p, "root", false);
            let logs = Logs::new(self.logs.dirs.clone(), self.root.join("none.json"));
            logs.set_plan(&plan(&probe));
            logs.look(Uuid::nil(), &probe)
        }

        fn look(&self) -> Result<Option<String>, String> {
            self.logs.look(Uuid::nil(), &self.probe)
        }

        /// Whether the text is new since the last call.
        fn hit(&self) -> bool {
            let r = self.look();
            let found = self.tail(|t| t.found.take().is_some());
            assert_eq!(found, r.is_err(), "{r:?}");
            found
        }
    }

    #[test]
    fn only_new_text_counts_and_for_as_long_as_asked() {
        let l = Log::new("Out of memory", false);
        l.write("Out of memory: before the check\n");
        assert_eq!(l.look(), Ok(None), "old lines do not count");
        l.write("all fine\nout of MEMORY\n");
        assert_eq!(l.look(), Ok(None), "case counts");
        l.write("kernel: Out of memory: killed secret-name\n");
        let why = l.look().expect_err("found");
        assert!(why.starts_with("the text is in the log, last found 20"));
        assert!(!why.contains("secret"), "no line is sent: {why}");
        assert_eq!(l.look(), Err(why), "still within the time");
        // With an hour between two runs the second still fails.
        l.tail(|t| t.found = t.found.map(|at| at - 301));
        assert!(l.look().is_err() && l.look().is_err());
        assert_eq!(l.look(), Ok(None), "over");

        let l = Log::new("ERROR é", true);
        l.write("");
        assert!(!l.hit());
        l.write("an error é here\n");
        assert!(l.hit());
    }

    #[test]
    fn text_is_found_once_wherever_it_lies() {
        let l = Log::new("needle", false);
        l.write("");
        assert!(!l.hit());
        // Written in two parts, between two looks.
        l.write("xx need");
        assert!(!l.hit());
        l.write("le yy");
        assert!(l.hit());
        assert!(!l.hit());
        // Shorter than the text.
        l.write("n");
        assert!(!l.hit());
        l.write("eedle");
        assert!(l.hit());
        assert!(!l.hit());
        // Across the parts in which a file is read.
        for before in CHUNK - 6..=CHUNK + 1 {
            l.write(&"-".repeat(before));
            l.write("needle");
            l.write(&"-".repeat(20));
            assert!(l.hit(), "{before}");
        }
        assert!(!l.hit());
    }

    #[test]
    fn rotated_and_emptied_files_are_followed() {
        let l = Log::new("needle", false);
        l.write("start\n");
        assert!(!l.hit());
        for new_name in ["app.log.1", "app.log-20261228"] {
            // The last line before the rename and the first after it.
            l.write("needle\n");
            std::fs::rename(&l.path, l.root.join(new_name)).expect("rename");
            assert_eq!(l.look(), Err("the file does not exist".into()));
            l.write("quiet\n");
            assert!(l.hit(), "{new_name}");
            assert!(!l.hit());
            std::fs::rename(&l.path, l.root.join("app.log.0")).expect("rename");
            l.write("needle\n");
            assert!(l.hit());
            assert!(!l.hit());
        }
        std::fs::write(&l.path, "").expect("empty");
        l.write("needle");
        assert!(l.hit(), "emptied in place");

        // A file that appears later is read from its start.
        let l = Log::new("needle", false);
        assert_eq!(l.look(), Err("the file does not exist".into()));
        l.write("needle\n");
        assert!(l.hit());
    }

    #[test]
    fn too_much_at_once_is_skipped_and_said() {
        let l = Log::new("needle", false);
        l.write("");
        assert!(!l.hit());
        l.write("needle\n");
        let line = "-".repeat(1024 * 1024);
        for _ in 0..17 {
            l.write(&line);
        }
        let note = l.look().expect("skipped").expect("note");
        assert!(note.contains("more than 16 MB"), "{note}");
        l.write("needle\n");
        assert!(l.look().is_err());
    }

    #[test]
    fn only_files_in_the_allowed_directories_are_opened() {
        let l = Log::new("root", false);
        let refused = |p: &Path| l.other(p).expect_err("refused");
        let only = format!(
            "this host allows only files in: {} (log_dirs in agent.toml)",
            l.root.display()
        );
        // The same answer whether it exists or not.
        for p in ["/etc/passwd", "/etc/no-such-file"] {
            assert_eq!(refused(Path::new(p)), only);
        }
        let mut beside = l.root.clone().into_os_string();
        beside.push("-other/app.log");
        assert_eq!(refused(Path::new(&beside)), only);

        let link = |name: &str, to: &str| {
            let at = l.root.join(name);
            std::os::unix::fs::symlink(to, &at).expect("link");
            at
        };
        assert_eq!(refused(&link("passwd.log", "/etc/passwd")), only);
        let etc = link("etc", "/etc");
        assert_eq!(refused(&etc.join("passwd")), only);
        assert_eq!(refused(&etc.join("no-such-file")), only);
        assert_eq!(refused(&link("no.log", "/etc/no-such-file")), only);
        assert!(refused(&link("circle", "circle")).starts_with("the file cannot be opened"));
        let missing = "the file does not exist";
        assert_eq!(refused(&link("gone.log", "not-there.log")), missing);
        assert_eq!(refused(&l.root.join("no/such.log")), missing);
        l.write("");
        let inside = link("current.log", "app.log");
        assert_eq!(l.other(&inside), Ok(None));

        let dir = l.root.join("dir");
        std::fs::create_dir(&dir).expect("dir");
        assert_eq!(refused(&dir), "this is not a file");
        // Nobody writes into this pipe.
        let pipe = l.root.join("pipe");
        rustix::fs::mkfifoat(rustix::fs::CWD, &pipe, rustix::fs::Mode::RUSR).expect("pipe");
        assert_eq!(refused(&pipe), "this is not a file");

        let off = Logs::new(vec![], l.root.join("none.json"));
        off.set_plan(&plan(&l.probe));
        assert!(off.look(Uuid::nil(), &l.probe).is_err());
    }

    #[test]
    fn a_link_that_moves_on_is_followed() {
        let mut l = Log::new("needle", false);
        let day = |n: u8| l.root.join(format!("app-2026-12-2{n}.log"));
        let current = l.root.join("current");
        let (first, second) = (day(7), day(8));
        std::fs::write(&first, "").expect("write");
        std::os::unix::fs::symlink(&first, &current).expect("link");
        l.probe = probe(&current, "needle", false);
        l.logs.set_plan(&plan(&l.probe));
        assert!(!l.hit());
        std::fs::write(&first, "needle").expect("write");
        std::fs::write(&second, "quiet").expect("write");
        std::fs::remove_file(&current).expect("remove");
        std::os::unix::fs::symlink(&second, &current).expect("link");
        assert!(l.hit());
        assert!(!l.hit());
    }

    #[test]
    fn a_changed_check_starts_again() {
        let l = Log::new("needle", false);
        l.write("");
        assert!(!l.hit());
        l.write("needle");
        l.logs.set_plan(&plan(&l.probe));
        assert!(l.hit(), "goes on where it was");
        l.write("needle");
        let new = probe(&l.path, "other", false);
        l.logs.set_plan(&plan(&new));
        // A look of the run before does not come between.
        assert_eq!(l.look(), Err("the check was changed".into()));
        assert_eq!(l.logs.look(Uuid::nil(), &new), Ok(None));
    }

    #[test]
    fn a_restart_goes_on_where_it_was() {
        let mut l = Log::new("needle", false);
        l.write("");
        assert!(!l.hit());
        l.logs.save();
        l.write("needle");
        let restart = |l: &mut Log| {
            l.logs = Logs::new(l.logs.dirs.clone(), l.root.join("state.json"));
            l.logs.set_plan(&plan(&l.probe));
        };
        restart(&mut l);
        let why = l.look().expect_err("written while it was down");
        l.logs.save();
        restart(&mut l);
        assert_eq!(l.look(), Err(why), "still within the time");
        std::fs::write(l.root.join("state.json"), "broken").expect("write");
        restart(&mut l);
        assert_eq!(l.look(), Ok(None));
    }

    #[test]
    fn a_file_system_that_hangs_holds_up_one_look() {
        let l = Log::new("needle", false);
        l.write("");
        let busy = l.logs.tails.lock().expect("lock")[&Uuid::nil()].1.clone();
        let _held = busy.lock().expect("lock");
        assert_eq!(l.look(), Err("reading the file has not ended yet".into()));
        l.logs.save();
    }
}
