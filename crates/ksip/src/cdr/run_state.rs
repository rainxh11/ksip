//! Durable run fence; all operations happen before or after the SIP loop.
use crate::outbox::{effective_uid, safe_file};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

const STATE: &str = "cdr-run-state";
const STAGE: &str = "cdr-run-state.tmp";
const CLEAN: &[u8] = b"ksip.cdr-run.v1 clean\n";
const DIRTY: &[u8] = b"ksip.cdr-run.v1 dirty\n";

pub(super) struct RunState {
    directory: PathBuf,
}
impl RunState {
    /// Called with both storage locks held, after determining whether this is a new store.
    pub(super) fn begin(directory: &Path, previously_initialized: bool) -> io::Result<Self> {
        match fs::symlink_metadata(directory.join(STAGE)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => {
                return Err(io::Error::other(
                    "CDR reconciliation required: incomplete run marker",
                ));
            }
        }
        match safe_file(&directory.join(STATE), effective_uid()?, false) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(64).read_to_end(&mut bytes)?;
                if bytes != CLEAN {
                    return Err(io::Error::other("CDR reconciliation required: unclean run"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && !previously_initialized => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::other(
                    "CDR reconciliation required: legacy store",
                ));
            }
            Err(_) => {
                return Err(io::Error::other(
                    "CDR reconciliation required: unsafe run marker",
                ));
            }
        }
        let state = Self {
            directory: directory.to_owned(),
        };
        state.write(DIRTY)?;
        Ok(state)
    }
    fn write(&self, value: &[u8]) -> io::Result<()> {
        let stage = self.directory.join(STAGE);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&stage)?;
        file.write_all(value)?;
        file.sync_all()?;
        fs::rename(stage, self.directory.join(STATE))?;
        File::open(&self.directory)?.sync_all()
    }
    pub(super) fn finish(&self) -> io::Result<()> {
        self.write(CLEAN)
    }
}
