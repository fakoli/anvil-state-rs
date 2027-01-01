//! Real SQLite fixtures shared by the frontier scanner and loopback SSE tests.

use rusqlite::Connection;

const MIB: u32 = 1024 * 1024;
pub const LIMIT: u32 = 64 * MIB;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ScanCase {
    UnderLimits,
    LargeDatabase,
    LargeWal,
}

impl ScanCase {
    pub const ALL: [Self; 3] = [Self::UnderLimits, Self::LargeDatabase, Self::LargeWal];

    pub fn name(self) -> &'static str {
        match self {
            Self::UnderLimits => "last_writer_close_under_limits",
            Self::LargeDatabase => "over_64mib_logical_db",
            Self::LargeWal => "over_64mib_committed_wal",
        }
    }

    pub fn prepare(self, writer: &Connection) -> rusqlite::Result<()> {
        writer.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=0")?;
        if self != Self::UnderLimits {
            writer.execute_batch("CREATE TABLE sse_padding(payload BLOB)")?;
            let bytes = if self == Self::LargeDatabase {
                LIMIT
            } else {
                MIB
            };
            writer.execute("INSERT INTO sse_padding VALUES(zeroblob(?1))", [bytes])?;
        }
        checkpoint(writer, "TRUNCATE")
    }

    /// Rewriting one MiB at a time grows the committed WAL without growing the DB.
    pub fn grow_wal(self, writer: &Connection) -> rusqlite::Result<()> {
        if self == Self::LargeWal {
            for byte in 1..=70u8 {
                writer.execute(
                    "UPDATE sse_padding SET payload=?1",
                    [vec![byte; MIB as usize]],
                )?;
            }
        }
        Ok(())
    }

    pub fn sizes(self, writer: &Connection) -> rusqlite::Result<(u32, u32)> {
        let pages: u32 = writer.query_row("PRAGMA page_count", [], |row| row.get(0))?;
        let page_size: u32 = writer.query_row("PRAGMA page_size", [], |row| row.get(0))?;
        // NOOP returns SQLite's committed frame count without checkpointing.
        // A WAL can contain spare space or uncommitted frames past this point.
        let frames: u32 = writer.query_row("PRAGMA wal_checkpoint(NOOP)", [], |row| row.get(1))?;
        let database = pages * page_size;
        let wal = 32 + frames * (24 + page_size);
        assert!(pages > 0 && frames > 0);
        assert_eq!(database > LIMIT, self == Self::LargeDatabase);
        assert_eq!(wal > LIMIT, self == Self::LargeWal);
        if self == Self::LargeWal {
            assert!(database <= 4 * MIB);
        }
        Ok((database, wal))
    }
}

pub fn checkpoint(writer: &Connection, mode: &str) -> rusqlite::Result<()> {
    let (busy, frames, copied): (u32, u32, u32) =
        writer.query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    assert_eq!(busy, 0, "{mode} was blocked");
    assert_eq!(copied, frames, "{mode} incomplete");
    if mode == "TRUNCATE" {
        assert_eq!(frames, 0);
    }
    Ok(())
}
