use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, path::Path, str::FromStr};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Indicator {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub source: String,
    pub confidence: u8,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    pub category: String,
    pub severity: String,
    pub summary: String,
    pub created_at: String,
    pub previous_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub service: String,
    pub database: String,
    pub indicator_count: i64,
    pub event_count: i64,
    pub mode: String,
    pub telemetry: String,
}

pub fn normalize_indicator(kind: &str, value: &str) -> Result<(String, String), String> {
    let k = kind.trim().to_ascii_lowercase();
    let raw = value.trim();
    if raw.is_empty() { return Err("value cannot be empty".into()); }
    let normalized = match k.as_str() {
        "domain" => {
            let d = raw.trim_end_matches('.').to_ascii_lowercase();
            if d.len() > 253 || !d.contains('.') ||
               d.split('.').any(|label| label.is_empty() || label.len() > 63 ||
                   !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')) {
                return Err("invalid domain indicator".into());
            }
            d
        },
        "ip" => IpAddr::from_str(raw).map_err(|_| "invalid IP address".to_string())?.to_string(),
        "sha256" => {
            let h = raw.to_ascii_lowercase();
            if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("SHA-256 must be 64 hexadecimal characters".into());
            }
            h
        },
        _ => return Err("kind must be domain, ip, or sha256".into()),
    };
    Ok((k, normalized))
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|e| format!("open failed: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer).map_err(|e| format!("read failed: {e}"))?;
        if n == 0 { break; }
        hasher.update(&buffer[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub struct Store { conn: Connection }

impl Store {
    pub fn open(path: &str) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch("
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS indicators(
                id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL,
                source TEXT NOT NULL, confidence INTEGER NOT NULL,
                created_at TEXT NOT NULL, UNIQUE(kind,value)
            );
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, category TEXT NOT NULL, severity TEXT NOT NULL,
                summary TEXT NOT NULL, created_at TEXT NOT NULL,
                previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT OR IGNORE INTO settings(key,value) VALUES('mode','OBSERVE');
        ").map_err(|e| e.to_string())?;
        Ok(Self { conn })
    }

    pub fn add_indicator(&self, kind: &str, value: &str, source: &str, confidence: u8) -> Result<(), String> {
        let (kind, value) = normalize_indicator(kind, value)?;
        if confidence > 100 { return Err("confidence must be between 0 and 100".into()); }
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO indicators(kind,value,source,confidence,created_at) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(kind,value) DO UPDATE SET source=excluded.source, confidence=excluded.confidence",
            params![kind, value, source.trim(), confidence, now]
        ).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn check_indicator(&self, kind: &str, value: &str) -> Result<Option<Indicator>, String> {
        let (kind, value) = normalize_indicator(kind, value)?;
        self.conn.query_row(
            "SELECT id,kind,value,source,confidence,created_at FROM indicators WHERE kind=?1 AND value=?2",
            params![kind,value], |r| Ok(Indicator {
                id:r.get(0)?, kind:r.get(1)?, value:r.get(2)?, source:r.get(3)?,
                confidence:r.get::<_,u8>(4)?, created_at:r.get(5)?
            })
        ).optional().map_err(|e| e.to_string())
    }

    pub fn indicators(&self) -> Result<Vec<Indicator>, String> {
        let mut s = self.conn.prepare("SELECT id,kind,value,source,confidence,created_at FROM indicators ORDER BY id DESC LIMIT 500")
            .map_err(|e| e.to_string())?;
        let rows = s.query_map([], |r| Ok(Indicator {
            id:r.get(0)?, kind:r.get(1)?, value:r.get(2)?, source:r.get(3)?,
            confidence:r.get::<_,u8>(4)?, created_at:r.get(5)?
        })).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>,_>>().map_err(|e| e.to_string())
    }

    pub fn record_event(&self, category: &str, severity: &str, summary: &str) -> Result<(), String> {
        let allowed = ["info","low","medium","high","critical"];
        if !allowed.contains(&severity) { return Err("invalid severity".into()); }
        if summary.trim().is_empty() || summary.len() > 2000 { return Err("summary must be 1-2000 characters".into()); }
        let previous: String = self.conn.query_row(
            "SELECT event_hash FROM events ORDER BY id DESC LIMIT 1", [], |r| r.get(0)
        ).optional().map_err(|e| e.to_string())?.unwrap_or_else(|| "GENESIS".into());
        let created = Utc::now().to_rfc3339();
        let canonical = format!("{}|{}|{}|{}|{}", previous, category, severity, created, summary.trim());
        let hash = hex::encode(Sha256::digest(canonical.as_bytes()));
        self.conn.execute(
            "INSERT INTO events(category,severity,summary,created_at,previous_hash,event_hash) VALUES(?1,?2,?3,?4,?5,?6)",
            params![category.trim(),severity,summary.trim(),created,previous,hash]
        ).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn events(&self) -> Result<Vec<Event>, String> {
        let mut s = self.conn.prepare("SELECT id,category,severity,summary,created_at,previous_hash,event_hash FROM events ORDER BY id DESC LIMIT 200")
            .map_err(|e| e.to_string())?;
        let rows = s.query_map([], |r| Ok(Event {
            id:r.get(0)?, category:r.get(1)?, severity:r.get(2)?, summary:r.get(3)?,
            created_at:r.get(4)?, previous_hash:r.get(5)?, event_hash:r.get(6)?
        })).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>,_>>().map_err(|e| e.to_string())
    }

    pub fn set_mode(&self, mode: &str) -> Result<(), String> {
        let m = mode.to_ascii_uppercase();
        if !["OBSERVE","GUARD","DEFEND","CUSTOM"].contains(&m.as_str()) {
            return Err("mode must be OBSERVE, GUARD, DEFEND, or CUSTOM".into());
        }
        self.conn.execute("UPDATE settings SET value=?1 WHERE key='mode'", params![m])
            .map_err(|e| e.to_string())?;
        self.record_event("configuration","info",&format!("Autonomy mode set to {m}"))?;
        Ok(())
    }

    pub fn mode(&self) -> Result<String, String> {
        self.conn.query_row("SELECT value FROM settings WHERE key='mode'", [], |r| r.get(0))
            .map_err(|e| e.to_string())
    }

    pub fn status(&self) -> Result<Status, String> {
        let indicators = self.conn.query_row("SELECT COUNT(*) FROM indicators", [], |r| r.get(0)).map_err(|e| e.to_string())?;
        let events = self.conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0)).map_err(|e| e.to_string())?;
        Ok(Status { service:"KRYPTONIX local core".into(), database:"connected".into(),
            indicator_count:indicators, event_count:events, mode:self.mode()?,
            telemetry:"local-only; no endpoint agents connected".into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn normalizes_domains() {
        assert_eq!(normalize_indicator("domain","EXAMPLE.COM.").unwrap().1,"example.com");
    }
    #[test] fn rejects_bad_hash() {
        assert!(normalize_indicator("sha256","abc").is_err());
    }
    #[test] fn stores_and_finds_indicator() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = Store::open(db.to_str().unwrap()).unwrap();
        store.add_indicator("ip","192.0.2.10","unit-test",90).unwrap();
        assert!(store.check_indicator("ip","192.0.2.10").unwrap().is_some());
        assert!(store.check_indicator("ip","192.0.2.11").unwrap().is_none());
    }
    #[test] fn event_chain_links_previous_hash() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("test.db");
        let store = Store::open(db.to_str().unwrap()).unwrap();
        store.record_event("test","info","first").unwrap();
        store.record_event("test","low","second").unwrap();
        let events = store.events().unwrap();
        assert_eq!(events[0].previous_hash, events[1].event_hash);
    }
}
