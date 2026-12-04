use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::{Transaction, TransactionBehavior, params};
use url::Url;

use super::{IngestStats, Store, insert_candidates, write_checkpoint};
use crate::crawl::{Item, Kind, Outcome, Task};

const LEASE_MS: i64 = 120_000;
const READY_QUEUE: &str = "
    FROM active_crawl_hosts active
    JOIN crawl_hosts hosts ON hosts.host = active.host
    JOIN crawl_queue queued ON queued.url = (
        SELECT url FROM crawl_queue
        WHERE host = active.host AND due_ms IS NOT NULL
        ORDER BY due_ms, url LIMIT 1
    )";

impl Store {
    pub(crate) fn set_crawl_seeds(&mut self, seeds: &[Item]) -> Result<()> {
        self.connection.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS active_crawl_hosts(host TEXT PRIMARY KEY) WITHOUT ROWID;",
        )?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM active_crawl_hosts", [])?;
        {
            let mut activate = transaction
                .prepare_cached("INSERT OR IGNORE INTO active_crawl_hosts(host) VALUES (?1)")?;
            let mut host = transaction
                .prepare_cached("INSERT OR IGNORE INTO crawl_hosts(host) VALUES (?1)")?;
            for seed in seeds {
                let key = seed.url.host_str().context("URL awal tanpa hostname")?;
                activate.execute([key])?;
                host.execute([key])?;
            }
        }
        enqueue(&transaction, seeds, Utc::now().timestamp_millis())?;
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn next_crawl_due(&self) -> Result<Option<i64>> {
        let sql = format!("SELECT MIN(MAX(hosts.ready_ms, queued.due_ms)) {READY_QUEUE}");
        Ok(self.connection.query_row(&sql, [], |row| row.get(0))?)
    }

    pub(crate) fn claim_crawl_tasks(&mut self, now: i64, limit: usize) -> Result<Vec<Task>> {
        if limit == 0 || self.next_crawl_due()?.is_none_or(|due| due > now) {
            return Ok(Vec::new());
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let tasks = {
            let sql = format!(
                "SELECT queued.url, queued.sitemap, queued.periodic, queued.attempts
                {READY_QUEUE} WHERE hosts.ready_ms <= ?1 AND queued.due_ms <= ?1
                ORDER BY queued.due_ms, queued.url LIMIT ?2"
            );
            let mut query = transaction.prepare_cached(&sql)?;
            let rows = query.query_map(params![now, i64::try_from(limit)?], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, u32>(3)?,
                ))
            })?;
            let lease_until = now + LEASE_MS;
            let mut tasks = Vec::with_capacity(limit);
            let mut lease = transaction
                .prepare_cached("UPDATE crawl_hosts SET ready_ms = ?2 WHERE host = ?1")?;
            for row in rows {
                let (url, sitemap, periodic, attempts) = row?;
                let url = Url::parse(&url).context("URL antrean crawler rusak")?;
                lease.execute(params![url.host_str(), lease_until])?;
                tasks.push(Task {
                    item: Item {
                        url,
                        kind: if sitemap { Kind::Sitemap } else { Kind::Page },
                        periodic,
                    },
                    attempts,
                    lease_until,
                });
            }
            tasks
        };
        transaction.commit()?;
        Ok(tasks)
    }

    pub(crate) fn finish_crawl_task(
        &mut self,
        task: &Task,
        outcome: &Outcome,
    ) -> Result<Option<IngestStats>> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let claimed = transaction.execute(
            "UPDATE crawl_hosts SET ready_ms = ?3 WHERE host = ?1 AND ready_ms = ?2",
            params![
                task.item.url.host_str(),
                task.lease_until,
                outcome.host_ready
            ],
        )?;
        if claimed == 0 {
            return Ok(None);
        }
        let stats = insert_candidates(&transaction, &outcome.candidates)?;
        let now = Utc::now().timestamp_millis();
        enqueue(&transaction, &outcome.enqueue, now)?;
        if let Some((key, value)) = &outcome.checkpoint {
            write_checkpoint(&transaction, key, value)?;
        }
        transaction.execute(
            "UPDATE crawl_queue SET due_ms = ?2, attempts = ?3 WHERE url = ?1",
            params![task.item.url.as_str(), outcome.next_at, outcome.attempts],
        )?;
        transaction.commit()?;
        Ok(Some(stats))
    }
}

fn enqueue(transaction: &Transaction<'_>, items: &[Item], now: i64) -> Result<()> {
    let mut insert = transaction.prepare_cached(
        "INSERT INTO crawl_queue(url, host, sitemap, periodic, due_ms) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(url) DO UPDATE SET
            periodic = 1, sitemap = MAX(crawl_queue.sitemap, excluded.sitemap),
            due_ms = COALESCE(crawl_queue.due_ms, excluded.due_ms)
         WHERE excluded.periodic = 1 AND crawl_queue.periodic = 0",
    )?;
    for item in items {
        insert.execute(params![
            item.url.as_str(),
            item.url.host_str(),
            item.kind == Kind::Sitemap,
            item.periodic,
            now
        ])?;
    }
    Ok(())
}
