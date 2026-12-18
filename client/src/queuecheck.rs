//! Startup checks the built-in actors and workflows make on the queues they
//! need: a missing queue, or one with the wrong settings, would otherwise
//! fail silently (wakes never arrive, or commands are dropped).

use crate::{Client, Error};

/// Whether subject pattern `pattern` matches every subject `wanted` (also a
/// pattern) matches: tokens are literals, `*` (one token) or a final `>`.
pub(crate) fn pattern_covers(pattern: &str, wanted: &str) -> bool {
    let p: Vec<&str> = pattern.split('.').collect();
    let w: Vec<&str> = wanted.split('.').collect();
    for (i, pt) in p.iter().enumerate() {
        if *pt == ">" {
            return i < w.len();
        }
        let Some(wt) = w.get(i) else { return false };
        if *wt == ">" {
            return false;
        }
        if *pt != "*" && (pt != wt || *wt == "*") {
            return false;
        }
    }
    p.len() == w.len()
}

/// Errs unless queue `name` exists, collects `subjects`, and has
/// `latest_per_subject` set as given. `what` names who needs it.
pub(crate) async fn check_queue_for(
    client: &Client,
    name: &str,
    subjects: &str,
    latest_per_subject: bool,
    what: &str,
) -> Result<(), Error> {
    let lps = if latest_per_subject { " --latest-per-subject" } else { "" };
    let create = format!("ldp admin queue create {name} -n <namespace> --subjects '{subjects}'{lps}");
    let queues = client.list_queues().await?;
    let Some(q) = queues.iter().find(|q| q.name == name) else {
        return Err(Error::Invalid(format!("{what} need queue '{name}', which does not exist: `{create}`")));
    };
    if !q.subjects.iter().any(|s| pattern_covers(s, subjects)) {
        return Err(Error::Invalid(format!(
            "{what} need queue '{name}' to collect '{subjects}', but it collects {:?}: `{create}`",
            q.subjects
        )));
    }
    if q.latest_per_subject != latest_per_subject {
        let why = if latest_per_subject {
            "must keep only the latest message per subject (latest_per_subject)"
        } else {
            "must keep every message (not latest_per_subject, which would drop commands)"
        };
        return Err(Error::Invalid(format!("{what}: queue '{name}' {why}; recreate it: `{create}`")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::pattern_covers;

    #[test]
    fn covers() {
        assert!(pattern_covers("wf.v1.wake.>", "wf.v1.wake.>"));
        assert!(pattern_covers("wf.>", "wf.v1.wake.>"));
        assert!(pattern_covers(">", "wf.v1.wake.>"));
        assert!(pattern_covers("wf.*.wake.>", "wf.v1.wake.>"));
        assert!(!pattern_covers("wf.v1.wake.order.>", "wf.v1.wake.>"));
        assert!(!pattern_covers("wf.v1.wake.*", "wf.v1.wake.>"));
        assert!(!pattern_covers("wf.v2.wake.>", "wf.v1.wake.>"));
        assert!(!pattern_covers("wf.v1.wake", "wf.v1.wake.>"));
    }
}
