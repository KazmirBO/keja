//! One attempt to connect a session: it ends early when the tab is closed while connecting
//! (`cancel_connect`) or the interface is reloaded. Without this the connection would go on for a
//! tab nobody sees: a host key question, a request to touch the key of the agent, the port forwards
//! and the command after login.

use std::future::Future;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tauri::{AppHandle, Manager, State};
use uuid::Uuid;

use crate::state::AppState;

/// How often a waiting operation checks whether the attempt is over.
const CHECK_EVERY: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, Copy)]
pub(crate) struct Attempt {
    /// Given by the interface; `None` for a caller that cannot cancel.
    id: Option<Uuid>,
    /// The reload counter from the start of the attempt.
    reloads: u64,
}

/// Holds the attempt in `AppState::attempts` while the connecting command runs.
pub(crate) struct Running<'a> {
    state: &'a AppState,
    id: Option<Uuid>,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.state.attempts.lock().expect("attempts").remove(&id);
        }
    }
}

impl Attempt {
    /// Must be called before the first `await` of the command: a reload while waiting for the
    /// document lock would escape the later checks otherwise.
    pub fn begin(state: &AppState, id: Option<Uuid>) -> (Self, Running<'_>) {
        if let Some(id) = id {
            state.attempts.lock().expect("attempts").insert(id);
        }
        let attempt = Self {
            id,
            reloads: state.reloads.load(Ordering::SeqCst),
        };
        (attempt, Running { state, id })
    }

    /// Whether nobody waits for the session any more.
    pub fn over(self, state: &AppState) -> bool {
        state.reloads.load(Ordering::SeqCst) != self.reloads
            || self
                .id
                .is_some_and(|id| !state.attempts.lock().expect("attempts").contains(&id))
    }

    /// Ends when the attempt is over.
    pub async fn ended(self, app: AppHandle) {
        self.wait(&app.state::<AppState>()).await;
    }

    async fn wait(self, state: &AppState) {
        while !self.over(state) {
            tokio::time::sleep(CHECK_EVERY).await;
        }
    }

    /// Waits for `work`, but drops it when the attempt is over. `who` names the session in the log.
    pub async fn run<F: Future>(
        self,
        state: &AppState,
        who: &str,
        work: F,
    ) -> Result<F::Output, String> {
        tokio::select! {
            biased;
            out = work => Ok(out),
            () = self.wait(state) => {
                state.log(format!("{who}: connecting cancelled"));
                Err(lang::pick("Connecting was cancelled.", "Łączenie zostało anulowane.").into())
            }
        }
    }
}

/// The tab was closed while connecting.
#[tauri::command]
pub fn cancel_connect(state: State<'_, AppState>, attempt: Uuid) {
    state.attempts.lock().expect("attempts").remove(&attempt);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_cancelled_attempt_drops_the_work() {
        let dir = std::env::temp_dir().join(format!("keja-attempt-{}", Uuid::new_v4()));
        let state = AppState::new(dir.clone());
        let id = Uuid::new_v4();
        let (attempt, running) = Attempt::begin(&state, Some(id));
        assert!(!attempt.over(&state));
        assert_eq!(attempt.run(&state, "h", async { 7 }).await, Ok(7));
        state.attempts.lock().unwrap().remove(&id);
        let forever = std::future::pending::<()>();
        let run = attempt.run(&state, "h", forever);
        let got = tokio::time::timeout(Duration::from_secs(5), run).await;
        assert!(got.expect("the attempt ends").is_err());
        drop(running);

        // Without an identifier only a reload ends it.
        let (attempt, _running) = Attempt::begin(&state, None);
        assert!(!attempt.over(&state));
        state.reloads.fetch_add(1, Ordering::SeqCst);
        assert!(attempt.over(&state));
        let _ = std::fs::remove_dir_all(dir);
    }
}
