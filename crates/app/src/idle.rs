//! Automatic lock of the hosts file after inactivity. The counter is in the backend: it survives an
//! interface reload and sees the keys from the Windows hook, which do not reach the window.

use std::time::{Duration, Instant, SystemTime};

use tauri::{AppHandle, Manager, State};

use crate::state::AppState;

pub struct Activity {
    mono: Instant,
    wall: SystemTime,
}

impl Activity {
    pub fn now() -> Self {
        Self {
            mono: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// The longer of the times by the monotonic and the wall clock (on Linux the monotonic one
    /// stands still during suspend); a wall clock set back counts as 0.
    pub fn idle_for(&self) -> Duration {
        let mono = self.mono.elapsed();
        let wall = SystemTime::now()
            .duration_since(self.wall)
            .unwrap_or(Duration::ZERO);
        mono.max(wall)
    }
}

/// Whether after `idle` of inactivity with the `minutes` setting the file has to be locked.
pub fn should_lock(minutes: u16, idle: Duration) -> bool {
    minutes > 0 && idle >= Duration::from_secs(u64::from(minutes) * 60)
}

/// Task checking every 5 s whether the idle time has passed.
pub fn spawn(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let state = app.state::<AppState>();
            // Abandoned unlock steps expire also with the file locked.
            crate::mfa::expire(&state);
            crate::hwkey::expire(&state);
            // Lock taken: we skip this round. No document: the file is already locked.
            let minutes = match state.inner.try_lock() {
                Ok(g) => g.as_ref().map(|u| u.doc.settings.auto_lock_minutes),
                Err(_) => continue,
            };
            let Some(minutes) = minutes else { continue };
            let idle = state.activity.lock().expect("activity").idle_for();
            if should_lock(minutes, idle) {
                crate::commands::lock_all(&app, &state, "hosts file locked (inactivity)").await;
            }
        }
    });
}

/// The interface reports activity (keyboard, mouse in the program window).
#[tauri::command]
pub fn user_activity(state: State<'_, AppState>) {
    state.touch_activity();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_threshold() {
        assert!(!should_lock(0, Duration::from_secs(36000)));
        assert!(!should_lock(5, Duration::from_secs(299)));
        assert!(should_lock(5, Duration::from_secs(300)));
    }

    #[test]
    fn fresh_activity_is_not_idle() {
        assert!(Activity::now().idle_for() < Duration::from_secs(5));
    }
}
