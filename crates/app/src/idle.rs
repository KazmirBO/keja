//! Automatic lock of the hosts file after inactivity. The counter is in the backend: it survives an
//! interface reload and sees the keys from the Windows hook, which do not reach the window.

use std::time::{Duration, Instant, SystemTime};

use tauri::{AppHandle, Manager};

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
            if overdue(&state) {
                lock(&app).await;
            }
        }
    });
}

/// Whether the file is open longer without activity than the settings allow. `false` when the file
/// is locked already or in use at this moment (the next check comes soon).
fn overdue(state: &AppState) -> bool {
    let minutes = match state.inner.try_lock() {
        Ok(g) => g.as_ref().map(|u| u.doc.settings.auto_lock_minutes),
        Err(_) => None,
    };
    minutes.is_some_and(|m| should_lock(m, state.activity.lock().expect("activity").idle_for()))
}

async fn lock(app: &AppHandle) {
    let state = app.state::<AppState>();
    crate::commands::lock_all(app, &state, "hosts file locked (inactivity)").await;
}

/// The user has just used the program. When the time has already passed, the file is locked instead:
/// after waking the computer up the first mouse move often comes before the periodic check and
/// would hide the hours of sleep.
pub fn activity(app: &AppHandle) {
    let state = app.state::<AppState>();
    if overdue(&state) {
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            // Two events in a row must not lock twice (a lock closes the sessions and is logged).
            if overdue(&app.state::<AppState>()) {
                lock(&app).await;
            }
        });
    } else {
        state.touch_activity();
    }
}

/// The user has just done something outside the program window (touched a security key). It never
/// hides a time that has already passed: the periodic check locks the file then. The caller must not
/// hold the document lock.
pub fn touch(state: &AppState) {
    if !overdue(state) {
        state.touch_activity();
    }
}

/// The interface reports activity (keyboard, mouse in the program window).
#[tauri::command]
pub fn user_activity(app: AppHandle) {
    activity(&app);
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

    #[tokio::test]
    async fn a_touch_of_a_key_counts_unless_the_time_has_passed() {
        let dir = std::env::temp_dir().join(format!("keja-idle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts.mrm");
        let mut doc = model::Document::default();
        doc.settings.auto_lock_minutes = 5;
        let kdf = vault::KdfParams::FAST_FOR_TESTS;
        let vault = vault::Vault::create(&path, "main-pass", kdf, &doc).unwrap();
        let state = AppState::new(path);
        *state.inner.lock().await = Some(crate::state::Unlocked { vault, doc });
        let idle_since = |secs: u64| {
            *state.activity.lock().unwrap() = Activity {
                mono: Instant::now(),
                wall: SystemTime::now() - Duration::from_secs(secs),
            };
            touch(&state);
            state.activity.lock().unwrap().idle_for()
        };
        assert!(idle_since(200) < Duration::from_secs(100));
        // E.g. a key window left open while the computer slept: the file still gets locked.
        assert!(idle_since(400) >= Duration::from_secs(400));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fresh_activity_is_not_idle() {
        assert!(Activity::now().idle_for() < Duration::from_secs(5));
    }
}
