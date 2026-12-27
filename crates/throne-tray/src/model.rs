use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
use throne_core::{redact_public_text, HourlyRunStatus, StatusSnapshot};

pub const INTERVAL: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Health {
    Healthy,
    Degraded,
    NoNetwork,
    Empty,
    Checking,
}

impl Health {
    fn label(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::NoNetwork => "No network",
            Self::Empty => "No data",
            Self::Checking => "Checking…",
        }
    }

    pub fn rgba(self) -> [u8; 32 * 32 * 4] {
        let color = match self {
            Self::Healthy => [25, 173, 102],
            Self::Degraded => [232, 153, 30],
            Self::NoNetwork => [224, 59, 73],
            Self::Empty => [100, 116, 139],
            Self::Checking => [45, 122, 224],
        };
        let mut pixels = [0; 4096];
        for (i, p) in pixels.chunks_exact_mut(4).enumerate() {
            let (x, y) = (i % 32, i / 32);
            let d = ((x as f32 - 15.5).powi(2) + (y as f32 - 15.5).powi(2)).sqrt();
            if d <= 15.5 {
                // Three signal bars stay legible at notification-area scale.
                let bar = (8..12).contains(&x) && y >= 17
                    || (14..18).contains(&x) && y >= 12
                    || (20..24).contains(&x) && y >= 7;
                p[..3].copy_from_slice(if bar && y < 23 { &[255; 3] } else { &color });
                p[3] = ((16.0 - d).min(1.0) * 255.0) as u8;
            }
        }
        pixels
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Check,
    Toggle,
    Dashboard,
    Doctor,
    Folder,
    Quit,
}

#[derive(Debug)]
pub enum Item {
    Label(String),
    Separator,
    Command(Action, &'static str, bool, bool),
}

pub struct TrayViewModel {
    pub health: Health,
    pub summary: String,
    pub items: Vec<Item>,
}

impl TrayViewModel {
    pub fn build(
        snapshot: &StatusSnapshot,
        controller: &TrayController,
        notice: Option<&str>,
    ) -> Self {
        let busy = controller.busy();
        let health = if busy {
            Health::Checking
        } else {
            match snapshot.status {
                HourlyRunStatus::Ok => Health::Healthy,
                HourlyRunStatus::Degraded => Health::Degraded,
                HourlyRunStatus::NoNetwork => Health::NoNetwork,
                HourlyRunStatus::Empty => Health::Empty,
            }
        };
        let mut summary = health.label().to_string();
        let mut nodes = Vec::new();
        if snapshot.status != HourlyRunStatus::Empty {
            let (alive, tested) = snapshot
                .last_summary
                .as_ref()
                .map(|s| (s.alive_count, s.tested_count))
                .unwrap_or_else(|| {
                    (
                        snapshot.nodes.iter().filter(|n| n.alive).count(),
                        snapshot.nodes.len(),
                    )
                });
            summary.push_str(&format!(" · {alive}/{tested} alive"));
            if snapshot.status == HourlyRunStatus::Ok {
                for (i, node) in snapshot
                    .top_nodes
                    .iter()
                    .filter(|n| n.alive)
                    .take(3)
                    .enumerate()
                {
                    let speed = node
                        .dl_mbps
                        .map(|n| format!("{n:.0} Mbps"))
                        .unwrap_or_else(|| "—".into());
                    if i == 0 && node.dl_mbps.is_some() {
                        summary.push_str(&format!(" · Best {speed}"));
                    }
                    let name: String = redact_public_text(&node.name).chars().take(36).collect();
                    nodes.push(Item::Label(format!(
                        "{}. {} · UDP {} · {speed}",
                        i + 1,
                        name,
                        node.udp_grade
                    )));
                }
            }
        }
        if controller.quitting {
            summary = "Quitting when the current operation finishes".into();
        }
        let mut items = vec![Item::Label(summary.clone())];
        if snapshot.throne_process.gui_stale {
            items.push(Item::Label("Throne GUI stale — restart Throne".into()));
        }
        if let Some(message) = notice {
            items.push(Item::Label(redact_public_text(message)));
        }
        if !nodes.is_empty() {
            items.push(Item::Separator);
            items.extend(nodes);
        }
        items.extend([
            Item::Separator,
            Item::Command(Action::Check, "Check Now", !busy, false),
            Item::Command(
                Action::Toggle,
                "Auto-check every 60m",
                true,
                controller.next.is_some(),
            ),
            Item::Separator,
            Item::Command(Action::Dashboard, "Open Status Dashboard", !busy, false),
            Item::Command(Action::Doctor, "Run Doctor", !busy, false),
            Item::Command(Action::Folder, "Open Output Folder", true, false),
            Item::Separator,
            Item::Command(Action::Quit, "Quit", true, false),
        ]);
        Self {
            health,
            summary,
            items,
        }
    }
}

#[derive(Default)]
pub struct TrayController {
    pub next: Option<Instant>,
    pub quitting: bool,
    in_flight: Arc<AtomicBool>,
}

pub struct Permit(Arc<AtomicBool>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl TrayController {
    pub fn busy(&self) -> bool {
        self.in_flight.load(Ordering::Acquire)
    }

    pub fn begin(&self) -> Option<Permit> {
        self.in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Permit(self.in_flight.clone()))
    }

    pub fn toggle(&mut self, now: Instant) {
        self.next = self.next.is_none().then_some(now + INTERVAL);
    }

    pub fn due(&mut self, now: Instant) -> bool {
        if self.next.is_some_and(|t| now >= t) {
            // Coalesce missed periods after sleep. Never queue another active check.
            self.next = Some(now + INTERVAL);
            return !self.busy();
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use throne_core::{
        collect_status_with_context, ProxyProtocol, StatusNodeRow, ThroneProcessInfo, UdpGrade,
    };

    fn fixture() -> StatusSnapshot {
        let dir = std::env::temp_dir().join(format!("tray-model-empty-{}", std::process::id()));
        collect_status_with_context(
            Some(&dir),
            "",
            Some(ThroneProcessInfo::default()),
            None,
            None,
        )
    }

    #[test]
    fn icons_match_status_and_busy_takes_precedence() {
        let mut s = fixture();
        let c = TrayController::default();
        for (status, health, color) in [
            (HourlyRunStatus::Ok, Health::Healthy, [25, 173, 102]),
            (HourlyRunStatus::Degraded, Health::Degraded, [232, 153, 30]),
            (HourlyRunStatus::NoNetwork, Health::NoNetwork, [224, 59, 73]),
            (HourlyRunStatus::Empty, Health::Empty, [100, 116, 139]),
        ] {
            s.status = status;
            let v = TrayViewModel::build(&s, &c, None);
            assert_eq!(v.health, health);
            let icon = v.health.rgba();
            assert_eq!(icon[3], 0);
            let offset = (16 * 32 + 6) * 4;
            assert_eq!(icon[offset..offset + 3], color);
            let _guard = c.begin().unwrap();
            let checking = TrayViewModel::build(&s, &c, None);
            assert_eq!(checking.health, Health::Checking);
            assert_eq!(checking.health.rgba()[offset..offset + 3], [45, 122, 224]);
            assert!(checking
                .items
                .iter()
                .any(|i| matches!(i, Item::Command(Action::Check, "Check Now", false, _))));
        }
    }

    #[test]
    fn menu_limits_ranked_rows_and_redacts_before_clipping() {
        let mut s = fixture();
        s.status = HourlyRunStatus::Ok;
        s.throne_process.gui_stale = true;
        for id in 1..=5 {
            s.top_nodes.push(StatusNodeRow {
                id,
                name: format!("North {id} 203.0.113.8\t{}://hidden", "test"),
                protocol: ProxyProtocol::Vless,
                alive: id < 5,
                dl_mbps: Some(118.0),
                https_avg_ms: None,
                udp_loss_pct: None,
                udp_jitter_ms: None,
                udp_grade: UdpGrade::A,
                exit_country: String::new(),
                last_alive_at: None,
            });
        }
        s.nodes = s.top_nodes.clone();
        let mut c = TrayController::default();
        c.toggle(Instant::now());
        let v = TrayViewModel::build(&s, &c, None);
        assert_eq!(v.summary, "Healthy · 4/5 alive · Best 118 Mbps");
        let text = format!("{:?}", v.items);
        assert_eq!(text.matches("UDP A").count(), 3);
        assert!(text.contains("GUI stale"));
        assert!(!text.contains("203.0.") && !text.contains("://"));
        assert!(v
            .items
            .iter()
            .any(|i| matches!(i, Item::Command(Action::Toggle, _, true, true))));
        s.throne_process.gui_stale = false;
        s.status = HourlyRunStatus::NoNetwork;
        let v = TrayViewModel::build(&s, &c, None);
        assert!(!v.summary.contains("Best"));
        assert!(!format!("{:?}", v.items).contains("GUI stale"));
    }

    #[test]
    fn schedule_is_opt_in_skips_busy_ticks_and_coalesces_sleep() {
        let mut c = TrayController::default();
        let now = Instant::now();
        assert!(!c.due(now));
        c.toggle(now);
        assert!(!c.due(now + INTERVAL - Duration::from_secs(1)));
        let permit = c.begin().unwrap();
        assert!(c.begin().is_none());
        assert!(!c.due(now + INTERVAL));
        drop(permit);
        assert!(c.due(now + INTERVAL * 5));
        assert!(!c.due(now + INTERVAL * 5));
        c.toggle(now);
        assert!(!c.due(now + INTERVAL * 7));
        assert!(c.begin().is_some());
    }

    #[test]
    fn quitting_overrides_busy_tooltip() {
        let mut c = TrayController::default();
        let _permit = c.begin().unwrap();
        c.quitting = true;
        let view = TrayViewModel::build(&fixture(), &c, None);
        assert!(view.summary.starts_with("Quitting"));
        assert!(!view.summary.contains("Checking"));
    }

    #[test]
    fn concurrent_clicks_admit_one_worker() {
        let c = TrayController::default();
        let permits = std::thread::scope(|scope| {
            (0..12)
                .map(|_| scope.spawn(|| c.begin()))
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(permits.len(), 1);
        drop(permits);
        assert!(!c.busy());
    }
}
