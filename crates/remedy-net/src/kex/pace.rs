//! 연결 상한 — 직렬 · 연결 사이 2초 · 주소 50개 · 주소 하나에 연결 2번까지(SSH 1번) · 실행 전체 100번 ·
//! 연결 하나에 10초(간격을 기다리는 시간 · 이름 풀이를 포함한다) · 실행 전체 10분. 실행 중에 바꾸는 옵션이 없다.
//!
//! url 의 `Budget` 과 같은 규칙의 작은 사본이다 — 그것은 url 의 대상 · 'HTTP 요청' 낱말에 묶여 있어 일반화하지
//! 않았다(url 을 고치는 폭을 줄이려는 선택).

use super::report::Target;
use crate::url::policy::{wait_until, Cancel, Halt, MAX_URLS};
use remedy_sdk::i18n::Lang;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const MAX_TARGETS: usize = MAX_URLS;
pub(crate) const MAX_CONNECTIONS: u32 = 100;
/// 연결 하나의 시한 — 간격 기다림 · 이름 풀이 · 연결 · 읽기를 모두 포함한다.
pub(crate) const CONN_TIMEOUT: Duration = Duration::from_secs(10);

/// 연결 하나를 맺기 전에 묻는 자리 — 간격을 기다리고 수를 센다. 시험은 기다림을 바꿔 끼운다.
pub(crate) trait Gate: Sync {
    fn before_connect(&self, deadline: Instant, cancel: &Cancel) -> Result<(), Halt>;
    /// 끝나지 않은 대상의 지금 모양을 남긴다 — 중단되면 이것으로 보고한다.
    fn record(&self, target: &Target);
}

/// 실제 상한.
pub(crate) struct Pacer {
    interval: Duration,
    max: u32,
    run_deadline: Instant,
    lang: Lang,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    connections: u32,
    next: Option<Instant>,
    stops: Vec<String>,
    partial: Vec<Target>,
}

impl Pacer {
    pub(crate) fn with(interval: Duration, max: u32, run_deadline: Instant, lang: Lang) -> Pacer {
        Pacer {
            interval,
            max,
            run_deadline,
            lang,
            state: Mutex::new(State::default()),
        }
    }

    pub(crate) fn run_deadline(&self) -> Instant {
        self.run_deadline
    }

    /// 맡은 연결 수 — 연결하지 못하고 끝난 것도 센다.
    pub(crate) fn connections(&self) -> u32 {
        self.lock().connections
    }

    pub(crate) fn stops(&self) -> Vec<String> {
        self.lock().stops.clone()
    }

    pub(crate) fn partial(&self) -> Vec<Target> {
        self.lock().partial.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl Gate for Pacer {
    fn before_connect(&self, deadline: Instant, cancel: &Cancel) -> Result<(), Halt> {
        let next = {
            let mut s = self.lock();
            if cancel.is_set() {
                return Err(Halt::Cancelled);
            }
            if Instant::now() >= self.run_deadline {
                return Err(Halt::RunDeadline);
            }
            if s.connections >= self.max {
                let why = self.lang.pick(
                    format!("연결 {}회", self.max),
                    format!("{} connections", self.max),
                );
                if !s.stops.contains(&why) {
                    s.stops.push(why);
                }
                return Err(Halt::Limit);
            }
            s.next
        };
        // 기다리는 동안 자물쇠를 쥐지 않는다 — 중단된 실행이 부분 결과를 읽을 수 있어야 한다.
        if let Some(next) = next {
            wait_until(next, deadline, self.run_deadline, cancel)?;
        }
        let mut s = self.lock();
        s.next = Some(Instant::now() + self.interval);
        s.connections += 1;
        Ok(())
    }

    fn record(&self, target: &Target) {
        let mut s = self.lock();
        match s.partial.iter_mut().find(|t| t.id == target.id) {
            Some(slot) => *slot = target.clone(),
            None => s.partial.push(target.clone()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_are_spaced_and_capped() {
        let far = Instant::now() + Duration::from_secs(60);
        let p = Pacer::with(Duration::from_millis(200), 3, far, Lang::Ko);
        let c = Cancel::default();
        let start = Instant::now();
        for _ in 0..3 {
            p.before_connect(far, &c).unwrap();
        }
        assert!(
            start.elapsed() >= Duration::from_millis(400),
            "간격을 지키지 않았다"
        );
        assert_eq!(p.before_connect(far, &c), Err(Halt::Limit));
        assert_eq!(p.connections(), 3);
        assert_eq!(p.stops(), vec!["연결 3회".to_string()]);
    }

    #[test]
    fn waiting_counts_against_the_connection_deadline() {
        let far = Instant::now() + Duration::from_secs(60);
        let p = Pacer::with(Duration::from_secs(5), 10, far, Lang::En);
        let c = Cancel::default();
        p.before_connect(far, &c).unwrap();
        let start = Instant::now();
        let short = Instant::now() + Duration::from_millis(150);
        assert_eq!(p.before_connect(short, &c), Err(Halt::UrlDeadline));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(p.connections(), 1, "맺지 않은 연결을 셌다");
        c.set();
        assert_eq!(p.before_connect(far, &c), Err(Halt::Cancelled));
    }
}
