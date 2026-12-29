//! TCP member selection ends when a dial succeeds or a protocol takes the client.
use super::{
    CancellationToken, DispatchGuard, GroupOutbound, GroupStrategy, OutboundProxy, Route,
    relay_success,
};
use crate::common::stream::BoxStream;
use crate::engine::config::group_options::MAX_GROUP_DEPTH;
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{TargetAddr, tcp};
use std::io::{self, ErrorKind};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_ATTEMPTS: usize = 5;
pub(super) const RETRY_WINDOW: Duration = Duration::from_secs(5);

// Only an exhausted automatic group can return the untouched client to its
// caller. An error after handing off a stream is always terminal.
enum Progress {
    Complete,
    Exhausted(BoxStream),
}

struct RetryBudget {
    target: TargetAddr,
    connection: Option<Arc<TrackedConnection>>,
    cancel: CancellationToken,
    attempted: Vec<String>,
    failures: usize,
    attempt_limit: usize,
    end: Instant,
    last: Option<Error>,
}

impl RetryBudget {
    fn exhausted(&mut self) -> Error {
        self.last
            .take()
            .unwrap_or_else(|| io::Error::from(ErrorKind::TimedOut).into())
    }

    fn check(&self) -> Result<()> {
        tcp::check_cancelled(&self.cancel)
    }

    fn stopped(&self) -> bool {
        // Bound traversal of many shared, already exhausted subgroups as well
        // as the number of actual dials. Always allow the very first dial.
        self.failures >= self.attempt_limit
            || self.attempted.len() >= self.attempt_limit * MAX_GROUP_DEPTH
            || (self.failures != 0 && Instant::now() >= self.end)
    }

    fn dispatch(&mut self, proxy: &dyn OutboundProxy, inbound: BoxStream) -> Result<Progress> {
        if let Some(child) = proxy.as_group() {
            return child.relay_policy(inbound, self);
        }
        proxy.relay_tcp_with_connection(inbound, self.target.clone(), self.connection.clone())?;
        Ok(Progress::Complete)
    }
}

impl GroupOutbound {
    pub(super) fn attempt_limit(&self) -> usize {
        // A declared chain has up to eight entries. Nested groups still
        // share the one outer budget and deadline.
        if self.passive { 8 } else { MAX_ATTEMPTS }
    }

    pub(super) fn relay_until(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<Arc<TrackedConnection>>,
        end: Instant,
    ) -> Result<()> {
        let mut budget = RetryBudget {
            target,
            cancel: cancellation_for(connection.as_ref()),
            connection,
            attempted: Vec::new(),
            failures: 0,
            attempt_limit: self.attempt_limit(),
            end,
            last: None,
        };
        match self.relay_policy(inbound, &mut budget)? {
            Progress::Complete => Ok(()),
            Progress::Exhausted(_) => Err(budget.exhausted()),
        }
    }

    fn relay_policy(&self, inbound: BoxStream, budget: &mut RetryBudget) -> Result<Progress> {
        let _guard = DispatchGuard::enter(self)?;
        budget.check()?;
        if let Some(dialer) = self.tcp_dialer() {
            tcp::relay(
                dialer,
                inbound,
                &budget.target,
                budget.connection.clone(),
                || self.tracker.clone(),
                false,
            )?;
            return Ok(Progress::Complete);
        }
        if self.smart.is_some()
            || matches!(
                self.strategy,
                GroupStrategy::Fallback | GroupStrategy::UrlTest
            )
        {
            return self.relay_candidates(inbound, budget);
        }
        // A selector or affinity policy commits to one path. Its selected
        // automatic child can still try other members within that path.
        let proxy = self.resolved_for(Some(&budget.target))?;
        if budget.stopped() || budget.attempted.iter().any(|tag| tag == proxy.tag()) {
            return Err(budget.exhausted());
        }
        let outcome = self
            .dial
            .try_scope(|| budget.dispatch(proxy.as_ref(), inbound))
            .and_then(|progress| match progress {
                Progress::Complete => Ok(()),
                Progress::Exhausted(_) => Err(budget.exhausted()),
            });
        self.if_current(proxy.tag(), &proxy, || {
            self.record_relay_outcome(proxy.tag(), &outcome, budget.connection.as_deref())
        });
        outcome.map(|()| Progress::Complete)
    }

    fn relay_candidates(
        &self,
        mut inbound: BoxStream,
        budget: &mut RetryBudget,
    ) -> Result<Progress> {
        let smart = self
            .smart
            .as_deref()
            .map(|smart| (smart, Route::new(&budget.target, false)));
        loop {
            budget.check()?;
            if budget.stopped() {
                return Ok(Progress::Exhausted(inbound));
            }
            let choice = if let Some((smart, route)) = smart {
                smart.choose_excluding(self, Some(route), Instant::now(), &budget.attempted)
            } else {
                self.tcp_member(Some(&budget.target), &budget.attempted)
            };
            let (index, proxy) = match choice {
                Ok(choice) => choice,
                Err(_) if budget.last.is_some() => return Ok(Progress::Exhausted(inbound)),
                Err(error) => return Err(error),
            };
            let tag = &self.members[index];
            let score = smart.map(|(smart, route)| (smart, index, route));
            budget.check()?;
            if budget.stopped() {
                return Ok(Progress::Exhausted(inbound));
            }
            let _active = score.map(|(smart, index, _)| smart.start_relay(index));
            let failed = || {
                self.if_current(tag, &proxy, || {
                    if let Some((smart, index, route)) = score {
                        smart.report(index, route, false, Instant::now());
                    } else {
                        self.record_failure(tag);
                    }
                })
            };
            let outcome = if let Some(dialer) = proxy.tcp_dialer() {
                let timing = score.map(|(smart, index, route)| {
                    smart.start_dial(&self.registry, &proxy, index, route)
                });
                let opened = self.dial.try_scope(|| {
                    tcp::dial(
                        dialer,
                        &budget.cancel,
                        &budget.target,
                        budget.connection.as_deref(),
                    )
                });
                budget.check()?;
                let upstream = match opened {
                    Ok(stream) => stream,
                    Err(error) if error.retryable_dial() => {
                        failed();
                        budget.failures += 1;
                        budget.attempted.push(tag.clone());
                        budget.last = Some(error);
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let prefixes = timing
                    .map(|dial| dial.connected(&budget.cancel))
                    .unwrap_or_default();
                tcp::relay_opened(
                    inbound,
                    upstream,
                    budget.connection.clone(),
                    budget.cancel.clone(),
                    || self.tracker.clone(),
                    proxy.as_direct().is_some(),
                    prefixes,
                )
            } else {
                let before = budget.failures;
                match self
                    .dial
                    .try_scope(|| budget.dispatch(proxy.as_ref(), inbound))
                {
                    Ok(Progress::Exhausted(client)) => {
                        if budget.failures > before {
                            failed();
                        }
                        budget.attempted.push(tag.clone());
                        inbound = client;
                        continue;
                    }
                    Ok(Progress::Complete) => Ok(()),
                    Err(error) => Err(error),
                }
            };
            self.if_current(tag, &proxy, || {
                if let Some((smart, index, route)) = score {
                    if let Some(success) = relay_success(&outcome, budget.connection.as_deref()) {
                        smart.report(index, route, success, Instant::now());
                    }
                } else {
                    self.record_relay_outcome(tag, &outcome, budget.connection.as_deref());
                }
            });
            return outcome.map(|()| Progress::Complete);
        }
    }
}
