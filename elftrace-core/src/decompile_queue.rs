//! Turns at the one Ghidra decompiler.
//!
//! The process holds a single decompiler with a single loaded image, so calls
//! for it line up: first come, first served, and each can say how many are
//! ahead of it. A plain lock gave the turn to whoever happened to poll next,
//! so a batch export could keep the reader on the Code tab waiting.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Condvar, Mutex};

use crate::request::RequestState;

struct Ticket {
    id: u64,
    /// Whose call it is; `None` for one without a request.
    request: Option<Arc<RequestState>>,
}

/// The first ticket has the turn.
static QUEUE: Mutex<Vec<Ticket>> = Mutex::new(Vec::new());
static MOVED: Condvar = Condvar::new();
static NEXT: AtomicU64 = AtomicU64::new(0);

/// The turn; the next call gets it when this is dropped.
pub struct Turn(u64);

impl Drop for Turn {
    fn drop(&mut self) {
        QUEUE.lock().retain(|ticket| ticket.id != self.0);
        MOVED.notify_all();
    }
}

/// Wait for the turn. `None` once the current request was cancelled or ran
/// past its deadline.
pub fn enter() -> Option<Turn> {
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut queue = QUEUE.lock();
    queue.push(Ticket {
        id,
        request: crate::request::current(),
    });
    loop {
        let ahead = queue.iter().position(|ticket| ticket.id == id)?;
        if crate::request::stopped() {
            queue.retain(|ticket| ticket.id != id);
            MOVED.notify_all();
            return None;
        }
        if ahead == 0 {
            return Some(Turn(id));
        }
        crate::request::note(&format!("waiting for the decompiler, {ahead} ahead"));
        MOVED.wait_for(&mut queue, Duration::from_millis(50));
    }
}

/// How many calls wait or run.
pub fn len() -> usize {
    QUEUE.lock().len()
}

/// Calls ahead of this request: 0 has the turn, `None` is not in the queue.
pub fn position(request: &Arc<RequestState>) -> Option<usize> {
    QUEUE.lock().iter().position(|ticket| {
        ticket
            .request
            .as_ref()
            .is_some_and(|queued| Arc::ptr_eq(queued, request))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::with_request;

    #[test]
    fn turns_come_in_order_and_a_waiter_can_leave() {
        let first = enter().expect("the queue is free");
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut states = Vec::new();
        let mut threads = Vec::new();
        for index in 0..3usize {
            let state = RequestState::new("decompile");
            let order = Arc::clone(&order);
            let mine = Arc::clone(&state);
            threads.push(std::thread::spawn(move || {
                with_request(&mine, || {
                    let turn = enter();
                    order.lock().push((index, turn.is_some()));
                    std::thread::sleep(Duration::from_millis(10));
                })
            }));
            while position(&state) != Some(index + 1) {
                std::thread::sleep(Duration::from_millis(1));
            }
            states.push(state);
        }
        assert_eq!(len(), 4);
        states[0].cancel();
        while position(&states[2]) != Some(2) {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(120));
        assert!(states[2].progress().2.contains("2 ahead"));
        drop(first);
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(*order.lock(), [(0, false), (1, true), (2, true)]);
        assert_eq!(len(), 0);
    }
}
