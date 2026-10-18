// SPDX-License-Identifier: Apache-2.0
// Preserve Tao's channel contract on GLib's current local-future API.
use gtk::glib::{ControlFlow, MainContext, Priority, SourceId};
use std::sync::mpsc::SendError;

pub(crate) struct Sender<T>(async_channel::Sender<T>);

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Sender<T> {
    pub(super) fn send(&self, value: T) -> Result<(), SendError<T>> {
        self.0
            .try_send(value)
            .map_err(|error| SendError(error.into_inner()))
    }
}

pub(super) struct Receiver<T> {
    inner: async_channel::Receiver<T>,
    priority: Priority,
}

pub(super) fn channel<T>(priority: Priority) -> (Sender<T>, Receiver<T>) {
    let (sender, inner) = async_channel::unbounded();
    (Sender(sender), Receiver { inner, priority })
}

impl<T: 'static> Receiver<T> {
    pub(super) fn attach(
        self,
        context: Option<&MainContext>,
        mut callback: impl FnMut(T) -> ControlFlow + 'static,
    ) -> SourceId {
        context
            .cloned()
            .unwrap_or_default()
            .spawn_local_with_priority(self.priority, async move {
                while let Ok(value) = self.inner.recv().await {
                    if callback(value).is_break() {
                        break;
                    }
                }
            })
            .into_source_id()
            .unwrap_or_else(|_| unreachable!("a newly attached channel has a live source"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::RefCell,
        rc::Rc,
        time::{Duration, Instant},
    };

    #[test]
    fn channel_preserves_cross_thread_order_and_closes_after_break() {
        let context = MainContext::new();
        let _owner = context.acquire().unwrap();
        let (sender, receiver) = channel(Priority::DEFAULT);
        let received = Rc::new(RefCell::new(Vec::new()));
        let output = received.clone();
        receiver.attach(Some(&context), move |value| {
            output.borrow_mut().push(value);
            if value == 3 {
                ControlFlow::Break
            } else {
                ControlFlow::Continue
            }
        });
        let producer = sender.clone();
        std::thread::spawn(move || {
            for value in 1..=3 {
                producer.send(value).unwrap();
            }
        })
        .join()
        .unwrap();
        let started = Instant::now();
        while received.borrow().len() < 3 && started.elapsed() < Duration::from_secs(2) {
            context.iteration(false);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(*received.borrow(), vec![1, 2, 3]);
        assert_eq!(sender.send(4).unwrap_err().0, 4);
    }

    #[test]
    fn removing_the_source_closes_pending_senders() {
        let context = MainContext::new();
        let _owner = context.acquire().unwrap();
        let (sender, receiver) = channel(Priority::DEFAULT);
        let source = receiver.attach(Some(&context), |_| ControlFlow::Continue);
        context.find_source_by_id(&source).unwrap().destroy();
        assert_eq!(sender.send(7).unwrap_err().0, 7);
    }

    #[test]
    fn dropping_an_unattached_receiver_returns_the_unsent_value() {
        let (sender, receiver) = channel(Priority::DEFAULT);
        drop(receiver);
        assert_eq!(sender.send(9).unwrap_err().0, 9);
    }
}
