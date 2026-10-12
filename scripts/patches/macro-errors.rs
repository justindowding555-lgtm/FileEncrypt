// Compatibility for the abort-only diagnostic API used by GTK 0.18 macros.
// Spans use manyhow; errors use syn. Unexpected panics are never swallowed.
use std::cell::RefCell;

thread_local! {
    static ERROR: RefCell<Option<syn::Error>> = const { RefCell::new(None) };
}

struct Abort;

pub(crate) fn abort_with(error: syn::Error) -> ! {
    ERROR.with(|slot| *slot.borrow_mut() = Some(error));
    // Unlike panic!, resume_unwind does not run a misleading panic hook.
    std::panic::resume_unwind(Box::new(Abort))
}

pub(crate) fn run(expression: bool, f: impl FnOnce() -> proc_macro::TokenStream) -> proc_macro::TokenStream {
    let previous = ERROR.with(|slot| slot.borrow_mut().take());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    let error = ERROR.with(|slot| slot.replace(previous));
    match result {
        Ok(output) => output,
        Err(payload) if payload.is::<Abort>() => {
            let diagnostic = error.expect("macro abort must provide a diagnostic").into_compile_error();
            if expression {
                // A block preserves paired diagnostics when used as an expression.
                quote::quote!({ #diagnostic }).into()
            } else {
                diagnostic.into()
            }
        },
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

macro_rules! abort {
    ($span:expr, $message:expr; note = $note_span:expr => $note:expr $(,)?) => {{
        let mut error = syn::Error::new(manyhow::span_range!($span).start, $message);
        error.combine(syn::Error::new(manyhow::span_range!($note_span).start, $note));
        crate::macro_errors::abort_with(error)
    }};
    ($span:expr, $format:literal, $($argument:expr),+ $(,)?) => {
        crate::macro_errors::abort_with(syn::Error::new(
            manyhow::span_range!($span).start, format!($format, $($argument),+)))
    };
    ($span:expr, $message:expr $(,)?) => {
        crate::macro_errors::abort_with(syn::Error::new(manyhow::span_range!($span).start, $message))
    };
}

macro_rules! abort_call_site {
    ($format:literal, $($argument:expr),+ $(,)?) => {
        crate::macro_errors::abort_with(syn::Error::new(
            proc_macro2::Span::call_site(), format!($format, $($argument),+)))
    };
    ($message:expr $(,)?) => {
        crate::macro_errors::abort_with(syn::Error::new(proc_macro2::Span::call_site(), $message))
    };
}

pub(crate) use {abort, abort_call_site};
