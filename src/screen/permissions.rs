//! The screen worker's macOS privacy permissions (screens.md, Permissions): Screen Recording to
//! capture and Accessibility (posting events) to apply input. A person grants each once per Mac;
//! nothing grants them silently without MDM. The worker asks for both on start and shows a
//! small window listing them, live, with buttons into System Settings, until both are granted.

use std::cell::OnceCell;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSButton, NSFont,
    NSTextField, NSWindow, NSWindowStyleMask, NSWorkspace,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_core_graphics::{
    CGPreflightPostEventAccess, CGPreflightScreenCaptureAccess, CGRequestPostEventAccess,
    CGRequestScreenCaptureAccess,
};
use objc2_foundation::{NSObject, NSObjectProtocol, NSString, NSTimer, NSURL};

use crate::protocol::ScreenPermissions;

const SCREEN_RECORDING_PANE: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture";
const ACCESSIBILITY_PANE: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";

/// What this process has been granted. Never prompts.
pub fn status() -> ScreenPermissions {
    ScreenPermissions {
        screen_recording: CGPreflightScreenCaptureAccess(),
        accessibility: CGPreflightPostEventAccess(),
    }
}

/// Asks for whatever is missing: macOS shows its own prompt for each, once per app.
pub fn request() -> ScreenPermissions {
    let now = status();
    if !now.screen_recording {
        CGRequestScreenCaptureAccess();
    }
    if !now.accessibility {
        CGRequestPostEventAccess();
    }
    status()
}

/// What the window says of one permission.
fn line(name: &str, what: &str, granted: bool) -> String {
    let state = if granted { "Granted" } else { "Not granted" };
    format!(
        "{} {name}: {state}\n    {what}",
        if granted { "✅" } else { "❌" }
    )
}

pub struct Rows {
    screen: Retained<NSTextField>,
    input: Retained<NSTextField>,
    window: Retained<NSWindow>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements, and `Actions` implements no Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "HappySupervisorPermissionActions"]
    #[ivars = OnceCell<Rows>]
    pub struct Actions;

    unsafe impl NSObjectProtocol for Actions {}

    impl Actions {
        #[unsafe(method(openScreenRecording:))]
        fn open_screen_recording(&self, _sender: Option<&AnyObject>) {
            CGRequestScreenCaptureAccess();
            open(SCREEN_RECORDING_PANE);
        }

        #[unsafe(method(openAccessibility:))]
        fn open_accessibility(&self, _sender: Option<&AnyObject>) {
            CGRequestPostEventAccess();
            open(ACCESSIBILITY_PANE);
        }

        /// macOS may apply a Screen Recording grant only to a new process: launchd starts the
        /// worker again.
        #[unsafe(method(restart:))]
        fn restart(&self, _sender: Option<&AnyObject>) {
            std::process::exit(75);
        }

        #[unsafe(method(later:))]
        fn later(&self, _sender: Option<&AnyObject>) {
            if let Some(rows) = self.ivars().get() {
                rows.window.orderOut(None);
            }
        }
    }
);

impl Actions {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(OnceCell::new());
        // SAFETY: NSObject's plain init.
        unsafe { msg_send![super(this), init] }
    }

    /// Updates the rows; hides the window once everything is granted.
    fn refresh(&self) {
        let Some(rows) = self.ivars().get() else {
            return;
        };
        let now = status();
        rows.screen.setStringValue(&NSString::from_str(&line(
            "Screen Recording",
            "to capture the apps it streams, and their sound",
            now.screen_recording,
        )));
        rows.input.setStringValue(&NSString::from_str(&line(
            "Accessibility",
            "so viewers and agents can control those apps",
            now.accessibility,
        )));
        if now.screen_recording && now.accessibility {
            rows.window.orderOut(None);
        }
    }
}

fn open(url: &str) {
    if let Some(url) = NSURL::URLWithString(&NSString::from_str(url)) {
        NSWorkspace::sharedWorkspace().openURL(&url);
    }
}

fn rect(x: f64, y: f64, w: f64, h: f64) -> CGRect {
    CGRect::new(CGPoint::new(x, y), CGSize::new(w, h))
}

/// Runs the worker's main thread: AppKit's event loop, which the permissions window needs.
/// Shows the window first when something is missing. Never returns.
pub fn run_main_thread(mtm: MainThreadMarker, ask: bool) -> ! {
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    let actions = Actions::new(mtm);
    let missing = {
        let now = status();
        !now.screen_recording || !now.accessibility
    };
    if ask && missing {
        request();
        let window = build_window(mtm, &actions);
        window.center();
        window.makeKeyAndOrderFront(None);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);
        actions.refresh();
        let tick = actions.clone();
        let block = RcBlock::new(move |_timer: std::ptr::NonNull<NSTimer>| tick.refresh());
        // SAFETY: the block is copied by the timer and runs on this (the main) run loop.
        let _timer =
            unsafe { NSTimer::scheduledTimerWithTimeInterval_repeats_block(1.0, true, &block) };
        app.run();
    } else {
        app.run();
    }
    std::process::exit(0)
}

fn build_window(mtm: MainThreadMarker, actions: &Actions) -> Retained<NSWindow> {
    let style = NSWindowStyleMask::Titled | NSWindowStyleMask::Closable;
    // SAFETY: a plain window; it is released by its owner (`Rows`), not when closed.
    let window = unsafe {
        let window = NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            rect(0.0, 0.0, 560.0, 300.0),
            style,
            NSBackingStoreType::Buffered,
            false,
        );
        window.setReleasedWhenClosed(false);
        window
    };
    window.setTitle(&NSString::from_str("Happy Supervisor"));
    let content = window.contentView().expect("a window has a content view");
    let label = |text: &str, frame: CGRect, size: f64| {
        let label = NSTextField::wrappingLabelWithString(&NSString::from_str(text), mtm);
        label.setFrame(frame);
        label.setFont(Some(&NSFont::systemFontOfSize(size)));
        content.addSubview(&label);
        label
    };
    label(
        "Happy Supervisor streams apps on this Mac to your team's viewers and agents. \
         macOS needs you to allow two things, once:",
        rect(20.0, 230.0, 520.0, 50.0),
        13.0,
    );
    let screen = label("", rect(20.0, 170.0, 360.0, 44.0), 13.0);
    let input = label("", rect(20.0, 115.0, 360.0, 44.0), 13.0);
    let button = |title: &str, action, frame: CGRect| {
        // SAFETY: `actions` answers the selector and outlives the window (Rows holds both).
        let button = unsafe {
            NSButton::buttonWithTitle_target_action(
                &NSString::from_str(title),
                Some(actions),
                Some(action),
                mtm,
            )
        };
        button.setFrame(frame);
        content.addSubview(&button);
    };
    button(
        "Open Settings",
        sel!(openScreenRecording:),
        rect(400.0, 178.0, 140.0, 28.0),
    );
    button(
        "Open Settings",
        sel!(openAccessibility:),
        rect(400.0, 123.0, 140.0, 28.0),
    );
    label(
        "This window closes by itself once both are allowed. If Screen Recording stays \
         \"Not granted\" after you allow it, restart Happy Supervisor.",
        rect(20.0, 50.0, 520.0, 44.0),
        11.0,
    );
    button("Restart", sel!(restart:), rect(300.0, 12.0, 120.0, 28.0));
    button("Later", sel!(later:), rect(420.0, 12.0, 120.0, 28.0));
    let _ = actions.ivars().set(Rows {
        screen,
        input,
        window: window.clone(),
    });
    window
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_permission_says_what_it_is_for() {
        assert_eq!(
            line("Accessibility", "to control apps", false),
            "❌ Accessibility: Not granted\n    to control apps"
        );
        assert!(line("Screen Recording", "x", true).starts_with("✅ Screen Recording: Granted"));
        // The preflights never prompt, granted or not.
        let _ = status();
    }
}
