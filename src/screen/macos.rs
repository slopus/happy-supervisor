//! The macOS platform (screens.md, The host): ScreenCaptureKit captures one app's windows and
//! their audio, VideoToolbox encodes H.264, and CGEvent applies input. Every call into those
//! frameworks is in this module, and each `unsafe` block says why it holds.

use std::ptr::NonNull;
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use block2::RcBlock;
use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{AnyThread, DefinedClass, define_class, msg_send, sel};
use objc2_app_kit::{
    NSApplicationActivationOptions, NSRunningApplication, NSWorkspace, NSWorkspaceOpenConfiguration,
};
use objc2_core_foundation::{
    CFBoolean, CFDictionary, CFNumber, CFRetained, CFString, CFType, CGPoint, CGRect,
};
use objc2_core_graphics::{
    CGDisplayBounds, CGEvent, CGEventField, CGEventFlags, CGEventTapLocation, CGEventType,
    CGMainDisplayID, CGMouseButton, CGPreflightPostEventAccess, CGPreflightScreenCaptureAccess,
    CGScrollEventUnit,
};
use objc2_core_media::{
    CMSampleBuffer, CMTime, CMVideoFormatDescriptionGetH264ParameterSetAtIndex, kCMTimeInvalid,
    kCMVideoCodecType_H264,
};
use objc2_core_video::{
    CVPixelBuffer, CVPixelBufferGetBaseAddressOfPlane, CVPixelBufferGetBytesPerRowOfPlane,
    CVPixelBufferGetHeight, CVPixelBufferGetHeightOfPlane, CVPixelBufferGetPixelFormatType,
    CVPixelBufferGetWidth, CVPixelBufferLockBaseAddress, CVPixelBufferLockFlags, CVPixelBufferPool,
    CVPixelBufferUnlockBaseAddress, kCVPixelBufferHeightKey, kCVPixelBufferPixelFormatTypeKey,
    kCVPixelBufferWidthKey, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
};
use objc2_foundation::{
    NSArray, NSBundle, NSDictionary, NSError, NSObject, NSObjectProtocol, NSString, NSURL,
};
use objc2_screen_capture_kit::{
    SCContentFilter, SCDisplay, SCRunningApplication, SCShareableContent, SCStream,
    SCStreamConfiguration, SCStreamDelegate, SCStreamOutput, SCStreamOutputType, SCWindow,
};
use objc2_video_toolbox::{
    VTCompressionSession, VTEncodeInfoFlags, VTSessionSetProperty,
    kVTCompressionPropertyKey_AllowFrameReordering, kVTCompressionPropertyKey_AverageBitRate,
    kVTCompressionPropertyKey_ExpectedFrameRate, kVTCompressionPropertyKey_MaxKeyFrameInterval,
    kVTCompressionPropertyKey_ProfileLevel, kVTCompressionPropertyKey_RealTime,
    kVTEncodeFrameOptionKey_ForceKeyFrame, kVTProfileLevel_H264_High_AutoLevel,
    kVTVideoEncoderSpecification_EnableLowLatencyRateControl,
};

use crate::error::{Error, ErrorKind, Result};
use crate::protocol::{
    ScreenEncoder, ScreenInfo, ScreenInput, ScreenLaunch, ScreenSource, ScreenSourceKind,
};

use super::audio::PcmRing;
use super::convert::{I420, fit, i420_to_nv12, nv12_to_i420};
use super::encode::{AccessUnit, Damage, Idr, VideoEncoder, avcc_to_annex_b};
use super::input::InputSink;
use super::keymap::mac_key;
use super::platform::{AudioSource, Captured, Controls, Platform, Pointer, PointerSample, Source};
use super::wire::{CursorShape, Gamepad, button};

const APP_QUIT: &str = "the captured app quit";
/// How long ScreenCaptureKit gets to answer, and to send the first frame.
const SCK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long `screen.start` waits for the app to show a (matching) window.
const APP_WAIT: Duration = Duration::from_secs(10);
/// How long LaunchServices gets to launch an app.
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(15);
/// SCStreamErrorUserDeclined: Screen Recording is not granted.
const USER_DECLINED: isize = -3801;
const CAPTURE_FPS: i32 = 60;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether `err` means the captured app went away.
pub fn is_gone(err: &Error) -> bool {
    err.message.starts_with(APP_QUIT)
}

fn app_quit(bundle: &str) -> Error {
    Error::new(ErrorKind::Io, format!("{APP_QUIT}: {bundle}"))
}

fn ns_error(what: &str, error: &NSError) -> Error {
    let kind = if error.code() == USER_DECLINED {
        ErrorKind::PermissionDenied
    } else {
        ErrorKind::Io
    };
    Error::new(kind, format!("{what}: {}", error.localizedDescription()))
}

fn os_status(what: &str, status: i32) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::Io,
            format!("{what} failed ({status})"),
        ))
    }
}

/// What this Mac can stream (NodeInfo `screen`). The preflights never prompt.
pub fn info() -> ScreenInfo {
    let capture = CGPreflightScreenCaptureAccess();
    let control = CGPreflightPostEventAccess();
    let reasons = [
        (!capture).then_some("Screen Recording is not granted"),
        (!control).then_some("input needs Accessibility"),
        Some("gamepads are not supported on macOS"),
    ];
    ScreenInfo {
        capture,
        sources: vec![ScreenSourceKind::Sck],
        encoder: Some(ScreenEncoder::Videotoolbox),
        input: ScreenInput {
            keyboard: control,
            mouse: control,
            gamepad: false,
        },
        audio: true,
        reason: Some(reasons.into_iter().flatten().collect::<Vec<_>>().join("; ")),
        permissions: Some(crate::protocol::ScreenPermissions {
            screen_recording: capture,
            accessibility: control,
        }),
    }
}

/// An Objective-C object handed between threads.
struct Sendable<T>(T);

// SAFETY: ScreenCaptureKit's content, filter and stream objects are immutable once made or
// documented as usable from any queue; the host only moves them to the thread that owns the
// capture and never uses one from two threads at once.
unsafe impl<T> Send for Sendable<T> {}

/// Opens one app's windows for capture (or its one window matching `window`), with its audio
/// when there is an encoder for it. With `launch` the app is launched first.
pub fn open(
    source: Option<ScreenSource>,
    launch: Option<&ScreenLaunch>,
    window: Option<&str>,
) -> Result<Platform> {
    let app = match source {
        Some(ScreenSource::App(app)) => app,
        Some(ScreenSource::Display(_)) => {
            return Err(Error::new(
                ErrorKind::NotSupported,
                "macOS captures one app's windows: name its bundle ID or path in source.app",
            ));
        }
        None => {
            return Err(Error::invalid_params(
                "macOS needs source.app: a stream never shows the whole desktop there",
            ));
        }
    };
    if !CGPreflightScreenCaptureAccess() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "Screen Recording is not granted to Happy Supervisor",
        ));
    }
    let bundle = if app.starts_with('/') {
        bundle_id_of(&app)?
    } else {
        app.clone()
    };
    let launched = launch.map(|launch| launch_app(&app, launch)).transpose()?;
    let found = wait_for_app(&bundle, launched, window, APP_WAIT)?;
    let content = found.content;
    // SAFETY: reading the properties of the immutable shareable content.
    let pid = unsafe { found.app.processID() };

    let (filter, bounds) = match &found.window {
        Some(window) => {
            // SAFETY: a window of the same shareable content.
            let filter = unsafe {
                SCContentFilter::initWithDesktopIndependentWindow(SCContentFilter::alloc(), window)
            };
            // SAFETY: as above.
            (filter, unsafe { window.frame() })
        }
        None => {
            let display = display_of(&content, pid)?;
            // SAFETY: as above.
            let display_id = unsafe { display.displayID() };
            // SAFETY: the filter is made from objects of the same shareable content.
            let filter = unsafe {
                SCContentFilter::initWithDisplay_includingApplications_exceptingWindows(
                    SCContentFilter::alloc(),
                    &display,
                    &NSArray::from_retained_slice(std::slice::from_ref(&found.app)),
                    &NSArray::new(),
                )
            };
            (filter, CGDisplayBounds(display_id))
        }
    };
    // `pointPixelScale` is macOS 14; before it, the display's own scale is unknown here.
    let scale = if filter.respondsToSelector(sel!(pointPixelScale)) {
        // SAFETY: the filter answers it, as just checked.
        f64::from(unsafe { filter.pointPixelScale() })
    } else {
        1.0
    };
    let (width, height) = fit(
        (bounds.size.width * scale) as usize,
        (bounds.size.height * scale) as usize,
        2560,
        1440,
    );

    let encoder = super::new_audio_encoder();
    let feed = Arc::new(Feed::default());
    // SAFETY: plain property setters on a configuration this function owns.
    let config = unsafe {
        let config = SCStreamConfiguration::new();
        config.setWidth(width);
        config.setHeight(height);
        config.setMinimumFrameInterval(CMTime::new(1, CAPTURE_FPS));
        config.setQueueDepth(3);
        config.setShowsCursor(false);
        config.setPixelFormat(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange);
        config.setCapturesAudio(encoder.is_some());
        config.setSampleRate(48_000);
        config.setChannelCount(2);
        config.setExcludesCurrentProcessAudio(true);
        config
    };
    let output = Output::new(feed.clone());
    let delegate = ProtocolObject::<dyn SCStreamDelegate>::from_ref(&*output);
    let sink = ProtocolObject::<dyn SCStreamOutput>::from_ref(&*output);
    // SAFETY: a stream of a valid filter and configuration; `output` outlives it (Capture
    // holds both).
    let stream = unsafe {
        SCStream::initWithFilter_configuration_delegate(
            SCStream::alloc(),
            &filter,
            &config,
            Some(delegate),
        )
    };
    let queue = DispatchQueue::new("happy.screen", None);
    // SAFETY: the output implements SCStreamOutput and lives as long as the stream.
    unsafe {
        stream.addStreamOutput_type_sampleHandlerQueue_error(
            sink,
            SCStreamOutputType::Screen,
            Some(&queue),
        )
    }
    .map_err(|e| ns_error("ScreenCaptureKit refused the video output", &e))?;
    if encoder.is_some() {
        // SAFETY: as above.
        unsafe {
            stream.addStreamOutput_type_sampleHandlerQueue_error(
                sink,
                SCStreamOutputType::Audio,
                Some(&queue),
            )
        }
        .map_err(|e| ns_error("ScreenCaptureKit refused the audio output", &e))?;
    }
    start_capture(&stream)?;
    let capture = Capture {
        stream: Sendable(stream),
        _output: Sendable(output),
        _queue: queue,
    };
    feed.wait_first(SCK_TIMEOUT, &bundle)?;
    focus(pid);

    let size = (width as u32, height as u32);
    let control = CGPreflightPostEventAccess();
    Ok(Platform {
        source: Box::new(MacSource {
            capture,
            feed: feed.clone(),
            bundle: bundle.clone(),
            pid,
            size,
            checked: Instant::now(),
        }),
        pointer: Box::new(MacPointer {
            bounds,
            size,
            shape: arrow(scale),
            sent: false,
        }),
        controls: control
            .then(|| Box::new(MacControls::new(bounds, scale, size, pid)) as Box<dyn Controls>),
        audio: encoder
            .map(|encoder| (Box::new(MacAudio { feed }) as Box<dyn AudioSource>, encoder)),
        resolved: ScreenSource::App(app),
        input: ScreenInput {
            keyboard: control,
            mouse: control,
            gamepad: false,
        },
    })
}

/// The bundle ID of the `.app` at `path`.
fn bundle_id_of(path: &str) -> Result<String> {
    let bundle = NSBundle::bundleWithPath(&NSString::from_str(path))
        .ok_or_else(|| Error::not_found(format!("no app at {path}")))?;
    bundle
        .bundleIdentifier()
        .map(|id| id.to_string())
        .ok_or_else(|| Error::not_found(format!("{path} has no bundle ID")))
}

/// Launches `app` (a bundle ID or an `.app` path) through LaunchServices, as `open -a` does:
/// in this GUI session, activated, with `launch`'s arguments and environment. Returns its pid.
fn launch_app(app: &str, launch: &ScreenLaunch) -> Result<i32> {
    let workspace = NSWorkspace::sharedWorkspace();
    let url = if app.starts_with('/') {
        NSURL::fileURLWithPath(&NSString::from_str(app))
    } else {
        workspace
            .URLForApplicationWithBundleIdentifier(&NSString::from_str(app))
            .ok_or_else(|| Error::not_found(format!("no app with bundle ID {app} is installed")))?
    };
    let config = NSWorkspaceOpenConfiguration::new();
    config.setActivates(true);
    config.setCreatesNewApplicationInstance(launch.fresh);
    let args: Vec<Retained<NSString>> = launch.args.iter().map(|a| NSString::from_str(a)).collect();
    config.setArguments(&NSArray::from_retained_slice(&args));
    if !launch.env.is_empty() {
        let keys: Vec<Retained<NSString>> =
            launch.env.keys().map(|k| NSString::from_str(k)).collect();
        let values: Vec<Retained<NSString>> =
            launch.env.values().map(|v| NSString::from_str(v)).collect();
        let keys: Vec<&NSString> = keys.iter().map(|k| &**k).collect();
        let values: Vec<&NSString> = values.iter().map(|v| &**v).collect();
        config.setEnvironment(&NSDictionary::from_slices(&keys, &values));
    }
    let (tx, rx) = std_mpsc::channel();
    let block = RcBlock::new(
        move |running: *mut NSRunningApplication, error: *mut NSError| {
            // SAFETY: each pointer is null or an object valid for the handler's duration.
            let result = match (unsafe { running.as_ref() }, unsafe { error.as_ref() }) {
                (Some(running), _) => Ok(running.processIdentifier()),
                (None, Some(error)) => Err(Error::new(
                    ErrorKind::Io,
                    format!("launching the app failed: {}", error.localizedDescription()),
                )),
                (None, None) => Err(Error::new(ErrorKind::Io, "launching the app failed")),
            };
            let _ = tx.send(result);
        },
    );
    workspace.openApplicationAtURL_configuration_completionHandler(&url, &config, Some(&block));
    rx.recv_timeout(LAUNCH_TIMEOUT).unwrap_or_else(|_| {
        Err(Error::new(
            ErrorKind::Io,
            format!("the app did not launch in {} s", LAUNCH_TIMEOUT.as_secs()),
        ))
    })
}

/// Brings the app with `pid` to the front, so keys reach it.
pub(super) fn focus(pid: i32) {
    if let Some(app) = NSRunningApplication::runningApplicationWithProcessIdentifier(pid) {
        app.activateWithOptions(NSApplicationActivationOptions::ActivateAllWindows);
    }
}

/// The app found for a stream, and its window when `screen.start` named one.
struct Found {
    content: Retained<SCShareableContent>,
    app: Retained<SCRunningApplication>,
    window: Option<Retained<SCWindow>>,
}

/// Waits up to `wait` for the app (the launched instance when there is one) to show a window,
/// one whose title contains `title` when given, the largest such.
fn wait_for_app(
    bundle: &str,
    launched: Option<i32>,
    title: Option<&str>,
    wait: Duration,
) -> Result<Found> {
    let deadline = Instant::now() + wait;
    let title = title.map(str::to_lowercase);
    loop {
        let content = shareable_content()?;
        // SAFETY: reading the properties of the immutable shareable content.
        let found = unsafe {
            let windows = content.windows();
            let candidates: Vec<Retained<SCWindow>> = windows
                .iter()
                .filter(|w| w.isOnScreen() && w.frame().size.width > 1.0)
                .filter(|w| {
                    w.owningApplication().is_some_and(|a| {
                        a.bundleIdentifier().to_string() == bundle
                            && launched.is_none_or(|pid| a.processID() == pid)
                    })
                })
                .filter(|w| {
                    title.as_ref().is_none_or(|t| {
                        w.title()
                            .is_some_and(|wt| wt.to_string().to_lowercase().contains(t))
                    })
                })
                .collect();
            candidates
                .into_iter()
                .max_by(|a, b| area(&a.frame()).total_cmp(&area(&b.frame())))
                .and_then(|w| {
                    let app = w.owningApplication()?;
                    Some((app, w))
                })
        };
        if let Some((app, window)) = found {
            return Ok(Found {
                content,
                app,
                window: title.is_some().then_some(window),
            });
        }
        if Instant::now() >= deadline {
            return Err(Error::not_found(match title {
                Some(t) => format!(
                    "no window of {bundle} with {t:?} in its title within {} s",
                    wait.as_secs()
                ),
                None => format!(
                    "no running app with bundle ID {bundle} showed a window within {} s",
                    wait.as_secs()
                ),
            }));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The shareable content now: on-screen windows, without the desktop.
fn shareable_content() -> Result<Retained<SCShareableContent>> {
    let (tx, rx) = std_mpsc::channel();
    let block = RcBlock::new(
        move |content: *mut SCShareableContent, error: *mut NSError| {
            // SAFETY: each pointer is null or an object valid for the handler's duration, which
            // `retain` keeps alive past it.
            let result = match unsafe { Retained::retain(content) } {
                Some(content) => Ok(Sendable(content)),
                None => Err(match unsafe { Retained::retain(error) } {
                    Some(error) => ns_error("ScreenCaptureKit listed no content", &error),
                    None => Error::new(ErrorKind::Io, "ScreenCaptureKit listed no content"),
                }),
            };
            let _ = tx.send(result);
        },
    );
    // SAFETY: ScreenCaptureKit copies the block and calls it once.
    unsafe {
        SCShareableContent::getShareableContentExcludingDesktopWindows_onScreenWindowsOnly_completionHandler(
            true, true, &block,
        );
    }
    match rx.recv_timeout(SCK_TIMEOUT) {
        Ok(result) => result.map(|content| content.0),
        Err(_) => Err(Error::new(
            ErrorKind::Io,
            "ScreenCaptureKit did not list content in 5 s",
        )),
    }
}

/// The display that shows most of the app's largest window, else the main display.
fn display_of(content: &SCShareableContent, pid: i32) -> Result<Retained<SCDisplay>> {
    // SAFETY: reading the properties of the immutable shareable content.
    unsafe {
        let largest = content
            .windows()
            .iter()
            .filter(|w| {
                w.isOnScreen() && w.owningApplication().is_some_and(|a| a.processID() == pid)
            })
            .map(|w| w.frame())
            .max_by(|a, b| area(a).total_cmp(&area(b)));
        let displays = content.displays();
        let center = largest.map(|f| {
            CGPoint::new(
                f.origin.x + f.size.width / 2.0,
                f.origin.y + f.size.height / 2.0,
            )
        });
        let main = CGMainDisplayID();
        displays
            .iter()
            .find(|d| center.is_some_and(|c| contains(&d.frame(), c)))
            .or_else(|| displays.iter().find(|d| d.displayID() == main))
            .or_else(|| displays.firstObject())
            .ok_or_else(|| Error::not_found("no display to capture on"))
    }
}

fn area(rect: &CGRect) -> f64 {
    rect.size.width * rect.size.height
}

fn contains(rect: &CGRect, point: CGPoint) -> bool {
    (rect.origin.x..rect.origin.x + rect.size.width).contains(&point.x)
        && (rect.origin.y..rect.origin.y + rect.size.height).contains(&point.y)
}

fn start_capture(stream: &SCStream) -> Result<()> {
    let (tx, rx) = std_mpsc::channel();
    let block = RcBlock::new(move |error: *mut NSError| {
        // SAFETY: null, or an error valid for the handler's duration and retained past it.
        let result = match unsafe { Retained::retain(error) } {
            Some(error) => Err(ns_error("ScreenCaptureKit could not start", &error)),
            None => Ok(()),
        };
        let _ = tx.send(result);
    });
    // SAFETY: ScreenCaptureKit copies the block and calls it once.
    unsafe { stream.startCaptureWithCompletionHandler(Some(&block)) };
    rx.recv_timeout(SCK_TIMEOUT).unwrap_or_else(|_| {
        Err(Error::new(
            ErrorKind::Io,
            "ScreenCaptureKit did not start in 5 s",
        ))
    })
}

/// A running SCStream, stopped when dropped.
struct Capture {
    stream: Sendable<Retained<SCStream>>,
    _output: Sendable<Retained<Output>>,
    _queue: dispatch2::DispatchRetained<DispatchQueue>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        // SAFETY: stopping a started stream; no completion handler.
        unsafe { self.stream.0.stopCaptureWithCompletionHandler(None) };
    }
}

/// The newest frame, as the capture queue left it.
struct Latest {
    frame: Arc<I420>,
    timestamp_us: u64,
    convert_ms: f32,
}

/// What ScreenCaptureKit's callbacks hand over to the stream's threads.
#[derive(Default)]
struct Feed {
    video: Mutex<FeedVideo>,
    video_ready: Condvar,
    audio: Mutex<PcmRing>,
    audio_ready: Condvar,
}

#[derive(Default)]
struct FeedVideo {
    latest: Option<Latest>,
    fresh: bool,
    stopped: Option<Error>,
    /// Frames the layers let go of, reused.
    pool: Vec<Arc<I420>>,
}

impl Feed {
    /// Waits for the first frame. A capture that stops first fails with why it stopped (a
    /// declined Screen Recording is `permission_denied`), not as a timeout.
    fn wait_first(&self, timeout: Duration, bundle: &str) -> Result<()> {
        let video = lock(&self.video);
        let (mut video, _) = self
            .video_ready
            .wait_timeout_while(video, timeout, |v| {
                v.latest.is_none() && v.stopped.is_none()
            })
            .unwrap_or_else(PoisonError::into_inner);
        if video.latest.is_some() {
            return Ok(());
        }
        Err(video.stopped.take().unwrap_or_else(|| {
            Error::new(
                ErrorKind::Io,
                format!(
                    "ScreenCaptureKit sent no frame of {bundle} in {} s",
                    timeout.as_secs()
                ),
            )
        }))
    }

    fn spare(&self) -> I420 {
        let mut video = lock(&self.video);
        let reusable = video.pool.iter().position(|f| Arc::strong_count(f) == 1);
        match reusable {
            Some(i) => Arc::try_unwrap(video.pool.swap_remove(i)).unwrap_or_default(),
            None => I420::default(),
        }
    }

    fn put(&self, frame: I420, timestamp_us: u64, convert_ms: f32) {
        let mut video = lock(&self.video);
        let latest = Latest {
            frame: Arc::new(frame),
            timestamp_us,
            convert_ms,
        };
        if let Some(previous) = video.latest.replace(latest) {
            video.pool.push(previous.frame);
            video.pool.truncate(4);
        }
        video.fresh = true;
        self.video_ready.notify_all();
    }

    fn stop(&self, error: Error) {
        lock(&self.video).stopped = Some(error);
        self.video_ready.notify_all();
        self.audio_ready.notify_all();
    }

    /// A complete frame: NV12 into I420. Idle frames carry no image buffer.
    fn on_video(&self, sample: &CMSampleBuffer) {
        // SAFETY: the sample buffer is valid for the callback.
        let Some(image) = (unsafe { sample.image_buffer() }) else {
            return;
        };
        let started = Instant::now();
        let timestamp_us = super::mono_us();
        let pixels: &CVPixelBuffer = &image;
        if CVPixelBufferGetPixelFormatType(pixels)
            != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        {
            return;
        }
        let mut frame = self.spare();
        // SAFETY: the buffer stays locked read-only while its planes are read, and each plane
        // spans bytes-per-row × rows bytes from its base address while locked.
        unsafe {
            if CVPixelBufferLockBaseAddress(pixels, CVPixelBufferLockFlags::ReadOnly) != 0 {
                return;
            }
            let plane = |i| {
                let base = CVPixelBufferGetBaseAddressOfPlane(pixels, i).cast::<u8>();
                let stride = CVPixelBufferGetBytesPerRowOfPlane(pixels, i);
                let rows = CVPixelBufferGetHeightOfPlane(pixels, i);
                (!base.is_null()).then(|| (std::slice::from_raw_parts(base, stride * rows), stride))
            };
            if let (Some((luma, luma_stride)), Some((chroma, chroma_stride))) = (plane(0), plane(1))
            {
                let width = CVPixelBufferGetWidth(pixels) & !1;
                let height = CVPixelBufferGetHeight(pixels) & !1;
                nv12_to_i420(
                    luma,
                    luma_stride,
                    chroma,
                    chroma_stride,
                    width,
                    height,
                    &mut frame,
                );
            }
            CVPixelBufferUnlockBaseAddress(pixels, CVPixelBufferLockFlags::ReadOnly);
        }
        if frame.width > 0 {
            self.put(
                frame,
                timestamp_us,
                started.elapsed().as_secs_f32() * 1000.0,
            );
        }
    }

    /// 32-bit float stereo, planar as ScreenCaptureKit delivers it: all left, then all right.
    fn on_audio(&self, sample: &CMSampleBuffer) {
        // SAFETY: the sample buffer and its block buffer are valid for the callback, and
        // `copy_data_bytes` writes exactly `len` bytes into a buffer of `len` bytes.
        let bytes = unsafe {
            let frames = sample.num_samples().max(0) as usize;
            let Some(block) = sample.data_buffer() else {
                return;
            };
            let len = block.data_length();
            if frames == 0 || len != frames * 8 {
                return;
            }
            let mut bytes = vec![0u8; len];
            let dest = NonNull::from(&mut bytes[..]).cast();
            if block.copy_data_bytes(0, len, dest) != 0 {
                return;
            }
            bytes
        };
        let (left, right) = bytes.split_at(bytes.len() / 2);
        let pcm: Vec<f32> = left
            .as_chunks::<4>()
            .0
            .iter()
            .zip(right.as_chunks::<4>().0)
            .flat_map(|(l, r)| [f32::from_le_bytes(*l), f32::from_le_bytes(*r)])
            .collect();
        lock(&self.audio).push(&pcm, super::mono_us());
        self.audio_ready.notify_all();
    }
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements, and `Output` implements no Drop.
    #[unsafe(super(NSObject))]
    #[name = "HappySupervisorScreenOutput"]
    #[ivars = Arc<Feed>]
    struct Output;

    unsafe impl NSObjectProtocol for Output {}

    unsafe impl SCStreamOutput for Output {
        #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
        fn stream_did_output(&self, _stream: &SCStream, sample: &CMSampleBuffer, kind: SCStreamOutputType) {
            if kind == SCStreamOutputType::Screen {
                self.ivars().on_video(sample);
            } else if kind == SCStreamOutputType::Audio {
                self.ivars().on_audio(sample);
            }
        }
    }

    unsafe impl SCStreamDelegate for Output {
        #[unsafe(method(stream:didStopWithError:))]
        fn stream_did_stop(&self, _stream: &SCStream, error: &NSError) {
            self.ivars().stop(ns_error("ScreenCaptureKit stopped", error));
        }
    }
);

impl Output {
    fn new(feed: Arc<Feed>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(feed);
        // SAFETY: NSObject's plain init.
        unsafe { msg_send![super(this), init] }
    }
}

struct MacSource {
    capture: Capture,
    feed: Arc<Feed>,
    bundle: String,
    pid: i32,
    size: (u32, u32),
    /// When the app was last checked for.
    checked: Instant,
}

impl MacSource {
    fn app_running(&self) -> bool {
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(self.pid), None)
            != Err(nix::errno::Errno::ESRCH)
    }
}

impl Source for MacSource {
    fn size(&self) -> (u32, u32) {
        self.size
    }

    fn next(&mut self, timeout: Duration, force: bool) -> Result<Option<Captured>> {
        let _ = &self.capture;
        if self.checked.elapsed() >= Duration::from_secs(1) {
            self.checked = Instant::now();
            if !self.app_running() {
                return Err(app_quit(&self.bundle));
            }
        }
        let video = lock(&self.feed.video);
        let (mut video, _) = self
            .feed
            .video_ready
            .wait_timeout_while(video, if force { Duration::ZERO } else { timeout }, |v| {
                !v.fresh && v.stopped.is_none()
            })
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(err) = video.stopped.take() {
            return Err(if self.app_running() {
                err
            } else {
                app_quit(&self.bundle)
            });
        }
        let fresh = std::mem::take(&mut video.fresh);
        let Some(latest) = video.latest.as_ref().filter(|_| fresh || force) else {
            return Ok(None);
        };
        let (width, height) = (latest.frame.width as u32, latest.frame.height as u32);
        self.size = (width, height);
        Ok(Some(Captured {
            frame: latest.frame.clone(),
            // ScreenCaptureKit's dirty rects are not read: every new frame is whole.
            damage: vec![Damage {
                x: 0,
                y: 0,
                width,
                height,
            }],
            timestamp_us: if fresh {
                latest.timestamp_us
            } else {
                super::mono_us()
            },
            capture_ms: 0.0,
            convert_ms: if fresh { latest.convert_ms } else { 0.0 },
        }))
    }
}

/// The app's audio, from the same capture.
struct MacAudio {
    feed: Arc<Feed>,
}

impl AudioSource for MacAudio {
    fn read(&mut self, pcm: &mut [f32], timeout: Duration) -> Result<Option<u64>> {
        let deadline = Instant::now() + timeout;
        let mut ring = lock(&self.feed.audio);
        loop {
            if let Some(at) = ring.pop(pcm) {
                return Ok(Some(at));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            ring = self
                .feed
                .audio_ready
                .wait_timeout(ring, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn take_dropped(&mut self) -> u64 {
        lock(&self.feed.audio).take_dropped()
    }
}

/// The classic arrow, drawn here: the system's cursor images need AppKit.
const ARROW: [&str; 19] = [
    "X           ",
    "XX          ",
    "X.X         ",
    "X..X        ",
    "X...X       ",
    "X....X      ",
    "X.....X     ",
    "X......X    ",
    "X.......X   ",
    "X........X  ",
    "X.....XXXXX ",
    "X..X..X     ",
    "X.X X..X    ",
    "XX  X..X    ",
    "X    X..X   ",
    "     X..X   ",
    "      X..X  ",
    "      X..X  ",
    "       XX   ",
];

/// The arrow at `scale` captured pixels per point.
fn arrow(scale: f64) -> CursorShape {
    let k = scale.round().clamp(1.0, 4.0) as usize;
    let (w, h) = (ARROW[0].len() * k, ARROW.len() * k);
    let mut rgba = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        for x in 0..w {
            rgba.extend_from_slice(match ARROW[y / k].as_bytes()[x / k] {
                b'X' => &[0, 0, 0, 255],
                b'.' => &[255, 255, 255, 255],
                _ => &[0, 0, 0, 0],
            });
        }
    }
    let (w, h) = (w as u16, h as u16);
    CursorShape {
        id: CursorShape::id_of(0, 0, w, h, &rgba),
        hot_x: 0,
        hot_y: 0,
        width: w,
        height: h,
        rgba,
    }
}

struct MacPointer {
    /// The captured display, in global points.
    bounds: CGRect,
    size: (u32, u32),
    shape: CursorShape,
    sent: bool,
}

impl Pointer for MacPointer {
    fn sample(&mut self, _probe_grab: bool) -> Result<PointerSample> {
        let at = CGEvent::location(CGEvent::new(None).as_deref());
        let (w, h) = (f64::from(self.size.0), f64::from(self.size.1));
        Ok(PointerSample {
            x: ((at.x - self.bounds.origin.x) * w / self.bounds.size.width) as i32,
            y: ((at.y - self.bounds.origin.y) * h / self.bounds.size.height) as i32,
            shape_id: self.shape.id,
            // CGCursorIsVisible is gone; a hidden cursor still shows as the arrow.
            hidden: false,
            // macOS has no public way to see another process's pointer lock.
            grabbed: false,
        })
    }

    fn take_new_shapes(&mut self) -> Vec<CursorShape> {
        if std::mem::replace(&mut self.sent, true) {
            Vec::new()
        } else {
            vec![self.shape.clone()]
        }
    }
}

/// Input through CGEventPost, which needs Accessibility.
struct MacControls {
    pid: i32,
    bounds: CGRect,
    scale: f64,
    size: (u32, u32),
    at: CGPoint,
    buttons: u8,
    modifiers: u8,
    /// The last press, for double clicks: button, when, count.
    click: (u8, Instant, i64),
}

impl MacControls {
    fn new(bounds: CGRect, scale: f64, size: (u32, u32), pid: i32) -> Self {
        Self {
            pid,
            bounds,
            scale,
            size,
            at: CGEvent::location(CGEvent::new(None).as_deref()),
            buttons: 0,
            modifiers: 0,
            click: (0, Instant::now(), 0),
        }
    }

    fn flags(&self) -> CGEventFlags {
        // HID 0xE0..0xE7: left ctrl, shift, alt, gui, then the right ones.
        let held = self.modifiers | (self.modifiers >> 4);
        [
            (1, CGEventFlags::MaskControl),
            (2, CGEventFlags::MaskShift),
            (4, CGEventFlags::MaskAlternate),
            (8, CGEventFlags::MaskCommand),
        ]
        .into_iter()
        .filter(|(bit, _)| held & bit != 0)
        .fold(CGEventFlags::empty(), |all, (_, flag)| all | flag)
    }

    fn post(&self, event: Option<CFRetained<CGEvent>>) {
        if let Some(event) = event {
            CGEvent::set_flags(Some(&event), self.flags());
            CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&event));
        }
    }

    fn mouse(&self, kind: CGEventType, button: CGMouseButton) -> Option<CFRetained<CGEvent>> {
        CGEvent::new_mouse_event(None, kind, self.at, button)
    }

    /// A move, as a drag while a button is held.
    fn moved(&self) -> Option<CFRetained<CGEvent>> {
        let (kind, button) = if self.buttons & button::LEFT != 0 {
            (CGEventType::LeftMouseDragged, CGMouseButton::Left)
        } else if self.buttons & button::RIGHT != 0 {
            (CGEventType::RightMouseDragged, CGMouseButton::Right)
        } else if self.buttons != 0 {
            (CGEventType::OtherMouseDragged, CGMouseButton::Center)
        } else {
            (CGEventType::MouseMoved, CGMouseButton::Left)
        };
        self.mouse(kind, button)
    }

    fn clamp(&self, point: CGPoint) -> CGPoint {
        let o = self.bounds.origin;
        CGPoint::new(
            point.x.clamp(o.x, o.x + self.bounds.size.width - 1.0),
            point.y.clamp(o.y, o.y + self.bounds.size.height - 1.0),
        )
    }
}

impl InputSink for MacControls {
    fn move_abs(&mut self, x: u16, y: u16) {
        let o = self.bounds.origin;
        let span = |v: u16, size: f64| f64::from(v) / 65535.0 * (size - 1.0).max(0.0);
        self.at = CGPoint::new(
            o.x + span(x, self.bounds.size.width),
            o.y + span(y, self.bounds.size.height),
        );
        self.post(self.moved());
    }

    fn move_rel(&mut self, dx: i16, dy: i16) {
        self.at = self.clamp(CGPoint::new(
            self.at.x + f64::from(dx) / self.scale,
            self.at.y + f64::from(dy) / self.scale,
        ));
        let event = self.moved();
        if let Some(event) = &event {
            CGEvent::set_integer_value_field(
                Some(event),
                CGEventField::MouseEventDeltaX,
                i64::from(dx),
            );
            CGEvent::set_integer_value_field(
                Some(event),
                CGEventField::MouseEventDeltaY,
                i64::from(dy),
            );
        }
        self.post(event);
    }

    fn button(&mut self, bit: u8, down: bool) {
        let (kind, button, number) = match (bit, down) {
            (button::LEFT, true) => (CGEventType::LeftMouseDown, CGMouseButton::Left, 0),
            (button::LEFT, false) => (CGEventType::LeftMouseUp, CGMouseButton::Left, 0),
            (button::RIGHT, true) => (CGEventType::RightMouseDown, CGMouseButton::Right, 1),
            (button::RIGHT, false) => (CGEventType::RightMouseUp, CGMouseButton::Right, 1),
            (_, true) => (CGEventType::OtherMouseDown, CGMouseButton::Center, 0),
            (_, false) => (CGEventType::OtherMouseUp, CGMouseButton::Center, 0),
        };
        let number = match bit {
            button::MIDDLE => 2,
            button::BACK => 3,
            button::FORWARD => 4,
            _ => number,
        };
        if down {
            self.buttons |= bit;
            let (last, when, count) = self.click;
            let count = if last == bit && when.elapsed() < Duration::from_millis(400) {
                count + 1
            } else {
                1
            };
            self.click = (bit, Instant::now(), count);
        } else {
            self.buttons &= !bit;
        }
        let event = self.mouse(kind, button);
        if let Some(event) = &event {
            CGEvent::set_integer_value_field(
                Some(event),
                CGEventField::MouseEventButtonNumber,
                number,
            );
            CGEvent::set_integer_value_field(
                Some(event),
                CGEventField::MouseEventClickState,
                self.click.2,
            );
        }
        self.post(event);
    }

    fn wheel(&mut self, dx: i32, dy: i32) {
        // CGEvent scrolls up and left for positive values.
        self.post(CGEvent::new_scroll_wheel_event2(
            None,
            CGScrollEventUnit::Line,
            2,
            -dy,
            -dx,
            0,
        ));
    }

    fn key(&mut self, usage: u16, down: bool) {
        if (0xe0..=0xe7).contains(&usage) {
            let bit = 1u8 << (usage - 0xe0);
            if down {
                self.modifiers |= bit;
            } else {
                self.modifiers &= !bit;
            }
        }
        if let Some(code) = mac_key(usage) {
            self.post(CGEvent::new_keyboard_event(None, code, down));
        }
    }

    fn text(&mut self, text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        // CGEventKeyboardSetUnicodeString takes at most 20 UTF-16 units an event.
        for chunk in units.chunks(20) {
            for down in [true, false] {
                let event = CGEvent::new_keyboard_event(None, 0, down);
                if let Some(event) = &event {
                    // SAFETY: `chunk` holds `chunk.len()` UTF-16 units.
                    unsafe {
                        CGEvent::keyboard_set_unicode_string(
                            Some(event),
                            chunk.len() as _,
                            chunk.as_ptr(),
                        )
                    };
                    CGEvent::post(CGEventTapLocation::HIDEventTap, Some(event));
                }
            }
        }
    }

    fn gamepad(&mut self, _pad: &Gamepad) {}
}

impl Controls for MacControls {
    fn flush(&mut self) -> Result<()> {
        Ok(())
    }

    fn focus(&mut self) {
        focus(self.pid);
    }

    fn set_size(&mut self, width: u32, height: u32) {
        self.size = (width, height);
    }
}

/// H.264 from VideoToolbox: High profile, real time, no frame reordering, low-latency rate
/// control, an IDR only when asked.
pub struct VideoToolbox {
    session: CFRetained<VTCompressionSession>,
    size: (usize, usize),
    fps: u32,
    bitrate: u32,
    force: bool,
    output: Arc<Mutex<Vec<Result<Option<AccessUnit>>>>>,
}

// SAFETY: a compression session may be used from any thread; each layer's encoder lives on that
// layer's thread alone.
unsafe impl Send for VideoToolbox {}

fn number(value: i64) -> CFRetained<CFNumber> {
    CFNumber::new_i64(value)
}

fn dictionary(pairs: &[(&CFString, &CFType)]) -> CFRetained<CFDictionary<CFString, CFType>> {
    let keys: Vec<&CFString> = pairs.iter().map(|(k, _)| *k).collect();
    let values: Vec<&CFType> = pairs.iter().map(|(_, v)| *v).collect();
    CFDictionary::from_slices(&keys, &values)
}

impl VideoToolbox {
    pub fn new(width: u32, height: u32, fps: u32, bitrate: u32) -> Result<Self> {
        let yes: &CFType = CFBoolean::new(true);
        let no: &CFType = CFBoolean::new(false);
        let (w, h) = (number(i64::from(width)), number(i64::from(height)));
        let format = number(i64::from(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange));
        // SAFETY: the keys are VideoToolbox's and CoreVideo's own constants.
        let (spec, attributes) = unsafe {
            (
                dictionary(&[(
                    kVTVideoEncoderSpecification_EnableLowLatencyRateControl,
                    yes,
                )]),
                dictionary(&[
                    (kCVPixelBufferPixelFormatTypeKey, &format),
                    (kCVPixelBufferWidthKey, &w),
                    (kCVPixelBufferHeightKey, &h),
                ]),
            )
        };
        let mut session: *mut VTCompressionSession = std::ptr::null_mut();
        // SAFETY: valid dictionaries, no output callback (each frame has an output handler),
        // and an out pointer to a local.
        let status = unsafe {
            VTCompressionSession::create(
                None,
                width as i32,
                height as i32,
                kCMVideoCodecType_H264,
                Some(spec.as_opaque()),
                Some(attributes.as_opaque()),
                None,
                None,
                std::ptr::null_mut(),
                NonNull::from(&mut session),
            )
        };
        os_status("VTCompressionSessionCreate", status)?;
        let session = NonNull::new(session)
            .ok_or_else(|| Error::new(ErrorKind::Io, "VideoToolbox made no session"))?;
        // SAFETY: VTCompressionSessionCreate returns the session retained, for the caller.
        let session = unsafe { CFRetained::from_raw(session) };
        let encoder = Self {
            session,
            size: (width as usize, height as usize),
            fps,
            bitrate,
            force: false,
            output: Arc::default(),
        };
        // SAFETY: VideoToolbox's own constants.
        unsafe {
            encoder.set(kVTCompressionPropertyKey_RealTime, yes)?;
            encoder.set(kVTCompressionPropertyKey_AllowFrameReordering, no)?;
            encoder.set(
                kVTCompressionPropertyKey_ProfileLevel,
                kVTProfileLevel_H264_High_AutoLevel,
            )?;
            encoder.set(
                kVTCompressionPropertyKey_MaxKeyFrameInterval,
                &number(1 << 30),
            )?;
            encoder.set(
                kVTCompressionPropertyKey_ExpectedFrameRate,
                &number(i64::from(fps)),
            )?;
            encoder.set(
                kVTCompressionPropertyKey_AverageBitRate,
                &number(i64::from(bitrate)),
            )?;
            os_status(
                "VTCompressionSessionPrepareToEncodeFrames",
                encoder.session.prepare_to_encode_frames(),
            )?;
        }
        Ok(encoder)
    }

    fn set(&self, key: &CFString, value: &CFType) -> Result<()> {
        // SAFETY: a valid session, key and value.
        let status = unsafe { VTSessionSetProperty(&self.session, key, Some(value)) };
        os_status(&format!("setting {key}"), status)
    }
}

impl VideoEncoder for VideoToolbox {
    fn encode(
        &mut self,
        frame: &I420,
        _damage: &[Damage],
        timestamp_us: u64,
    ) -> Result<Option<AccessUnit>> {
        if (frame.width, frame.height) != self.size {
            return Err(Error::new(
                ErrorKind::Io,
                "a frame does not match the encoder's size",
            ));
        }
        // SAFETY: the session's pool makes buffers of its own size and format (NV12); the
        // buffer is locked while its planes are written, each within bytes-per-row × rows.
        let buffer = unsafe {
            let pool = self
                .session
                .pixel_buffer_pool()
                .ok_or_else(|| Error::new(ErrorKind::Io, "VideoToolbox has no buffer pool"))?;
            let mut buffer: *mut CVPixelBuffer = std::ptr::null_mut();
            os_status(
                "CVPixelBufferPoolCreatePixelBuffer",
                CVPixelBufferPool::create_pixel_buffer(None, &pool, NonNull::from(&mut buffer)),
            )?;
            let buffer = CFRetained::from_raw(
                NonNull::new(buffer)
                    .ok_or_else(|| Error::new(ErrorKind::Io, "the pool made no buffer"))?,
            );
            os_status(
                "CVPixelBufferLockBaseAddress",
                CVPixelBufferLockBaseAddress(&buffer, CVPixelBufferLockFlags::empty()),
            )?;
            let plane = |i| {
                let base = CVPixelBufferGetBaseAddressOfPlane(&buffer, i).cast::<u8>();
                let stride = CVPixelBufferGetBytesPerRowOfPlane(&buffer, i);
                let rows = CVPixelBufferGetHeightOfPlane(&buffer, i);
                (!base.is_null())
                    .then(|| (std::slice::from_raw_parts_mut(base, stride * rows), stride))
            };
            if let (Some((luma, luma_stride)), Some((chroma, chroma_stride))) = (plane(0), plane(1))
            {
                i420_to_nv12(frame, luma, luma_stride, chroma, chroma_stride);
            }
            CVPixelBufferUnlockBaseAddress(&buffer, CVPixelBufferLockFlags::empty());
            buffer
        };
        let yes: &CFType = CFBoolean::new(true);
        // SAFETY: VideoToolbox's own constant.
        let force = std::mem::take(&mut self.force)
            .then(|| dictionary(&[(unsafe { kVTEncodeFrameOptionKey_ForceKeyFrame }, yes)]));
        let output = self.output.clone();
        let handler = RcBlock::new(
            move |status: i32, _flags: VTEncodeInfoFlags, sample: *mut CMSampleBuffer| {
                let unit = if status != 0 {
                    Err(Error::new(
                        ErrorKind::Io,
                        format!("VideoToolbox failed to encode ({status})"),
                    ))
                } else {
                    // SAFETY: null for a dropped frame, else valid for the handler's duration.
                    match unsafe { sample.as_ref() } {
                        Some(sample) => annex_b(sample),
                        None => Ok(None),
                    }
                };
                lock(&output).push(unit);
            },
        );
        // SAFETY: CMTimeMake has no preconditions.
        let pts = unsafe { CMTime::new(timestamp_us as i64, 1_000_000) };
        // SAFETY: a buffer of the session's pool, valid frame properties, and a handler block
        // VideoToolbox keeps until it ran. CompleteFrames returns once it has.
        unsafe {
            os_status(
                "VTCompressionSessionEncodeFrame",
                self.session.encode_frame_with_output_handler(
                    &buffer,
                    pts,
                    kCMTimeInvalid,
                    force.as_deref().map(|d| d.as_opaque()),
                    std::ptr::null_mut(),
                    RcBlock::as_ptr(&handler),
                ),
            )?;
            os_status(
                "VTCompressionSessionCompleteFrames",
                self.session.complete_frames(kCMTimeInvalid),
            )?;
        }
        lock(&self.output).pop().unwrap_or(Ok(None))
    }

    fn force_idr(&mut self, _why: Idr) {
        self.force = true;
    }

    fn reconfigure(&mut self, width: u32, height: u32) -> Result<()> {
        let fps = self.fps;
        let bitrate = self.bitrate;
        *self = VideoToolbox::new(width, height, fps, bitrate)?;
        Ok(())
    }

    fn set_bitrate(&mut self, bps: u32) {
        self.bitrate = bps;
        // SAFETY: VideoToolbox's own constant.
        let key = unsafe { kVTCompressionPropertyKey_AverageBitRate };
        if let Err(err) = self.set(key, &number(i64::from(bps))) {
            tracing::debug!("the bitrate stays: {}", err.message);
        }
    }
}

impl Drop for VideoToolbox {
    fn drop(&mut self) {
        // SAFETY: invalidating a session nothing encodes with any more.
        unsafe { self.session.invalidate() };
    }
}

/// An encoded sample buffer as an Annex B access unit, with SPS and PPS before an IDR.
fn annex_b(sample: &CMSampleBuffer) -> Result<Option<AccessUnit>> {
    let broken = || Error::new(ErrorKind::Io, "VideoToolbox wrote a broken access unit");
    // SAFETY: the sample buffer and its block buffer and format description are valid while
    // the output handler runs; `copy_data_bytes` writes `len` bytes into a buffer of `len`
    // bytes, and each parameter set pointer spans its reported size within the description.
    unsafe {
        let Some(block) = sample.data_buffer() else {
            return Ok(None);
        };
        let len = block.data_length();
        if len == 0 {
            return Ok(None);
        }
        let mut avcc = vec![0u8; len];
        os_status(
            "CMBlockBufferCopyDataBytes",
            block.copy_data_bytes(0, len, NonNull::from(&mut avcc[..]).cast()),
        )?;
        let description = sample.format_description().ok_or_else(broken)?;
        let mut sets: Vec<&[u8]> = Vec::new();
        for index in 0..2 {
            let (mut pointer, mut size) = (std::ptr::null(), 0usize);
            let status = CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                &description,
                index,
                &mut pointer,
                &mut size,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            if status != 0 || pointer.is_null() {
                return Err(broken());
            }
            sets.push(std::slice::from_raw_parts(pointer, size));
        }
        let (data, idr) = avcc_to_annex_b(&avcc, &sets).ok_or_else(broken)?;
        Ok(Some(AccessUnit { data, idr }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arrow_scales_with_the_display() {
        let one = arrow(1.0);
        assert_eq!((one.width, one.height), (12, 19));
        assert_eq!(&one.rgba[..4], &[0, 0, 0, 255]);
        let two = arrow(2.0);
        assert_eq!((two.width, two.height), (24, 38));
        assert_ne!(one.id, two.id);
    }

    #[test]
    fn videotoolbox_makes_annex_b_idrs_on_demand() {
        let mut encoder = VideoToolbox::new(640, 360, 30, 2_000_000).unwrap();
        let mut frame = I420::new(640, 360);
        let mut units = Vec::new();
        for i in 0..10u8 {
            frame.y.iter_mut().enumerate().for_each(|(p, y)| {
                *y = (p as u8).wrapping_add(i.wrapping_mul(7));
            });
            if i == 6 {
                encoder.force_idr(Idr::Entry);
            }
            let at = 1_000_000 + u64::from(i) * 33_333;
            if let Some(unit) = encoder.encode(&frame, &[], at).unwrap() {
                units.push((i, unit));
            }
            std::thread::sleep(Duration::from_millis(33));
        }
        assert!(units.len() >= 8, "{} of 10 frames came out", units.len());
        let idrs: Vec<u8> = units
            .iter()
            .filter(|(_, u)| u.idr)
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(idrs.first(), Some(&0), "the first frame is an IDR");
        assert!(idrs.contains(&6), "a forced IDR: {idrs:?}");
        let (_, first) = &units[0];
        let kinds: Vec<u8> = crate::screen::encode::nal_units(&first.data)
            .map(|n| n[0] & 0x1f)
            .collect();
        assert_eq!(&kinds[..2], &[7, 8], "SPS and PPS lead an IDR: {kinds:?}");
        assert!(kinds.contains(&5));
        assert!(
            crate::screen::encode::codec_string(&first.data)
                .is_some_and(|c| c.starts_with("avc3.64")),
            "High profile"
        );
        encoder.set_bitrate(500_000);
        assert!(encoder.encode(&frame, &[], 1_400_000).unwrap().is_some());
        encoder.reconfigure(320, 180).unwrap();
        let small = I420::new(320, 180);
        let unit = encoder.encode(&small, &[], 1_433_333).unwrap().unwrap();
        assert!(unit.idr, "a new size starts with an IDR");
    }

    #[test]
    fn a_capture_that_stops_first_says_why() {
        let feed = Feed::default();
        let err = feed
            .wait_first(Duration::ZERO, "com.apple.TextEdit")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Io);
        assert_eq!(
            err.message,
            "ScreenCaptureKit sent no frame of com.apple.TextEdit in 0 s"
        );
        feed.stop(Error::new(ErrorKind::PermissionDenied, "declined"));
        let err = feed
            .wait_first(Duration::from_secs(5), "com.apple.TextEdit")
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::PermissionDenied);
        assert_eq!(err.message, "declined");
        feed.put(I420::new(16, 16), 1, 0.0);
        assert!(
            feed.wait_first(Duration::ZERO, "com.apple.TextEdit")
                .is_ok()
        );
    }

    #[test]
    fn info_reports_the_permissions() {
        let info = info();
        assert_eq!(info.sources, [ScreenSourceKind::Sck]);
        assert_eq!(info.encoder, Some(ScreenEncoder::Videotoolbox));
        assert!(!info.input.gamepad);
        assert!(
            info.reason
                .as_deref()
                .is_some_and(|r| r.contains("gamepads are not supported on macOS"))
        );
    }
}
