//! Top-level orchestrator.
//!
//! Lifecycle:
//!   1. Connect MQTT signaling.
//!   2. Wait for an SDP offer from the browser (first offer = first viewer).
//!   3. The MQTT loop owns **signaling only**. On offer it wait-for-relay,
//!      publishes the answer, and installs the PeerConnection into the
//!      session so trickle ICE can be applied immediately. `app_process`
//!      and Agent Gateway bootstrap attach the encoder on a background
//!      task — they must never `await` on the signaling loop.
//!      Wait-for-relay stays: an empty answer never pairs.
//!   4. Pass H.264 AUs from scrcpy into the WebRTC peer.
//!   5. Forward DataChannel control messages back to the scrcpy control
//!      socket (no IPC, no Python involved).
//!   6. When the viewer disconnects, keep scrcpy running for a grace period
//!      so a page refresh can reconnect without losing the encoder.
//!   7. BWE / recovery restarts only the encoder (`app_process`) and keeps
//!      the WebRTC PeerConnection. Viewers flush on `stream_restarted`.

mod bwe;

use std::mem;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::task::JoinSet;
use tokio::time::{timeout, Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::adb::Adb;
use crate::bootstrap::{
    self, spawn_refresh_loop, BootstrapClient, BootstrapConfig, BootstrapEvent, BootstrapResponse,
    IceServerPayload, VideoCap,
};
use crate::camera::{CameraConfig, CameraSink, PushFrameOutcome};
use crate::config::Cli;
use crate::datachannel::{self, ControlIn};
use crate::mqtt::{
    MqttCredentials, MqttSignaling, MqttSignalingConfig, SignalRequest, SignalResponse,
};
use crate::observability::{
    HealthFlags, AUDIO_PACKETS_DROPPED, AUDIO_PACKETS_TOTAL, BWE_ESTIMATE_BPS,
    CAMERA_FRAMES_DROPPED, CAMERA_FRAMES_TOTAL, CAMERA_PLI_TOTAL, CONTROL_MESSAGES_TOTAL,
    ENCODER_RESTARTS_TOTAL, FIRST_KEYFRAME_SENT_TOTAL, ICE_DISCONNECTS_TOTAL, ICE_RECOVERIES_TOTAL,
    ICE_RECOVERY_SECONDS, PLI_COUNT_TOTAL, POST_CONNECT_KEYFRAMES_TOTAL, SCRCPY_RECONNECTS_TOTAL,
    SCRCPY_RUNNING, VIDEO_FRAMES_DROPPED, VIDEO_FRAMES_TOTAL, VIEWER_BITRATE_BPS, VIEWER_CONNECTED,
    VIEWER_FIRST_FRAME_SECONDS, VIEWER_FPS, VIEWER_PACKETS_LOST, VIEWER_RTT_MS,
};
use crate::scrcpy::protocol::{KeyAction, TouchAction};
use crate::scrcpy::{
    AudioReader, ControlSocket, ScrcpyServer, ScrcpyServerConfig, ScrcpySessionParts,
    ScrcpyShutdown, VideoFrame, VideoReader,
};
use crate::signaling::Signaling;
use crate::webrtc::{
    resolve_ice_hosts_to_ipv4, CameraFrame, IceServer, NegotiationKind, PeerEvent, PeerOptions,
    RemoteIceInit, VideoTransport, WebRtcPeer,
};

use self::bwe::{
    combine_estimates, encoder_restart_kind, revert_rung_after_failed_generation, video_eof_action,
    BweController, BweDecision, EncoderEofAction, EncoderRestartKind, EncoderRung,
    MIN_EOF_RESTART_GAP,
};

type ControlSlot = Arc<RwLock<Option<Arc<ControlSocket>>>>;

/// MQTT username expected by the EMQX JWT auth plugin. All device-scoped
/// connections log in as `device`; the JWT payload carries the true identity.
const MQTT_USERNAME: &str = "device";

/// How long we keep a scrcpy session + str0m peer alive after the viewer
/// appears to be gone (ICE disconnected/failed, or explicit `Close`
/// request). Inside this window:
///
///   * a subsequent `Offer` from the same `viewer_id` AND the same DTLS
///     fingerprint (i.e. the same live `RTCPeerConnection` doing
///     `createOffer({iceRestart: true})`) is handled as a cheap ICE
///     restart on the existing `WebRtcPeer` — no scrcpy bounce, no
///     black frame;
///   * a same-viewer `Offer` with a NEW DTLS fingerprint (page reload —
///     the browser mints a fresh certificate per `RTCPeerConnection`)
///     rebuilds the session silently: scrcpy restarts (~1-2 s black
///     frame) but no `viewer_kicked` is sent. An ICE restart can never
///     work here because str0m keeps the established DTLS session and
///     pins the fingerprint from the first offer;
///   * an `Offer` from a different `viewer_id` (or timeout) tears down
///     the stale session first, restoring the "most recent viewer wins"
///     semantics.
///
/// 30 s is a sweet spot: long enough to survive wifi handoff, tab
/// backgrounding on mobile Safari, and transient network blips; short
/// enough that a real device abandonment doesn't pin the encoder.
const SESSION_GRACE: Duration = Duration::from_secs(30);

/// Monotonic id for each installed ICE session. Encoder attach tasks
/// that finish after a replace must not bind sockets to the new peer.
static NEXT_INSTALL_ID: AtomicU64 = AtomicU64::new(1);

/// A new session already owns its first encoder start, so a failure of that
/// start is matched like the failure of any later one.
const FIRST_ENCODER_GENERATION: u64 = 1;

fn encoder_event_matches(live: (u64, u64), event: (u64, u64)) -> bool {
    live == event
}

/// Initial bootstrap runs while the pod's networking sidecars are still
/// converging. Retry only transport-level failures; authentication and payload
/// errors are deterministic and must fail immediately.
const INITIAL_BOOTSTRAP_MAX_ATTEMPTS: usize = 8;
const INITIAL_BOOTSTRAP_MAX_RETRY_DELAY: Duration = Duration::from_secs(8);

/// Control messages the event pump fires into `Bridge::run`'s main loop
/// so the grace-timer state machine lives in exactly one place. The
/// event pump is per-session and must not own grace state directly — it
/// only knows viewer identity and health transitions.
#[derive(Debug)]
enum BridgeInternalEvent {
    /// Peer reached `Connected` (or came back after an ICE blip). The
    /// main loop clears grace if it was armed for the matching viewer.
    ViewerConnected { viewer_id: String, install_id: u64 },
    /// Peer observed something that might turn into session death:
    /// `IceConnectionState::Disconnected` (transient) or `Failed`
    /// (requires ICE restart to recover). The main loop arms / extends
    /// the grace window; no teardown happens unless the window expires.
    ViewerUnhealthy {
        viewer_id: String,
        install_id: u64,
        reason: &'static str,
    },
    /// The named viewer's session is being (or has already been) torn
    /// down deliberately — by a newer viewer replacing it (`on_offer`
    /// kick path) or by scrcpy dying underneath it (`run_video_pump`
    /// video-eof). The main loop uses this to drop any grace window
    /// still pointing at the dead viewer so it can't expire later and
    /// accidentally shut down a freshly installed session belonging
    /// to someone else.
    ClearGraceFor { viewer_id: String, install_id: u64 },
    /// Restart scrcpy (`app_process`) without closing the WebRTC peer.
    /// `generation` must still match `Session.encoder_generation` or the
    /// event is ignored (stale pump / overlapping BWE).
    RestartEncoder {
        install_id: u64,
        viewer_id: String,
        generation: u64,
        reason: &'static str,
        target: Option<EncoderRung>,
    },
}

/// Grace-window state held locally by `Bridge::run`. Never shared
/// beyond the main loop.
struct SessionGrace {
    viewer_id: String,
    install_id: u64,
    deadline: tokio::time::Instant,
    reason: &'static str,
}

fn arm_grace(
    slot: &mut Option<SessionGrace>,
    viewer_id: String,
    install_id: u64,
    reason: &'static str,
) {
    let deadline = tokio::time::Instant::now() + SESSION_GRACE;
    match slot {
        Some(g) if g.viewer_id == viewer_id && g.install_id == install_id => {
            // Extend the existing window — repeated health signals for
            // the same viewer reset the clock so a viewer that keeps
            // flapping doesn't get kicked out by our grace timer.
            g.deadline = deadline;
            g.reason = reason;
            debug!(viewer = %g.viewer_id, %reason, "extended session grace");
        }
        _ => {
            info!(
                viewer = %viewer_id,
                %reason,
                grace_secs = SESSION_GRACE.as_secs(),
                "armed session grace — holding scrcpy + peer for reconnection"
            );
            *slot = Some(SessionGrace {
                viewer_id,
                install_id,
                deadline,
                reason,
            });
        }
    }
}

/// Extract the DTLS fingerprint from an SDP blob: the value of the first
/// `a=fingerprint:` line, whether it appears at session level or on the
/// first m-line (a single RTCPeerConnection uses one certificate, so all
/// occurrences are identical). The hash-algorithm prefix is kept and the
/// whole value is lowercased so comparisons are canonical regardless of
/// the producer's hex casing (browsers emit uppercase, str0m lowercase).
fn extract_dtls_fingerprint(sdp: &str) -> Option<String> {
    sdp.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix("a=fingerprint:")
            .map(|v| v.trim().to_ascii_lowercase())
    })
}

/// Short DTLS fingerprint for timeline logs (not for security decisions).
fn fingerprint_short(fp: Option<&str>) -> String {
    match fp {
        Some(s) if !s.is_empty() => {
            // Prefer the trailing hex bytes; full line is "sha-256 AA:BB:..."
            let hex: String = s
                .rsplit_once(' ')
                .map(|(_, h)| h)
                .unwrap_or(s)
                .chars()
                .filter(|c| c.is_ascii_hexdigit())
                .take(8)
                .collect();
            if hex.is_empty() {
                s.chars().take(12).collect()
            } else {
                hex
            }
        }
        _ => String::new(),
    }
}

/// Extract the remote ICE username fragment that identifies an ICE
/// generation. Media-only renegotiation keeps it stable; `restartIce()`
/// changes it. Reading this independently from the DTLS fingerprint lets the
/// bridge distinguish the two operations without coupling to webrtc-rs
/// internals.
fn extract_ice_ufrag(sdp: &str) -> Option<String> {
    sdp.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix("a=ice-ufrag:")
            .map(|value| value.trim().to_owned())
    })
}

fn classify_in_place_negotiation(
    session_ice_ufrag: Option<&str>,
    offer_ice_ufrag: Option<&str>,
) -> NegotiationKind {
    match (session_ice_ufrag, offer_ice_ufrag) {
        (Some(session), Some(offer)) if session == offer => NegotiationKind::MediaRenegotiation,
        _ => NegotiationKind::IceRestart,
    }
}

/// Decide whether a same-viewer offer may be applied to the existing peer.
///
/// Only a genuine `createOffer({iceRestart: true})` from the SAME
/// `RTCPeerConnection` qualifies — and the DTLS certificate (thus the
/// `a=fingerprint` value) is the invariant that identifies it. A page
/// reload keeps the viewerId (sessionStorage) but mints a fresh
/// certificate. Handing a new-certificate offer to the old peer mixes two
/// connection identities and can wedge the browser in an endless
/// "Connecting" loop.
///
/// Missing fingerprints on either side disqualify the fast path:
/// correctness (full rebuild always works) beats the optimization.
fn fast_path_eligible(session_fp: Option<&str>, offer_fp: Option<&str>) -> bool {
    match (session_fp, offer_fp) {
        (Some(s), Some(o)) => s == o,
        _ => false,
    }
}

/// ICE liveness of the one session this process owns.
///
/// Checking / Connected vs Disconnected still drives skip-restart and
/// session grace. It is **not** a gate on answering a new offer: a new
/// DTLS fingerprint means the viewer already discarded the old
/// PeerConnection, so the offer must take the silent full-rebuild path
/// even while ICE still looks Connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IcePhase {
    Checking = 0,
    Connected = 1,
    Disconnected = 2,
}

impl IcePhase {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Connected,
            2 => Self::Disconnected,
            _ => Self::Checking,
        }
    }
}

pub struct Bridge {
    cli: Cli,
    health: HealthFlags,
    /// Current set of ICE servers to advertise to the browser. Populated
    /// from the Agent Gateway bootstrap response (primary) and optionally
    /// augmented by CLI `--ice-urls` entries (dev-only override, see
    /// [`merge_ice_servers`]). Shared with the bootstrap refresh loop so
    /// that TURN credential rotation takes effect on the very next
    /// `on_offer` without a restart.
    ice_servers: Arc<RwLock<Vec<IceServer>>>,
    /// Uplink sink for the viewer's shared browser webcam → in-guest ReDroid
    /// virtual camera. Bridge-global with a RESIDENT socket (connects at
    /// startup, reconnects on drop); survives session rebuilds, so a page
    /// reload that renegotiates doesn't strand it.
    camera_sink: CameraSink,
    /// Receiver of reverse `CamInUse` events from the vHAL (an in-guest app
    /// opened/closed the camera). Consumed once by `run()`, which forwards
    /// the edges to the current viewer as `camera_needed` datachannel
    /// messages. Option so `run(self)` can take it out of the shared struct.
    cam_events: Option<tokio::sync::mpsc::Receiver<bool>>,
    /// Last known in-guest camera usage. Replayed to a viewer whose control
    /// datachannel (re)opens, so late-joining viewers auto-start capture.
    cam_in_use: Arc<std::sync::atomic::AtomicBool>,
    /// Shared Agent Gateway client. Offers re-fetch stream-params `video`
    /// in parallel with ICE gather so a viewer GET that persisted a
    /// viewport applies on this encoder start, not on the next JWT
    /// refresh ~10 minutes later.
    bootstrap_client: Option<BootstrapClient>,
    /// SKU / viewport encoder ceiling. BWE writes the *live* rung into
    /// `ScrcpyServerConfig.max_width`; this atomic stays at the cap so a
    /// failed 720p downshift can revert to 1080p instead of crash-looping.
    encoder_cap_width: Arc<AtomicU32>,
    /// Session floor after a failed lower rung. `0` means 720p is still
    /// allowed; raised to the SKU cap when 720p dies before a keyframe.
    encoder_floor_width: Arc<AtomicU32>,
}

impl Bridge {
    pub fn new(cli: Cli, health: HealthFlags) -> Self {
        let (camera_sink, cam_events) = CameraSink::spawn(cli.camera_sink_addr.clone());
        let encoder_cap_width = Arc::new(AtomicU32::new(cli.max_width));
        Self {
            cli,
            health,
            ice_servers: Arc::new(RwLock::new(Vec::new())),
            camera_sink,
            cam_events: Some(cam_events),
            cam_in_use: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            bootstrap_client: None,
            encoder_cap_width,
            encoder_floor_width: Arc::new(AtomicU32::new(0)),
        }
    }

    pub async fn run(mut self) -> Result<()> {
        let (mqtt, mut sig_rx, initial_video, initial_bootstrap) = if self.cli.native_stdio {
            let (signal, rx, ice) = Signaling::stdio().await?;
            // Native mode has no implicit public STUN configuration. The
            // parent owns the complete short-lived ICE configuration.
            self.cli.ice_urls.clear();
            store_resolved_ice_servers(&self.ice_servers, &ice, &self.cli).await;
            self.health.mqtt_connected.store(true, Ordering::Relaxed);
            (Arc::new(signal), rx, None, None)
        } else {
            if self.cli.agent_gateway_url.is_empty()
                || self.cli.bridge_private_key_file.is_empty()
                || self.cli.bridge_public_key_file.is_empty()
            {
                anyhow::bail!("MQTT mode requires gateway and identity files");
            }
            let (creds, bootstrap) = self.resolve_initial_credentials().await?;
            store_resolved_ice_servers(&self.ice_servers, &bootstrap.ice_servers, &self.cli).await;
            let topic_prefix = bootstrap.device_topic.trim();
            if topic_prefix.is_empty() {
                anyhow::bail!("bootstrap response missing deviceTopic");
            }
            let (mqtt, rx) = MqttSignaling::connect(MqttSignalingConfig {
                broker_url: creds.broker_url,
                username: creds.username,
                token: creds.token,
                topic_prefix: topic_prefix.to_owned(),
                client_id: format!("scrcpy-bridge-{}", self.cli.device_id),
                connected_flag: self.health.mqtt_connected.clone(),
            })
            .await
            .context("connect mqtt")?;
            info!(
                device_id = %self.cli.device_id,
                topic_prefix,
                "scrcpy-bridge online, waiting for offer"
            );
            (
                Arc::new(Signaling::Mqtt(mqtt)),
                rx,
                bootstrap.video.clone(),
                Some(bootstrap),
            )
        };

        // 3. Session state (one active session at a time).
        //
        //    A `Session` bundles the peer, the scrcpy control sender, the
        //    spawned tasks (video/audio/event pump) and a `CancellationToken`
        //    that lets us tear all three down atomically. Starting a new
        //    session first cancels + joins the previous one, guaranteeing
        //    no zombie tasks ever touch a reborn scrcpy socket.
        //
        //    The encoder config lives in its own Arc so a future control-
        //    plane profile push can update knobs for the *next* scrcpy
        //    start without tearing the live peer. Viewer `configure` is
        //    no longer authoritative (Stream Protocol v1). Every
        //    `on_offer` snapshots this Arc when spawning a new
        //    ScrcpyServer.
        let current_session: Arc<Mutex<Option<Session>>> = Arc::new(Mutex::new(None));
        let mut initial_cfg = self.initial_scrcpy_config();
        if apply_bootstrap_video(&mut initial_cfg, initial_video.as_ref()) {
            info!(
                event = "bridge.bootstrap_video_applied",
                max_width = initial_cfg.max_width,
                bitrate = initial_cfg.bitrate,
                "initial encoder cap taken from bootstrap video"
            );
        }
        let scrcpy_cfg: Arc<RwLock<ScrcpyServerConfig>> = Arc::new(RwLock::new(initial_cfg));
        self.encoder_cap_width
            .store(scrcpy_cfg.read().await.max_width, Ordering::Relaxed);

        // Health signals from the per-session event pump flow through a
        // single mpsc so grace-window decisions live in one place. Cloned
        // into each new `run_event_pump` via `on_offer`.
        let (internal_tx, mut internal_rx) = mpsc::channel::<BridgeInternalEvent>(16);
        let mut grace: Option<SessionGrace> = None;
        let mut pending_remote_ice = PendingRemoteIce::default();

        // 4. JWT refresher. Failure here is fatal — without it the
        //    session dies when the first MQTT token expires. The same
        //    loop applies a later viewport-selected `video` cap.
        if let Some(initial_bootstrap) = initial_bootstrap {
            self.spawn_bootstrap_refresh(
                initial_bootstrap,
                mqtt.clone(),
                scrcpy_cfg.clone(),
                current_session.clone(),
                internal_tx.clone(),
            )
            .await
            .context("start bootstrap refresher")?;
        }

        // Reverse camera-usage events (vHAL CMR1 kind=4): forward each edge
        // to the current viewer as a `camera_needed` datachannel message and
        // remember the latest state for datachannel-open replay (see the
        // ControlChannelOpen branch in run_event_pump).
        if let Some(mut cam_events) = self.cam_events.take() {
            let session_for_cam = current_session.clone();
            let cam_state = self.cam_in_use.clone();
            tokio::spawn(async move {
                while let Some(in_use) = cam_events.recv().await {
                    cam_state.store(in_use, Ordering::Relaxed);
                    let guard = session_for_cam.lock().await;
                    if let Some(session) = guard.as_ref() {
                        info!(
                            in_use,
                            "camera usage edge -> notifying viewer (camera_needed)"
                        );
                        let _ = session
                            .peer
                            .send_control_text(datachannel::build_camera_needed(in_use))
                            .await;
                    } else {
                        debug!(
                            in_use,
                            "camera usage edge with no viewer; will replay on connect"
                        );
                    }
                }
            });
        }

        loop {
            // `sleep_until` on a missing grace blocks forever; we want
            // the branch to never fire in that case. Using `pending`
            // keeps `select!` polling only the real inputs.
            let grace_fire = async {
                match grace.as_ref() {
                    Some(g) => tokio::time::sleep_until(g.deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;

                _ = grace_fire => {
                    if let Some(g) = grace.take() {
                        // Verify the active session still belongs to
                        // the viewer whose grace we armed. Between
                        // arming and expiry a different viewer may
                        // have replaced the session via `on_offer`,
                        // and we must NOT tear that one down. The
                        // `on_offer` kick path also sends
                        // `ClearGraceFor` to pre-empt this race, but
                        // this check is the authoritative safety net.
                        let mut guard = current_session.lock().await;
                        let owned = guard
                            .as_ref()
                            .map(|s| s.viewer_id == g.viewer_id && s.install_id == g.install_id)
                            .unwrap_or(false);
                        if owned {
                            if let Some(session) = guard.take() {
                                drop(guard);
                                info!(
                                    viewer = %g.viewer_id,
                                    reason = %g.reason,
                                    "session grace expired — shutting down scrcpy"
                                );
                                session.shutdown().await;
                                self.health.scrcpy_running.store(false, Ordering::Relaxed);
                                SCRCPY_RUNNING.set(0);
                                VIEWER_CONNECTED.set(0);
                                // Native viewers cannot renegotiate on this peer.
                                // Retire its input lease and TURN allocation too.
                                mqtt.closed(&g.viewer_id).await?;
                            }
                        } else {
                            info!(
                                viewer = %g.viewer_id,
                                reason = %g.reason,
                                "grace expired but session ownership changed — no teardown"
                            );
                        }
                    }
                }

                maybe_ev = internal_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        // Dropped only at process shutdown; exit cleanly.
                        break;
                    };
                    match ev {
                        BridgeInternalEvent::ViewerConnected { viewer_id, install_id } => {
                            if matches!(&grace, Some(g) if g.viewer_id == viewer_id && g.install_id == install_id) {
                                info!(viewer = %viewer_id, "viewer healthy again — cancelling grace");
                                grace = None;
                            }
                        }
                        BridgeInternalEvent::ViewerUnhealthy { viewer_id, install_id, reason } => {
                            // Only arm grace if this viewer is still the
                            // owner of the active session. A stale event
                            // for an already-replaced viewer would keep
                            // the new viewer's session on the hook.
                            let still_owner = {
                                let guard = current_session.lock().await;
                                guard.as_ref().map(|s| s.viewer_id == viewer_id && s.install_id == install_id).unwrap_or(false)
                            };
                            if still_owner {
                                arm_grace(&mut grace, viewer_id, install_id, reason);
                            }
                        }
                        BridgeInternalEvent::ClearGraceFor { viewer_id, install_id } => {
                            if matches!(&grace, Some(g) if g.viewer_id == viewer_id && g.install_id == install_id) {
                                info!(
                                    viewer = %viewer_id,
                                    "grace cleared — owning viewer is being torn down deliberately"
                                );
                                grace = None;
                            }
                        }
                        BridgeInternalEvent::RestartEncoder {
                            install_id,
                            viewer_id,
                            generation,
                            reason,
                            target,
                        } => {
                            // Managed phone control cannot silently resurrect capture after
                            // USB loss. Retire this exact encoder/peer and let BMA authorize
                            // a new viewing connection with no inherited input lease.
                            if reason == "encoder-start-error" && !mqtt.managed() {
                                continue; // MQTT keeps its peer across encoder failures.
                            }
                            if mqtt.managed() && retires_native_encoder(reason) {
                                let retired = {
                                    let mut guard = current_session.lock().await;
                                    if guard.as_ref().is_some_and(|s| s.viewer_id == viewer_id
                                        && encoder_event_matches((s.install_id, s.encoder_generation), (install_id, generation))) {
                                        guard.take()
                                    } else { None }
                                };
                                if let Some(session) = retired {
                                    session.shutdown().await;
                                    pending_remote_ice.clear();
                                    grace = None;
                                    self.health.scrcpy_running.store(false, Ordering::Relaxed);
                                    mqtt.closed(&viewer_id).await?;
                                }
                                continue;
                            }
                            let plan = {
                                let mut guard = current_session.lock().await;
                                let should_run = guard.as_ref().is_some_and(|session| {
                                    encoder_event_matches((session.install_id, session.encoder_generation), (install_id, generation))
                                        && session.viewer_id == viewer_id
                                        && !session.restarting_encoder.load(Ordering::Acquire)
                                });
                                if !should_run {
                                    debug!(
                                        viewer = %viewer_id,
                                        generation,
                                        reason,
                                        "stale encoder restart ignored"
                                    );
                                    None
                                } else if let Some(session) = guard.as_mut() {
                                    if matches!(reason, "video-eof" | "video-error") {
                                        let keyframes =
                                            session.keyframes_observed.load(Ordering::Relaxed);
                                        let lived = session.last_encoder_attached.elapsed();
                                        let live_width = scrcpy_cfg.read().await.max_width;
                                        let cap_width =
                                            self.encoder_cap_width.load(Ordering::Relaxed);
                                        if let Some(rung) = revert_rung_after_failed_generation(
                                            keyframes,
                                            live_width,
                                            cap_width,
                                        ) {
                                            self.encoder_floor_width
                                                .store(cap_width, Ordering::Relaxed);
                                            info!(
                                                event = "bridge.failed_rung_reverted",
                                                viewer = %viewer_id,
                                                generation,
                                                from_width = live_width,
                                                to_width = rung.max_width,
                                                "encoder died before a keyframe — reverting to SKU cap"
                                            );
                                            Some(prepare_encoder_restart(session, Some(rung), reason))
                                        } else if keyframes == 0 && lived < MIN_EOF_RESTART_GAP {
                                            let wait = MIN_EOF_RESTART_GAP.saturating_sub(lived);
                                            let tx = internal_tx.clone();
                                            let delayed_viewer = viewer_id.clone();
                                            tokio::spawn(async move {
                                                tokio::time::sleep(wait).await;
                                                if let Err(e) = tx
                                                    .send(BridgeInternalEvent::RestartEncoder {
                                                        install_id,
                                                        viewer_id: delayed_viewer,
                                                        generation,
                                                        reason,
                                                        target: None,
                                                    })
                                                    .await
                                                {
                                                    warn!(
                                                        error = %e,
                                                        "failed to requeue delayed eof encoder restart"
                                                    );
                                                }
                                            });
                                            debug!(
                                                viewer = %viewer_id,
                                                generation,
                                                wait_ms = wait.as_millis() as u64,
                                                "delaying eof encoder restart — previous generation died too fast"
                                            );
                                            None
                                        } else {
                                            Some(prepare_encoder_restart(session, target, reason))
                                        }
                                    } else {
                                        Some(prepare_encoder_restart(session, target, reason))
                                    }
                                } else {
                                    None
                                }
                            };
                            if let Some((plan, old_shutdown)) = plan {
                                let previous = Some(tokio::spawn(async move {
                                    let mut old_shutdown = old_shutdown;
                                    old_shutdown.shutdown().await;
                                }));
                                spawn_encoder_attach(
                                    self.health.clone(),
                                    scrcpy_cfg.clone(),
                                    current_session.clone(),
                                    internal_tx.clone(),
                                    plan,
                                    None,
                                    previous,
                                );
                            }
                        }
                    }
                }

                maybe_req = sig_rx.recv() => {
                    let Some(req) = maybe_req else { break; };
                    match req {
                        SignalRequest::Offer {
                            sdp,
                            viewer_id,
                            trace_id,
                        } => {
                            if mqtt.managed() && current_session.lock().await.is_some() {
                                // Native sessions never steal an existing viewer or
                                // silently reuse its control authority.
                                continue;
                            }
                            // Offer arriving inside our grace window
                            // for the same viewer cancels it — the
                            // viewer is driving a successful recovery.
                            if matches!(&grace, Some(g) if g.viewer_id == viewer_id) {
                                info!(viewer = %viewer_id, "offer arrived inside grace window — cancelling grace");
                                grace = None;
                            }
                            if let Err(e) = self
                                .on_offer(
                                    viewer_id.clone(),
                                    sdp,
                                    trace_id,
                                    &mqtt,
                                    &current_session,
                                    &scrcpy_cfg,
                                    internal_tx.clone(),
                                )
                                .await
                            {
                                error!(error = format!("{:#}", e), "handle offer failed");
                                pending_remote_ice.clear();
                                mqtt.closed(&viewer_id).await?;
                            } else {
                                flush_pending_remote_ice(
                                    &current_session,
                                    &mut pending_remote_ice,
                                )
                                .await;
                            }
                        }
                        SignalRequest::Ice {
                            candidate,
                            sdp_mid,
                            sdp_mline_index,
                        } => {
                            if let Some(init) =
                                parse_remote_ice(&candidate, sdp_mid, sdp_mline_index)
                            {
                                let guard = current_session.lock().await;
                                if let Some(session) = guard.as_ref() {
                                    if let Err(error) =
                                        session.peer.add_remote_ice(init).await
                                    {
                                        warn!(%error, "add remote ICE candidate");
                                    }
                                } else {
                                    pending_remote_ice.push(init);
                                    info!(
                                        buffered = pending_remote_ice.len(),
                                        "buffering remote ICE until peer exists"
                                    );
                                }
                            }
                        }
                        SignalRequest::Close { reason, viewer_id } => {
                            if mqtt.managed() {
                                let mut active = current_session.lock().await;
                                if active.as_ref().is_some_and(|s| s.viewer_id == viewer_id) {
                                    let session = active.take().unwrap();
                                    drop(active);
                                    session.shutdown().await;
                                    pending_remote_ice.clear();
                                    grace = None;
                                    self.health.scrcpy_running.store(false, Ordering::Relaxed);
                                    mqtt.closed(&viewer_id).await?;
                                }
                                continue;
                            }
                            // Don't tear down immediately — a viewer
                            // "close" is frequently followed by an
                            // automatic reconnect (page nav, tab
                            // switch, mobile backgrounding). Arm grace
                            // so the scrcpy encoder survives.
                            //
                            // Filter by viewer_id when the payload
                            // carries one: a stale tab closing after
                            // it was already replaced must NOT arm
                            // grace against the live session.
                            let owner = {
                                let guard = current_session.lock().await;
                                guard.as_ref().map(|s| (s.viewer_id.clone(), s.install_id))
                            };
                            match owner {
                                Some((v, install_id)) => {
                                    if !viewer_id.is_empty() && viewer_id != v {
                                        info!(
                                            %reason,
                                            close_viewer = %viewer_id,
                                            session_viewer = %v,
                                            "stale viewer close — ignoring"
                                        );
                                    } else {
                                        info!(%reason, viewer = %v, "viewer close — entering session grace");
                                        arm_grace(&mut grace, v, install_id, "viewer close");
                                    }
                                }
                                None => {
                                    info!(%reason, "viewer close received but no active session");
                                }
                            }
                        }
                    }
                }
            }
        }
        let active_session = current_session.lock().await.take();
        if let Some(session) = active_session {
            session.shutdown().await;
        }
        Ok(())
    }

    /// Build the initial `ScrcpyServerConfig` from CLI flags. Stream
    /// Protocol v1 treats those flags (and any later control-plane
    /// write to the shared `Arc<RwLock<ScrcpyServerConfig>>`) as the
    /// only encoder authority. Viewer `configure` messages are ignored.
    fn initial_scrcpy_config(&self) -> ScrcpyServerConfig {
        ScrcpyServerConfig {
            scrcpy_version: crate::SCRCPY_VERSION.to_string(),
            max_fps: self.cli.max_fps,
            max_width: self.cli.max_width,
            scrcpy_max_size: self.cli.scrcpy_max_size,
            bitrate: self.cli.bitrate,
            i_frame_interval: self.cli.i_frame_interval,
            audio: !self.cli.disable_audio,
            control: true,
            override_jar: self.cli.scrcpy_server_jar.clone(),
            remote_jar_path: self.cli.remote_jar_path.clone(),
        }
    }

    async fn on_offer(
        &self,
        viewer_id: String,
        offer_sdp: String,
        trace_id: String,
        mqtt: &Arc<Signaling>,
        current_session: &Arc<Mutex<Option<Session>>>,
        scrcpy_cfg: &Arc<RwLock<ScrcpyServerConfig>>,
        internal_tx: mpsc::Sender<BridgeInternalEvent>,
    ) -> Result<()> {
        let offer_t0 = Instant::now();
        // Extract the offer's DTLS fingerprint up front — `offer_sdp`
        // is consumed by the session construction below, and the fast
        // path needs it to decide eligibility.
        let offer_fingerprint = extract_dtls_fingerprint(&offer_sdp);
        let offer_ice_ufrag = extract_ice_ufrag(&offer_sdp);
        let dtls_fp_short = fingerprint_short(offer_fingerprint.as_deref());
        info!(
            event = "bridge.offer_received",
            viewer = %viewer_id,
            trace_id = %trace_id,
            dtls_fp_short = %dtls_fp_short,
            sdp_bytes = offer_sdp.len(),
            ice_ufrag = %offer_ice_ufrag.as_deref().unwrap_or(""),
            "received WebRTC offer"
        );

        // Viewport lives on Runtime (viewer GET stream-params). Refresh
        // it in the background so ICE gather is not blocked on China→
        // Singapore HTTPS (~2.5s). Fast-path ICE restart applies a
        // keep-PC encoder restart if the cap changed; cold start waits
        // for this task before `app_process` so the first encoder is
        // already at SKU ∩ viewport.
        let bootstrap_join = self.spawn_offer_bootstrap_refresh(scrcpy_cfg.clone());

        // Fast path — same viewer, same RTCPeerConnection, live peer:
        //   * The viewer side just re-ran `createOffer({iceRestart:
        //     true})` after detecting unhealthy (A2) or as part of a
        //     recovery from within our grace window.
        //   * str0m's `sdp_api().accept_offer` detects the new
        //     ice-ufrag/ice-pwd and performs a proper ICE restart
        //     without touching the DTLS session or the media track
        //     assignments, so there is zero black frame and no scrcpy
        //     bounce.
        //
        // Eligibility: non-empty viewer id (legacy viewers that
        // predate B3 sent empty strings and must not cross-contaminate
        // sessions) AND the viewer is still the owner of the current
        // session AND the offer carries the SAME DTLS fingerprint as
        // the offer that created the session (`fast_path_eligible`).
        //
        // The fingerprint check is what tells a genuine ICE restart
        // apart from a page reload. A reloaded page keeps its viewerId
        // (sessionStorage) but builds a brand-new RTCPeerConnection
        // with a fresh DTLS certificate. Feeding that offer to the
        // existing str0m peer can NEVER work: str0m pins the remote
        // fingerprint from the first offer (change/sdp.rs — only set
        // when `None`) and keeps the established DTLS session, so the
        // browser's new DTLS handshake either stalls forever (browser
        // stuck at "Connecting", retrying under the same viewerId — an
        // infinite loop) or completes and gets killed by the
        // fingerprint mismatch check. Such offers must take the
        // silent-rebuild path below instead.
        //
        // str0m 0.9 has no "unrecoverable" state we can check — if
        // accept_offer itself fails we fall through to the replace
        // path below (Fix B).
        if !viewer_id.is_empty() {
            let peer_opt = {
                let guard = current_session.lock().await;
                guard
                    .as_ref()
                    .filter(|s| s.viewer_id == viewer_id)
                    .map(|s| {
                        (
                            s.install_id,
                            s.peer.clone(),
                            s.remote_fingerprint.clone(),
                            s.remote_ice_ufrag.clone(),
                            IcePhase::from_u8(s.ice_phase.load(Ordering::Acquire)),
                        )
                    })
            };
            if let Some((install_id, peer, session_fingerprint, session_ice_ufrag, ice_phase)) =
                peer_opt
            {
                if fast_path_eligible(session_fingerprint.as_deref(), offer_fingerprint.as_deref())
                {
                    let kind = classify_in_place_negotiation(
                        session_ice_ufrag.as_deref(),
                        offer_ice_ufrag.as_deref(),
                    );
                    info!(
                        event = "bridge.fast_path_ice_restart",
                        viewer = %viewer_id,
                        trace_id = %trace_id,
                        dtls_fp_short = %dtls_fp_short,
                        ?kind,
                        "same-viewer offer → in-place negotiation (scrcpy preserved)"
                    );
                    // Clone the SDP so the replace path below can still
                    // consume it if str0m refuses the fast-path offer
                    // (e.g. the peer is in a state the SDP-state-machine
                    // can't reconcile). String clone is negligible vs.
                    // the alternative of losing a recovery opportunity.
                    match peer.accept_offer(offer_sdp.clone(), kind).await {
                        Ok(()) => {
                            if let Some(session) = current_session.lock().await.as_mut() {
                                if session.viewer_id == viewer_id
                                    && session.install_id == install_id
                                {
                                    session.remote_ice_ufrag = offer_ice_ufrag;
                                }
                            }
                            defer_viewport_encoder_restart(
                                bootstrap_join,
                                viewer_id.clone(),
                                install_id,
                                current_session.clone(),
                                internal_tx.clone(),
                            );
                            info!(
                                event = "bridge.fast_path_accept_ok",
                                viewer = %viewer_id,
                                trace_id = %trace_id,
                                elapsed_ms = offer_t0.elapsed().as_millis() as u64,
                                "in-place negotiation accepted"
                            );
                            return Ok(());
                        }
                        Err(e) => {
                            warn!(
                                event = "bridge.fast_path_accept_fail",
                                viewer = %viewer_id,
                                trace_id = %trace_id,
                                error = %e,
                                "fast-path accept_offer failed — falling back to full session rebuild"
                            );
                            // Fall through to the replace path below.
                            // The next block takes current_session, which
                            // will kick this (now-wedged) peer + scrcpy
                            // and spawn a fresh session — same semantics
                            // as a different-viewer takeover.
                        }
                    }
                } else {
                    // New DTLS fingerprint = the viewer already built a
                    // new RTCPeerConnection (reload, iframe remount,
                    // React effect). The old PC is gone on the client,
                    // so we must answer: silent full rebuild. Dropping
                    // this offer (`duplicate_pc_ignored`) left web
                    // stuck on "Connecting..." until ICE consent died.
                    info!(
                        event = "bridge.session_full_rebuild",
                        viewer = %viewer_id,
                        trace_id = %trace_id,
                        reason = "dtls_fingerprint_changed",
                        ?ice_phase,
                        session_fp_short = %fingerprint_short(session_fingerprint.as_deref()),
                        offer_fp_short = %dtls_fp_short,
                        "same-viewer offer with new DTLS fingerprint (page reload) — full rebuild"
                    );
                    // Fall through to the replace path below: same
                    // viewer_id means silent teardown, no viewer_kicked.
                }
            }
        }

        // Replace any existing session. Two distinct cases land here:
        //
        //   1. Different viewer taking over (`old.viewer_id != viewer_id`).
        //      The previous browser is still live and needs to be told
        //      explicitly why its session died — otherwise it would
        //      just see its DataChannel disappear and schedule endless
        //      reconnect attempts. Send `viewer_kicked` so its UI can
        //      surface the real reason.
        //
        //   2. Same viewer rebuilding after fast-path `accept_offer`
        //      refused to reconcile (`old.viewer_id == viewer_id`, see
        //      the fall-through comment above). This is the client's
        //      own ICE-restart retry hitting a wedged str0m peer — it
        //      is already waiting on MQTT for the answer to its new
        //      offer, and the "old" peer is the exact same browser tab.
        //      Sending `viewer_kicked` here would make the browser
        //      flip into its terminal `kicked` state ("Another viewer
        //      has connected — this session has ended") and ignore the
        //      fresh answer we're about to publish, stranding the user.
        //      For this case we MUST rebuild silently: the client will
        //      receive the new answer and seamlessly resume.
        //
        // Tear the old session off the signaling loop: cancel+reap in a
        // background task so trickle ICE for the new peer is not blocked.
        // Encoder attach waits for that task before grabbing adb-forward.
        let previous_session_shutdown = if let Some(old) = current_session.lock().await.take() {
            // Invalidate any grace window still pointing at the old
            // viewer — otherwise, if A was in grace and B just took
            // over, A's grace timer would expire later and shut down
            // B's freshly installed session (see the ownership check
            // in the `grace_fire` branch for the matching safety net).
            let _ = internal_tx
                .send(BridgeInternalEvent::ClearGraceFor {
                    viewer_id: old.viewer_id.clone(),
                    install_id: old.install_id,
                })
                .await;
            let replace_kind = if old.viewer_id != viewer_id {
                "different_viewer"
            } else {
                "same_viewer_rebuild"
            };
            info!(
                event = "bridge.session_replace_begin",
                viewer = %viewer_id,
                trace_id = %trace_id,
                old_viewer = %old.viewer_id,
                replace_kind = %replace_kind,
                "replacing existing session"
            );
            if old.viewer_id != viewer_id {
                info!(
                    old_viewer = %old.viewer_id,
                    new_viewer = %viewer_id,
                    "different viewer takeover — notifying old browser via viewer_kicked"
                );
                let _ = old
                    .peer
                    .send_control_text(datachannel::build_viewer_kicked(
                        "replaced by another viewer",
                    ))
                    .await;
                // Give the DataChannel a moment to flush the kick
                // payload before we rip the peer down.
                tokio::time::sleep(Duration::from_millis(100)).await;
            } else {
                info!(
                    viewer = %viewer_id,
                    "same-viewer rebuild (fast-path unavailable) — silent teardown, no kick"
                );
            }
            let recycle_t0 = Instant::now();
            info!(
                event = "bridge.old_recycle_begin",
                viewer = %viewer_id,
                trace_id = %trace_id,
                old_viewer = %old.viewer_id,
                "beginning old session shutdown"
            );
            let join = tokio::spawn(async move {
                old.shutdown().await;
            });
            info!(
                event = "bridge.old_recycle_spawned",
                viewer = %viewer_id,
                trace_id = %trace_id,
                elapsed_ms = recycle_t0.elapsed().as_millis() as u64,
                "old session shutdown running off the signaling loop"
            );
            Some(join)
        } else {
            info!(
                event = "bridge.session_replace_begin",
                viewer = %viewer_id,
                trace_id = %trace_id,
                replace_kind = "cold",
                "no existing session — cold start"
            );
            None
        };

        // Signaling: wait-for-relay, publish answer, install the PC.
        // Encoder I/O must not run here — it would stall trickle ICE.
        let extra_local_ips = self.resolve_extra_local_ips();
        let ice_servers = self.ice_servers.read().await.clone();
        let ice_gather_wait = Duration::from_millis(self.cli.ice_gather_wait_ms);
        let ice_t0 = Instant::now();
        let peer = spawn_peer_and_publish_answer(
            PeerOptions {
                force_relay: mqtt.force_relay(),
                ice_servers,
                local_bind: "0.0.0.0:0".parse().unwrap(),
                extra_local_ips,
                ice_gather_wait,
            },
            offer_sdp,
            mqtt.as_ref(),
            &viewer_id,
            &trace_id,
            &dtls_fp_short,
            offer_t0,
        )
        .await?;
        let ice_elapsed = ice_t0.elapsed();
        info!(
            event = "bridge.ice_session_installed",
            viewer = %viewer_id,
            trace_id = %trace_id,
            ice_elapsed_ms = ice_elapsed.as_millis() as u64,
            "ICE answer published; encoder attaches off the signaling loop"
        );

        let adb = Adb {
            serial: self.cli.adb_serial.clone(),
            host: self.cli.adb_host.clone(),
            port: self.cli.adb_port,
        };
        let plan = self
            .install_ice_session(
                peer,
                viewer_id.clone(),
                offer_fingerprint,
                offer_ice_ufrag,
                adb,
                mqtt.clone(),
                scrcpy_cfg.clone(),
                current_session.clone(),
                internal_tx.clone(),
                trace_id.clone(),
                dtls_fp_short.clone(),
                offer_t0,
            )
            .await;

        spawn_encoder_attach(
            self.health.clone(),
            scrcpy_cfg.clone(),
            current_session.clone(),
            internal_tx,
            plan,
            Some(bootstrap_join),
            previous_session_shutdown,
        );
        Ok(())
    }

    /// Peer + event pump only. Encoder sockets bind later via
    /// [`spawn_encoder_attach`]. Returns the attach plan for this install.
    async fn install_ice_session(
        &self,
        peer: WebRtcPeer,
        viewer_id: String,
        offer_fingerprint: Option<String>,
        offer_ice_ufrag: Option<String>,
        adb: Adb,
        mqtt: Arc<Signaling>,
        scrcpy_cfg: Arc<RwLock<ScrcpyServerConfig>>,
        current_session: Arc<Mutex<Option<Session>>>,
        internal_tx: mpsc::Sender<BridgeInternalEvent>,
        trace_id: String,
        dtls_fp_short: String,
        offer_t0: Instant,
    ) -> EncoderAttachPlan {
        let install_id = NEXT_INSTALL_ID.fetch_add(1, Ordering::Relaxed);
        let cancel = CancellationToken::new();
        let encoder_cancel = cancel.child_token();
        let mut tasks: JoinSet<()> = JoinSet::new();
        let keyframes_observed = Arc::new(AtomicU64::new(0));
        let restarting_encoder = Arc::new(AtomicBool::new(true));
        let ice_phase = Arc::new(AtomicU8::new(IcePhase::Checking as u8));
        let control_slot: ControlSlot = Arc::new(RwLock::new(None));
        let plan = EncoderAttachPlan {
            install_id,
            viewer_id: viewer_id.clone(),
            trace_id: trace_id.clone(),
            bind_generation: FIRST_ENCODER_GENERATION,
            adb: adb.clone(),
            apply_rung: None,
            announce_restarted: false,
            reason: "offer",
        };

        {
            let peer_for_evt = peer.clone();
            let cancel_for_evt = cancel.clone();
            let session_flag_for_evt = current_session.clone();
            let health = self.health.clone();
            let scroll_sensitivity = self.cli.scroll_sensitivity;
            let viewer_for_evt = viewer_id.clone();
            let camera_sink_for_evt = self.camera_sink.clone();
            let cam_in_use_for_evt = self.cam_in_use.clone();
            let ice_phase_for_evt = ice_phase.clone();
            let keyframes_for_evt = keyframes_observed.clone();
            let control_for_evt = control_slot.clone();
            let mqtt_evt = mqtt;
            let scrcpy_cfg_for_evt = scrcpy_cfg;
            let encoder_cap_for_evt = self.encoder_cap_width.clone();
            let encoder_floor_for_evt = self.encoder_floor_width.clone();
            let internal_tx_for_evt = internal_tx;
            let trace_for_evt = trace_id;
            tasks.spawn(async move {
                run_event_pump(
                    peer_for_evt,
                    mqtt_evt,
                    control_for_evt,
                    scrcpy_cfg_for_evt,
                    encoder_cap_for_evt,
                    encoder_floor_for_evt,
                    session_flag_for_evt,
                    health,
                    cancel_for_evt,
                    scroll_sensitivity,
                    viewer_for_evt,
                    trace_for_evt,
                    offer_t0,
                    dtls_fp_short,
                    internal_tx_for_evt,
                    keyframes_for_evt,
                    camera_sink_for_evt,
                    cam_in_use_for_evt,
                    ice_phase_for_evt,
                    install_id,
                )
                .await;
            });
        }

        *current_session.lock().await = Some(Session {
            install_id,
            viewer_id,
            remote_fingerprint: offer_fingerprint,
            remote_ice_ufrag: offer_ice_ufrag,
            peer,
            cancel,
            encoder_cancel,
            tasks,
            shutdown: ScrcpyShutdown::idle(adb),
            adb: plan.adb.clone(),
            control: control_slot,
            keyframes_observed,
            encoder_generation: FIRST_ENCODER_GENERATION,
            restarting_encoder,
            last_encoder_attached: std::time::Instant::now(),
            ice_phase,
        });
        plan
    }

    /// Resolve the concrete IPs to advertise as ICE host candidates. Prefers
    /// operator-pinned `--public-ips`; otherwise enumerates local interfaces
    /// (skipping loopback + IPv6 link-local, which str0m can't parse).
    fn resolve_extra_local_ips(&self) -> Vec<std::net::IpAddr> {
        let mut extra_local_ips = self
            .cli
            .public_ips
            .iter()
            .filter(|s| !s.trim().is_empty())
            .filter_map(|s| match s.trim().parse::<std::net::IpAddr>() {
                Ok(ip) => Some(ip),
                Err(e) => {
                    warn!(ip = %s, error = %e, "ignoring unparseable PUBLIC_IPS entry");
                    None
                }
            })
            .collect::<Vec<_>>();

        if extra_local_ips.is_empty() {
            match if_addrs::get_if_addrs() {
                Ok(ifaces) => {
                    for iface in ifaces {
                        let ip = iface.ip();
                        if ip.is_loopback() || ip.is_unspecified() {
                            continue;
                        }
                        if let std::net::IpAddr::V6(v6) = ip {
                            let seg = v6.segments()[0];
                            if (seg & 0xffc0) == 0xfe80 {
                                continue;
                            }
                        }
                        extra_local_ips.push(ip);
                    }
                    if extra_local_ips.is_empty() {
                        warn!(
                            "no non-loopback interfaces found; WebRTC will only work over loopback"
                        );
                    } else {
                        info!(count = extra_local_ips.len(), ips = ?extra_local_ips, "auto-enumerated host candidate IPs");
                    }
                }
                Err(e) => warn!(error = %e, "failed to enumerate interfaces for host candidates"),
            }
        }
        extra_local_ips
    }

    /// Pull credentials from Agent Gateway's `/api/v1/device/bootstrap`.
    ///
    /// This is the only supported credential path. Missing/empty key files,
    /// Transport failures are retried with a bounded exponential backoff so
    /// startup does not race the pod's DNS/network setup. Missing key files,
    /// rejected Ed25519 signatures, invalid responses, and a transport outage
    /// that outlives the retry budget surface as an `Err`; the bridge never
    /// falls back to a static MQTT token.
    async fn resolve_initial_credentials(
        &mut self,
    ) -> Result<(MqttCredentials, BootstrapResponse)> {
        if self.cli.bridge_private_key_file.is_empty() || self.cli.bridge_public_key_file.is_empty()
        {
            return Err(anyhow::anyhow!(
                "BRIDGE_PRIVATE_KEY_FILE and BRIDGE_PUBLIC_KEY_FILE are required"
            ));
        }
        let mut attempt = 1;
        let (creds, resp) = loop {
            match self.bootstrap_fetch().await {
                Ok(result) => break result,
                Err(error)
                    if attempt < INITIAL_BOOTSTRAP_MAX_ATTEMPTS
                        && is_transient_initial_bootstrap_error(&error) =>
                {
                    let delay = initial_bootstrap_retry_delay(attempt);
                    warn!(
                        attempt,
                        max_attempts = INITIAL_BOOTSTRAP_MAX_ATTEMPTS,
                        delay_ms = delay.as_millis(),
                        error = %error,
                        "initial bootstrap transport failure; retrying"
                    );
                    tokio::time::sleep(delay).await;
                    attempt += 1;
                }
                Err(error) => {
                    return Err(error).context("bootstrap fetch from Agent Gateway");
                }
            }
        };
        info!(
            broker = %mask_broker(&creds.broker_url),
            expires_at = resp.expires_at,
            ice_servers = resp.ice_servers.len(),
            "bootstrap credentials fetched from Agent Gateway"
        );
        Ok((creds, resp))
    }

    /// Load identity, perform a single `/bootstrap` round-trip, translate
    /// into MQTT credentials. Shared between startup and refresh.
    async fn bootstrap_fetch(&mut self) -> Result<(MqttCredentials, BootstrapResponse)> {
        let priv_b64 = bootstrap::read_private_key_file(&self.cli.bridge_private_key_file).await?;
        let pub_b64 = bootstrap::read_public_key_file(&self.cli.bridge_public_key_file).await?;
        let client = BootstrapClient::new(BootstrapConfig {
            base_url: self.cli.agent_gateway_url.clone(),
            private_key_b64: priv_b64,
            public_key_b64: pub_b64,
            request_timeout: Duration::from_secs(10),
        })?;
        let resp = client.fetch().await?;
        self.bootstrap_client = Some(client);
        let creds = MqttCredentials {
            broker_url: resp.mqtt_url.clone(),
            username: MQTT_USERNAME.to_string(),
            token: resp.mqtt_token.clone(),
        };
        Ok((creds, resp))
    }

    /// Re-fetch Agent Gateway `video` off the ICE path. The join handle
    /// is `true` when the encoder cap changed.
    fn spawn_offer_bootstrap_refresh(
        &self,
        scrcpy_cfg: Arc<RwLock<ScrcpyServerConfig>>,
    ) -> tokio::task::JoinHandle<bool> {
        let client = self.bootstrap_client.clone();
        let cap_width = self.encoder_cap_width.clone();
        tokio::spawn(async move {
            let Some(client) = client else {
                return false;
            };
            match client.fetch().await {
                Ok(resp) => {
                    let mut cfg = scrcpy_cfg.write().await;
                    let changed = apply_bootstrap_video(&mut cfg, resp.video.as_ref());
                    if changed {
                        cap_width.store(cfg.max_width, Ordering::Relaxed);
                        info!(
                            event = "bridge.bootstrap_video_applied",
                            max_width = cfg.max_width,
                            bitrate = cfg.bitrate,
                            max_fps = cfg.max_fps,
                            "encoder cap updated from bootstrap video"
                        );
                    }
                    changed
                }
                Err(error) => {
                    warn!(
                        error = %error,
                        "bootstrap video refresh failed; keeping last encoder cap"
                    );
                    false
                }
            }
        })
    }

    /// Spawn a background task that periodically refreshes the MQTT JWT via
    /// Agent Gateway and hot-swaps the underlying MQTT session. A loss of
    /// the refresh channel (e.g. Agent Gateway outage lasting past expiry)
    /// flips `health.mqtt_connected` to false so the k8s readinessProbe can
    /// evict the pod before EMQX does.
    async fn spawn_bootstrap_refresh(
        &self,
        initial: BootstrapResponse,
        mqtt: Arc<Signaling>,
        scrcpy_cfg: Arc<RwLock<ScrcpyServerConfig>>,
        current_session: Arc<Mutex<Option<Session>>>,
        internal_tx: mpsc::Sender<BridgeInternalEvent>,
    ) -> Result<()> {
        // Build a fresh client so we don't carry connection pools across
        // Bridge clones (there's only one bridge per process but future
        // refactors may change that).
        //
        // Key files are read through `bootstrap::read_private_key_file` /
        // `read_public_key_file` rather than `std::fs` so the `.key.json`
        // dispatch (shared with device-agent + beeos CLI) is honoured on
        // every refresh, not just at startup.
        let priv_b64 = bootstrap::read_private_key_file(&self.cli.bridge_private_key_file)
            .await
            .context("read bridge private key")?;
        let pub_b64 = bootstrap::read_public_key_file(&self.cli.bridge_public_key_file)
            .await
            .context("read bridge public key")?;
        let client = BootstrapClient::new(BootstrapConfig {
            base_url: self.cli.agent_gateway_url.clone(),
            private_key_b64: priv_b64,
            public_key_b64: pub_b64,
            request_timeout: Duration::from_secs(10),
        })?;

        let lead = Duration::from_secs(self.cli.jwt_refresh_lead_secs.max(5));
        let min_interval = Duration::from_secs(self.cli.jwt_refresh_min_interval_secs.max(5));
        let mut rx = spawn_refresh_loop(client, initial, lead, min_interval);

        let health = self.health.clone();
        let ice_store = self.ice_servers.clone();
        let cli_snapshot = self.cli.clone();
        let encoder_cap = self.encoder_cap_width.clone();
        tokio::spawn(async move {
            while let Some(evt) = rx.recv().await {
                match evt {
                    BootstrapEvent::Refreshed(resp) => {
                        // Rotate ICE servers first: TURN credentials
                        // returned by Runtime also expire with the JWT,
                        // so the next `on_offer` must see the fresh
                        // username/credential pair.
                        store_resolved_ice_servers(&ice_store, &resp.ice_servers, &cli_snapshot)
                            .await;

                        let profile_changed = {
                            let mut cfg = scrcpy_cfg.write().await;
                            let changed = apply_bootstrap_video(&mut cfg, resp.video.as_ref());
                            if changed {
                                encoder_cap.store(cfg.max_width, Ordering::Relaxed);
                            }
                            changed
                        };
                        if profile_changed {
                            if let Some((viewer_id, install_id, generation)) =
                                session_owner(&current_session).await
                            {
                                info!(
                                    event = "bridge.bootstrap_video_changed",
                                    viewer = %viewer_id,
                                    generation,
                                    "bootstrap video cap changed — keep-PC encoder restart"
                                );
                                if let Err(e) = internal_tx
                                    .send(BridgeInternalEvent::RestartEncoder {
                                        install_id,
                                        viewer_id,
                                        generation,
                                        reason: "bootstrap_video",
                                        target: None,
                                    })
                                    .await
                                {
                                    warn!(
                                        error = %e,
                                        "failed to queue bootstrap video encoder restart"
                                    );
                                }
                            }
                        }

                        let creds = MqttCredentials {
                            broker_url: resp.mqtt_url,
                            username: MQTT_USERNAME.to_string(),
                            token: resp.mqtt_token,
                        };
                        // `reconnect` updates the mqtt_connected health
                        // flag itself (truthful: Ok means the broker
                        // acknowledged the new session's subscription). On
                        // failure the signaling watchdog keeps retrying
                        // with these credentials every tick — no session
                        // is stranded until the next refresh event.
                        match mqtt.reconnect(creds).await {
                            Ok(_) => {
                                info!(
                                    expires_at = resp.expires_at,
                                    ice_servers = resp.ice_servers.len(),
                                    "MQTT credentials rotated"
                                );
                            }
                            Err(e) => {
                                warn!(
                                    error = format!("{e:#}"),
                                    "MQTT reconnect failed after credential refresh — watchdog will retry"
                                );
                            }
                        }
                    }
                    BootstrapEvent::Expired(reason) => {
                        // Runtime refused to issue a fresh token and the
                        // current one has expired. Signal health so the
                        // orchestrator can bounce us; the MQTT session will
                        // die on its own at the broker side.
                        warn!(%reason, "bootstrap expired — marking mqtt unhealthy");
                        health.mqtt_connected.store(false, Ordering::Relaxed);
                    }
                }
            }
        });

        Ok(())
    }
}

fn defer_viewport_encoder_restart(
    bootstrap_join: tokio::task::JoinHandle<bool>,
    viewer_id: String,
    owner_install_id: u64,
    current_session: Arc<Mutex<Option<Session>>>,
    internal_tx: mpsc::Sender<BridgeInternalEvent>,
) {
    tokio::spawn(async move {
        let changed = match bootstrap_join.await {
            Ok(changed) => changed,
            Err(error) => {
                warn!(
                    error = %error,
                    "offer bootstrap refresh task failed"
                );
                return;
            }
        };
        if !changed {
            return;
        }
        let Some((install_id, generation)) = session_generation(&current_session, &viewer_id).await
        else {
            return;
        };
        if install_id != owner_install_id {
            return;
        }
        info!(
            event = "bridge.offer_video_changed",
            viewer = %viewer_id,
            generation,
            "viewport cap changed on ICE restart — keep-PC encoder restart"
        );
        if let Err(error) = internal_tx
            .send(BridgeInternalEvent::RestartEncoder {
                install_id,
                viewer_id,
                generation,
                reason: "viewport",
                target: None,
            })
            .await
        {
            warn!(
                error = %error,
                "failed to queue viewport encoder restart"
            );
        }
    });
}

async fn store_resolved_ice_servers(
    ice_store: &Arc<RwLock<Vec<IceServer>>>,
    bootstrap: &[IceServerPayload],
    cli: &Cli,
) {
    let merged = merge_ice_servers(bootstrap, cli);
    let resolved = resolve_ice_hosts_to_ipv4(merged).await;
    *ice_store.write().await = resolved;
}

/// Merge the Agent Gateway bootstrap `iceServers` list (primary, Runtime-
/// owned, authoritative for TURN credentials) with any CLI `--ice-urls`
/// entries (dev-only override).
///
/// Merge rules:
/// 1. Bootstrap entries are copied verbatim, preserving each entry's own
///    `username` / `credential` pair. CLI TURN credentials MUST NOT leak
///    onto bootstrap servers — that would replace the short-lived
///    Runtime-signed password with a stale dev one.
/// 2. CLI entries are appended iff their URL string is not already
///    covered by bootstrap. They pick up `cli.turn_username` /
///    `cli.turn_credential` as their credentials. This mostly serves
///    local `cargo run` sessions where Runtime has no TURN config and
///    bootstrap therefore returns an empty list.
///
/// The result is a flat `Vec<IceServer>` ready to hand to `str0m` via
/// `PeerOptions.ice_servers`.
fn merge_ice_servers(bootstrap: &[IceServerPayload], cli: &Cli) -> Vec<IceServer> {
    let mut out: Vec<IceServer> = bootstrap
        .iter()
        .filter(|s| !s.urls.is_empty())
        .map(|s| IceServer {
            urls: s.urls.clone(),
            username: s.username.clone(),
            credential: s.credential.clone(),
        })
        .collect();

    let covered: std::collections::HashSet<String> =
        out.iter().flat_map(|s| s.urls.iter().cloned()).collect();

    for url in cli.ice_urls.iter() {
        let u = url.trim();
        if u.is_empty() || covered.contains(u) {
            continue;
        }
        out.push(IceServer {
            urls: vec![u.to_string()],
            username: cli.turn_username.clone(),
            credential: cli.turn_credential.clone(),
        });
    }
    out
}

fn initial_bootstrap_retry_delay(failed_attempt: usize) -> Duration {
    let exponent = failed_attempt.saturating_sub(1).min(3) as u32;
    Duration::from_secs(1_u64 << exponent).min(INITIAL_BOOTSTRAP_MAX_RETRY_DELAY)
}

fn is_transient_initial_bootstrap_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|error| error.is_connect() || error.is_timeout())
    })
}

/// Redact the token/query portion from an MQTT URL for logging.
fn mask_broker(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut u) => {
            u.set_query(None);
            let _ = u.set_password(None);
            u.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Session plumbing
// ---------------------------------------------------------------------------

/// Grouping of everything that belongs to a single browser connection. The
/// `Bridge::run` main loop holds at most one `Session` at a time and drops
/// the previous one (via `shutdown()`) before starting a new one, so three
/// invariants always hold:
///
/// 1. scrcpy sockets have exactly one reader/writer task each;
/// 2. cancelling the token causes all spawned tasks to exit on the next
///    await point (they all `select!` on `cancel.cancelled()`);
/// 3. scrcpy process is reaped after — not before — its readers have
///    observed EOF and exited.
pub(crate) struct Session {
    /// Identity of this ICE install. Encoder attach tasks compare this
    /// so a late `app_process` cannot bind to a replaced PeerConnection.
    install_id: u64,
    /// Stable per-browser identifier, echoed back by the viewer on
    /// every Offer. Used by the grace-window state machine to
    /// distinguish "same viewer reconnecting" (keep scrcpy) from
    /// "different viewer stealing the device" (kick + rebuild).
    viewer_id: String,
    /// Normalized DTLS fingerprint (`a=fingerprint:` value) from the
    /// offer that created this session. Browsers mint a fresh
    /// certificate per `RTCPeerConnection`, so a same-viewer offer
    /// carrying a DIFFERENT fingerprint means the page was reloaded
    /// and the old peer can never be recovered via ICE restart —
    /// str0m pins the fingerprint from the first offer and keeps the
    /// established DTLS session. See `fast_path_eligible`.
    remote_fingerprint: Option<String>,
    /// Remote ICE username fragment from the most recently accepted offer.
    /// A stable value means a media-only renegotiation; a changed value means
    /// a real ICE restart and begins a new relay-validation generation.
    remote_ice_ufrag: Option<String>,
    peer: WebRtcPeer,
    /// Cancels the whole session (event pump + encoder pumps + peer).
    cancel: CancellationToken,
    /// Child of `cancel`. Cancelled on encoder-only restart so video/audio
    /// pumps exit without taking the event pump or PeerConnection with them.
    encoder_cancel: CancellationToken,
    tasks: JoinSet<()>,
    shutdown: ScrcpyShutdown,
    adb: Adb,
    control: ControlSlot,
    keyframes_observed: Arc<AtomicU64>,
    encoder_generation: u64,
    restarting_encoder: Arc<AtomicBool>,
    last_encoder_attached: std::time::Instant,
    /// Shared with the event pump so `on_offer` can refuse a second
    /// PeerConnection while this one is still checking or connected.
    ice_phase: Arc<AtomicU8>,
}

impl Session {
    /// Cancel all tasks, wait for them to exit, then tear down scrcpy.
    /// After returning, the underlying adb forward rule is cleared and
    /// the scrcpy `app_process` has been reaped.
    pub(crate) async fn shutdown(mut self) {
        self.cancel.cancel();
        // Close the peer synchronously (this drops the webrtc-rs PC, which
        // also drops the UDP socket — unblocking any reader task).
        self.peer.close().await;
        // Drain tasks; they each race a `cancel.cancelled()` branch.
        while self.tasks.join_next().await.is_some() {}
        self.shutdown.shutdown().await;
    }
}

/// In-flight keyframe-recovery attempt. Armed when a PLI triggers a
/// `reset_video`; the watchdog tick later checks whether a fresh IDR
/// actually landed (via the shared `keyframes_observed` counter) and
/// either clears, retries, or escalates to a full session rebuild.
struct VideoRecovery {
    /// `keyframes_observed` snapshot at the moment the pending
    /// `reset_video` was issued. A higher value at the deadline means an
    /// IDR arrived and the decoder has recovered.
    baseline: u64,
    /// When to judge whether the reset took effect.
    deadline: Instant,
    /// `reset_video` attempts made so far this recovery cycle.
    attempts: u32,
}

/// Slack after a `reset_video` before we judge whether scrcpy produced a
/// fresh IDR. One encode cycle is ~50 ms at 20 fps; the rest is Wi-Fi /
/// scheduling jitter. Too short risks escalating before a healthy reset
/// lands; too long leaves the viewer green for longer.
const RECOVERY_CONFIRM: Duration = Duration::from_millis(500);
/// `reset_video` attempts before escalating to a full session rebuild.
/// Two tries (~1 s) clears a transiently-wedged encoder without stalling
/// the viewer on green indefinitely.
const MAX_RESET_ATTEMPTS: u32 = 2;
/// Floor between escalated session rebuilds, so a persistently broken
/// device cannot bounce scrcpy in a tight loop.
const REBUILD_THROTTLE: Duration = Duration::from_secs(5);
/// How often the recovery watchdog wakes to evaluate a pending reset.
const RECOVERY_TICK: Duration = Duration::from_millis(250);

/// Outcome of evaluating an in-flight [`VideoRecovery`] at a watchdog tick.
/// Pure data so the transition logic is unit-testable without async/IO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryDecision {
    /// Confirm window not yet elapsed — keep waiting.
    Pending,
    /// A fresh IDR landed after the reset — clear recovery.
    Confirmed,
    /// No IDR yet, attempts remain — issue another `reset_video`.
    Retry,
    /// Out of reset attempts and a rebuild is allowed now — rebuild session.
    Rebuild,
    /// Out of reset attempts but a rebuild happened too recently — give up
    /// this cycle and wait for the next PLI to re-arm.
    RebuildThrottled,
}

/// Pure decision for the keyframe-recovery watchdog.
///
/// `seen`/`baseline` are the shared IDR counter now vs. when the pending
/// `reset_video` was issued; `seen > baseline` means a new IDR arrived.
fn evaluate_recovery(
    seen: u64,
    baseline: u64,
    attempts: u32,
    deadline_reached: bool,
    rebuild_allowed: bool,
) -> RecoveryDecision {
    if !deadline_reached {
        return RecoveryDecision::Pending;
    }
    if seen > baseline {
        return RecoveryDecision::Confirmed;
    }
    if attempts < MAX_RESET_ATTEMPTS {
        return RecoveryDecision::Retry;
    }
    if rebuild_allowed {
        RecoveryDecision::Rebuild
    } else {
        RecoveryDecision::RebuildThrottled
    }
}

/// A natural scrcpy IDR is sufficient only when it is emitted after the
/// WebRTC transport becomes writable. If the video pump already observed an
/// IDR before `StreamReady`, request one more frame now that ICE/DTLS is up so
/// the decoder is not stranded until its first (often much later) RTCP PLI.
///
/// Waiting for at least one observed IDR also proves scrcpy's capture pipeline
/// is initialized, avoiding the `reset_video` startup race in which
/// `SurfaceCapture.invalidate()` can run before its listener is attached.
fn should_request_post_connect_keyframe(keyframes_observed: u64) -> bool {
    keyframes_observed > 0
}

/// After `StreamReady` the first IDR is sent on the current transport.
/// iOS is the only viewer that opens `label="video"`; the event pump
/// adopts DataChannel at that edge so this IDR is not burned on RTP.
/// A later RTP→DC switch (sealed-client 2.5s fallback, or an explicit
/// `set_video_transport`) still needs a fresh IDR: the RTP one never
/// reaches `AVSampleBufferDisplayLayer`, and the client's
/// `request_keyframe` is often throttled against that just-spent IDR.
fn should_reset_video_on_transport_switch(previous: VideoTransport, next: VideoTransport) -> bool {
    previous != next && next == VideoTransport::DataChannel
}

fn parse_video_transport_mode(mode: &str) -> Option<VideoTransport> {
    match mode {
        "datachannel" | "dc" | "data_channel" => Some(VideoTransport::DataChannel),
        "rtp" => Some(VideoTransport::Rtp),
        _ => None,
    }
}

/// Sealed iOS never sends `viewer_ready`. Log the first keyframe the
/// pump actually handed to each transport so bridge logs still show a
/// first-frame edge. A `datachannel` increment is the closest proxy
/// to "iOS can paint"; an `rtp` increment is what web/Android see.
fn should_log_first_keyframe_sent(
    last_logged: Option<VideoTransport>,
    current: VideoTransport,
    is_keyframe: bool,
) -> bool {
    is_keyframe && last_logged != Some(current)
}

async fn apply_video_transport(
    peer: &WebRtcPeer,
    control: Option<&Arc<ControlSocket>>,
    next: VideoTransport,
    reason: &'static str,
    keyframes_observed: u64,
) {
    let previous = peer.video_transport();
    if previous == next {
        debug!(
            reason,
            transport = next.as_str(),
            "video transport already applied"
        );
        return;
    }
    info!(
        event = "bridge.video_transport",
        reason,
        previous = previous.as_str(),
        next = next.as_str(),
        "video transport applied"
    );
    peer.set_video_transport(next);
    if should_reset_video_on_transport_switch(previous, next)
        && should_request_post_connect_keyframe(keyframes_observed)
    {
        if let Some(ctrl) = control {
            info!(
                reason,
                "video transport switched to datachannel — requesting IDR"
            );
            if let Err(e) = ctrl.reset_video().await {
                warn!(
                    error = %e,
                    reason,
                    "scrcpy reset_video after video transport switch"
                );
            }
        }
    }
}

/// Pump peer events out to MQTT, back into scrcpy control (PLI → reset_video,
/// DataChannel control messages → touches/keys/etc), and surface connection
/// state changes to the observability layer.
async fn live_control(slot: &ControlSlot) -> Option<Arc<ControlSocket>> {
    slot.read().await.clone()
}

fn retires_native_encoder(reason: &str) -> bool {
    matches!(
        reason,
        "video-eof" | "video-error" | "encoder-start-error" | "keyframe-stuck"
    )
}

/// A native gesture refers to a frame from exactly one encoder. Re-check
/// after the asynchronous USB authorization, before using the control socket.
async fn input_generation(
    current_session: &Arc<Mutex<Option<Session>>>,
    owner: u64,
    recovery: Option<&VideoRecovery>,
) -> Option<u64> {
    let guard = current_session.lock().await;
    let session = guard.as_ref()?;
    let frames = session.keyframes_observed.load(Ordering::Relaxed);
    (session.install_id == owner
        && !session.restarting_encoder.load(Ordering::Acquire)
        && frames > recovery.map_or(0, |attempt| attempt.baseline))
    .then_some(session.encoder_generation)
}

async fn session_generation(
    current_session: &Arc<Mutex<Option<Session>>>,
    viewer_id: &str,
) -> Option<(u64, u64)> {
    current_session
        .lock()
        .await
        .as_ref()
        .filter(|session| session.viewer_id == viewer_id)
        .map(|session| (session.install_id, session.encoder_generation))
}

async fn session_owner(
    current_session: &Arc<Mutex<Option<Session>>>,
) -> Option<(String, u64, u64)> {
    current_session.lock().await.as_ref().map(|session| {
        (
            session.viewer_id.clone(),
            session.install_id,
            session.encoder_generation,
        )
    })
}

struct EncoderAttachPlan {
    install_id: u64,
    viewer_id: String,
    trace_id: String,
    bind_generation: u64,
    adb: Adb,
    apply_rung: Option<EncoderRung>,
    announce_restarted: bool,
    reason: &'static str,
}

fn prepare_encoder_restart(
    session: &mut Session,
    target: Option<EncoderRung>,
    reason: &'static str,
) -> (EncoderAttachPlan, ScrcpyShutdown) {
    debug_assert_eq!(
        encoder_restart_kind(),
        EncoderRestartKind::KeepPeerConnection
    );
    session.restarting_encoder.store(true, Ordering::Release);
    session.encoder_generation = session.encoder_generation.wrapping_add(1);
    session.encoder_cancel.cancel();
    let bind_generation = session.encoder_generation;
    info!(
        event = "bridge.encoder_restart_begin",
        viewer = %session.viewer_id,
        generation = bind_generation,
        reason,
        target_width = target.map(|rung| rung.max_width),
        target_bitrate = target.map(|rung| rung.bitrate),
        "restarting scrcpy encoder — PeerConnection kept"
    );
    let old_shutdown = mem::replace(
        &mut session.shutdown,
        ScrcpyShutdown::idle(session.adb.clone()),
    );
    let plan = EncoderAttachPlan {
        install_id: session.install_id,
        viewer_id: session.viewer_id.clone(),
        trace_id: String::new(),
        bind_generation,
        adb: session.adb.clone(),
        apply_rung: target,
        announce_restarted: true,
        reason,
    };
    (plan, old_shutdown)
}

fn spawn_encoder_attach(
    health: HealthFlags,
    scrcpy_cfg: Arc<RwLock<ScrcpyServerConfig>>,
    current_session: Arc<Mutex<Option<Session>>>,
    internal_tx: mpsc::Sender<BridgeInternalEvent>,
    plan: EncoderAttachPlan,
    bootstrap_join: Option<tokio::task::JoinHandle<bool>>,
    previous_session_shutdown: Option<tokio::task::JoinHandle<()>>,
) {
    tokio::spawn(async move {
        if let Some(join) = previous_session_shutdown {
            if let Err(error) = join.await {
                warn!(
                    error = %error,
                    "previous session shutdown task failed"
                );
            }
        }
        if let Some(join) = bootstrap_join {
            match join.await {
                Ok(true) => {
                    info!(
                        event = "bridge.offer_encoder_cap_updated",
                        viewer = %plan.viewer_id,
                        "offer encoder cap updated from bootstrap video"
                    );
                }
                Ok(false) => {}
                Err(error) => {
                    warn!(
                        error = %error,
                        "offer bootstrap refresh task failed; starting encoder with last cap"
                    );
                }
            }
        }
        // A later offer may have replaced this session while shutdown/bootstrap
        // was pending. Do not start a capture for an already abandoned owner.
        let still_owner = current_session
            .lock()
            .await
            .as_ref()
            .is_some_and(|session| {
                session.install_id == plan.install_id && session.viewer_id == plan.viewer_id
            });
        if !still_owner {
            return;
        }
        if let Some(rung) = plan.apply_rung {
            let mut cfg = scrcpy_cfg.write().await;
            rung.apply(&mut cfg);
        }
        let cfg_snapshot = scrcpy_cfg.read().await.clone();
        let started = start_scrcpy_encoder(
            plan.adb.clone(),
            cfg_snapshot.clone(),
            &plan.viewer_id,
            &plan.trace_id,
        )
        .await;
        let (parts, encoder_elapsed) = match started {
            Ok(ok) => ok,
            Err(error) => {
                warn!(
                    error = format!("{error:#}"),
                    viewer = %plan.viewer_id,
                    reason = plan.reason,
                    "encoder start failed"
                );
                {
                    let mut guard = current_session.lock().await;
                    let Some(session) = guard.as_mut() else {
                        return;
                    };
                    if session.install_id != plan.install_id
                        || session.encoder_generation != plan.bind_generation
                    {
                        return;
                    }
                    session.restarting_encoder.store(false, Ordering::Release);
                    health.scrcpy_running.store(false, Ordering::Relaxed);
                    SCRCPY_RUNNING.set(0);
                }
                let _ = internal_tx
                    .send(BridgeInternalEvent::RestartEncoder {
                        install_id: plan.install_id,
                        viewer_id: plan.viewer_id,
                        generation: plan.bind_generation,
                        reason: "encoder-start-error",
                        target: None,
                    })
                    .await;
                return;
            }
        };

        let mut guard = current_session.lock().await;
        let Some(session) = guard.as_mut() else {
            drop(guard);
            let mut leftover = parts.shutdown;
            leftover.shutdown().await;
            return;
        };
        if session.install_id != plan.install_id || session.viewer_id != plan.viewer_id {
            drop(guard);
            let mut leftover = parts.shutdown;
            leftover.shutdown().await;
            return;
        }

        bind_encoder_parts(
            session,
            parts,
            &current_session,
            &internal_tx,
            plan.bind_generation,
        )
        .await;
        session.encoder_generation = plan.bind_generation;
        session.last_encoder_attached = std::time::Instant::now();
        session.restarting_encoder.store(false, Ordering::Release);

        if plan.announce_restarted {
            if let Err(error) = session
                .peer
                .send_control_text(datachannel::build_stream_restarted())
                .await
            {
                warn!(error = %error, "stream_restarted after encoder restart");
            }
            // Do not `reset_video` here. The new `app_process` has not
            // attached `SurfaceCapture`'s listener yet; scrcpy 3.1 NPEs
            // in `invalidate()` and the control thread dies, which is
            // the video-eof crash-loop on Redroid HWC. The new encoder
            // emits a natural IDR. `StreamReady` / PLI only reset after
            // `keyframes_observed > 0`, which proves the listener exists.
            ENCODER_RESTARTS_TOTAL
                .with_label_values(&[plan.reason])
                .inc();
        }

        health.scrcpy_running.store(true, Ordering::Relaxed);
        SCRCPY_RUNNING.set(1);
        SCRCPY_RECONNECTS_TOTAL.inc();
        info!(
            event = "bridge.encoder_attached",
            viewer = %plan.viewer_id,
            install_id = plan.install_id,
            generation = plan.bind_generation,
            reason = plan.reason,
            elapsed_ms = encoder_elapsed.as_millis() as u64,
            max_width = cfg_snapshot.max_width,
            bitrate = cfg_snapshot.bitrate,
            "encoder bound to live PeerConnection"
        );
    });
}

async fn bind_encoder_parts(
    session: &mut Session,
    parts: ScrcpySessionParts,
    current_session: &Arc<Mutex<Option<Session>>>,
    internal_tx: &mpsc::Sender<BridgeInternalEvent>,
    generation: u64,
) {
    session.shutdown = parts.shutdown;
    *session.control.write().await = parts.control;
    session.encoder_cancel = session.cancel.child_token();
    session.keyframes_observed.store(0, Ordering::Relaxed);
    spawn_media_pumps(
        &mut session.tasks,
        parts.video,
        parts.audio,
        session.peer.clone(),
        session.encoder_cancel.clone(),
        current_session.clone(),
        session.viewer_id.clone(),
        internal_tx.clone(),
        session.keyframes_observed.clone(),
        session.install_id,
        generation,
        session.restarting_encoder.clone(),
        session.control.clone(),
    );
}

async fn start_scrcpy_encoder(
    adb: Adb,
    cfg: ScrcpyServerConfig,
    viewer_id: &str,
    trace_id: &str,
) -> anyhow::Result<(ScrcpySessionParts, Duration)> {
    let scrcpy_t0 = Instant::now();
    info!(
        event = "bridge.scrcpy_start_begin",
        viewer = %viewer_id,
        trace_id = %trace_id,
        bitrate = cfg.bitrate,
        max_width = cfg.max_width,
        max_size = cfg.resolved_max_size(),
        max_fps = cfg.max_fps,
        "starting scrcpy server"
    );
    let mut server = ScrcpyServer::new(adb, cfg);
    server.start().await.context("start scrcpy server")?;
    let elapsed = scrcpy_t0.elapsed();
    info!(
        event = "bridge.scrcpy_start_end",
        viewer = %viewer_id,
        trace_id = %trace_id,
        elapsed_ms = elapsed.as_millis() as u64,
        "scrcpy server started"
    );
    Ok((server.split(), elapsed))
}

async fn spawn_peer_and_publish_answer(
    opts: PeerOptions,
    offer_sdp: String,
    mqtt: &Signaling,
    viewer_id: &str,
    trace_id: &str,
    dtls_fp_short: &str,
    offer_t0: Instant,
) -> anyhow::Result<WebRtcPeer> {
    let peer = WebRtcPeer::spawn(opts)?;
    peer.accept_offer(offer_sdp, NegotiationKind::Initial)
        .await
        .context("accept offer / wait for relay")?;
    publish_first_answer(&peer, mqtt, viewer_id, trace_id, dtls_fp_short, offer_t0).await?;
    Ok(peer)
}

/// Drain the peer event stream until the wait-for-relay answer is published
/// to MQTT. Called before the session event pump starts so the viewer is
/// not blocked on scrcpy `app_process`.
async fn publish_first_answer(
    peer: &WebRtcPeer,
    mqtt: &Signaling,
    viewer_id: &str,
    trace_id: &str,
    dtls_fp_short: &str,
    offer_t0: Instant,
) -> anyhow::Result<()> {
    loop {
        let event = timeout(Duration::from_secs(15), peer.next_event())
            .await
            .context("timed out waiting for answer SDP")?
            .ok_or_else(|| anyhow::anyhow!("peer closed before publishing answer"))?;
        match event {
            PeerEvent::Answer(sdp) => {
                let sdp_bytes = sdp.len();
                mqtt.publish_response(&SignalResponse::Answer { sdp })
                    .await
                    .context("publish answer")?;
                info!(
                    event = "bridge.answer_sent",
                    viewer = %viewer_id,
                    trace_id = %trace_id,
                    dtls_fp_short = %dtls_fp_short,
                    sdp_bytes,
                    elapsed_ms = offer_t0.elapsed().as_millis() as u64,
                    "answer published"
                );
                return Ok(());
            }
            PeerEvent::LocalIce(cand) => {
                let payload = serde_json::json!({
                    "candidate": cand,
                    "sdpMid": "0",
                    "sdpMLineIndex": 0,
                });
                if let Err(e) = mqtt
                    .publish_response(&SignalResponse::Ice { candidate: payload })
                    .await
                {
                    warn!(error = %e, "publish local ice before event pump");
                }
            }
            PeerEvent::Error(error) => {
                return Err(anyhow::anyhow!(error)).context("peer error before answer");
            }
            other => {
                // The first Answer is sent as soon as wait-for-relay
                // finishes, before the viewer can check. Anything else
                // here is unexpected and is dropped (not re-queued).
                warn!(
                    event = "bridge.answer_drain_unexpected",
                    kind = %peer_event_kind(&other),
                    "unexpected peer event while waiting to publish the first answer"
                );
            }
        }
    }
}

fn peer_event_kind(event: &PeerEvent) -> &'static str {
    match event {
        PeerEvent::Answer(_) => "answer",
        PeerEvent::LocalIce(_) => "local_ice",
        PeerEvent::Connected => "connected",
        PeerEvent::StreamReady => "stream_ready",
        PeerEvent::Disconnected => "disconnected",
        PeerEvent::ControlMessage(_) => "control_message",
        PeerEvent::ControlChannelOpen => "control_channel_open",
        PeerEvent::VideoDataChannelOpen => "video_data_channel_open",
        PeerEvent::KeyframeRequested => "keyframe_requested",
        PeerEvent::Error(_) => "error",
    }
}

fn spawn_media_pumps(
    tasks: &mut JoinSet<()>,
    video_reader: Option<VideoReader>,
    audio_reader: Option<AudioReader>,
    peer: WebRtcPeer,
    encoder_cancel: CancellationToken,
    current_session: Arc<Mutex<Option<Session>>>,
    viewer_id: String,
    internal_tx: mpsc::Sender<BridgeInternalEvent>,
    keyframes_observed: Arc<AtomicU64>,
    install_id: u64,
    generation: u64,
    restarting_encoder: Arc<AtomicBool>,
    control: ControlSlot,
) {
    if let Some(reader) = video_reader {
        let peer_for_video = peer.clone();
        let cancel_for_video = encoder_cancel.clone();
        let session_flag_for_video = current_session;
        let viewer_for_video = viewer_id;
        let internal_tx_for_video = internal_tx;
        let keyframes_for_video = keyframes_observed;
        tasks.spawn(async move {
            run_video_pump(
                reader,
                peer_for_video,
                cancel_for_video,
                session_flag_for_video,
                viewer_for_video,
                internal_tx_for_video,
                keyframes_for_video,
                install_id,
                generation,
                restarting_encoder,
                control,
            )
            .await;
        });
    } else {
        warn!("scrcpy video socket was not open — session starts without video");
    }

    if let Some(reader) = audio_reader {
        let peer_for_audio = peer;
        let cancel_for_audio = encoder_cancel;
        tasks.spawn(async move {
            run_audio_pump(reader, peer_for_audio, cancel_for_audio).await;
        });
    }
}

async fn run_event_pump(
    peer: WebRtcPeer,
    mqtt: Arc<Signaling>,
    control: ControlSlot,
    scrcpy_cfg: Arc<RwLock<ScrcpyServerConfig>>,
    encoder_cap_width: Arc<AtomicU32>,
    encoder_floor_width: Arc<AtomicU32>,
    current_session: Arc<Mutex<Option<Session>>>,
    health: HealthFlags,
    cancel: CancellationToken,
    scroll_sensitivity: f32,
    viewer_id: String,
    trace_id: String,
    offer_t0: Instant,
    dtls_fp_short: String,
    internal_tx: mpsc::Sender<BridgeInternalEvent>,
    keyframes_observed: Arc<AtomicU64>,
    camera_sink: CameraSink,
    cam_in_use: Arc<std::sync::atomic::AtomicBool>,
    ice_phase: Arc<AtomicU8>,
    owner_install_id: u64,
) {
    // Browsers emit PLI roughly every 200 ms after any packet loss. Scrcpy
    // needs ~1 encode cycle to emit a new IDR, so we rate-limit how often
    // we actually poke the device. The `StreamReady` edge is NOT subject
    // to this throttle — it fires exactly once per ICE session and is
    // what gets the very first frame on screen without waiting for PLI.
    const PLI_THROTTLE: Duration = Duration::from_millis(200);
    let mut last_reset_video = Instant::now() - Duration::from_secs(5);

    // Keyframe-recovery state machine (see `VideoRecovery`). `recovery` is
    // `Some` only while we're waiting to confirm a reset_video took effect.
    let mut recovery: Option<VideoRecovery> = None;
    let mut last_rebuild = Instant::now() - REBUILD_THROTTLE;
    let mut recovery_tick = tokio::time::interval(RECOVERY_TICK);
    recovery_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut bwe_tick = tokio::time::interval(Duration::from_secs(1));
    bwe_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let cap_width = encoder_cap_width.load(Ordering::Relaxed);
    let live_width = cap_width;
    let mut bwe = BweController::new(cap_width, live_width, std::time::Instant::now());
    let mut bwe_armed = false;
    let mut ice_disconnected_at: Option<Instant> = None;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                debug!("event pump cancelled");
                return;
            }
            // The direct USB host caps the encoder at the lowest rung. Other
            // native clients and MQTT keep their existing bandwidth adaptation.
            _ = bwe_tick.tick() => {
                if keyframes_observed.load(Ordering::Relaxed) == 0 {
                    continue;
                }
                if !bwe_armed {
                    bwe.lock_rung(std::time::Instant::now());
                    bwe_armed = true;
                }
                bwe.set_cap(encoder_cap_width.load(Ordering::Relaxed));
                bwe.set_floor(encoder_floor_width.load(Ordering::Relaxed));
                let snapshot = peer.query_bwe().await;
                let viewer_rx = VIEWER_BITRATE_BPS.get().max(0.0) as u64;
                let estimate = combine_estimates(
                    snapshot.available_outgoing_bps,
                    snapshot.outbound_video_bps,
                    viewer_rx,
                );
                if let Some(bps) = estimate {
                    BWE_ESTIMATE_BPS.set(bps as f64);
                }
                match bwe.observe(estimate, std::time::Instant::now()) {
                    BweDecision::Hold => {}
                    BweDecision::Downshift(rung) | BweDecision::Upshift(rung) => {
                        if let Some((install_id, generation)) =
                            session_generation(&current_session, &viewer_id).await
                        {
                            if install_id != owner_install_id { continue; }
                            info!(
                                event = "bridge.bwe_shift",
                                viewer = %viewer_id,
                                generation,
                                target_width = rung.max_width,
                                target_bitrate = rung.bitrate,
                                estimate_bps = estimate,
                                "BWE requested keep-PC encoder restart"
                            );
                            if let Err(e) = internal_tx
                                .send(BridgeInternalEvent::RestartEncoder {
                                    install_id,
                                    viewer_id: viewer_id.clone(),
                                    generation,
                                    reason: "bwe",
                                    target: Some(rung),
                                })
                                .await
                            {
                                warn!(error = %e, "failed to queue BWE encoder restart");
                            }
                        }
                    }
                }
            }
            _ = recovery_tick.tick() => {
                let Some(state) = recovery.as_ref() else { continue };
                let (baseline, attempts, deadline) =
                    (state.baseline, state.attempts, state.deadline);
                let seen = keyframes_observed.load(Ordering::Relaxed);
                let decision = evaluate_recovery(
                    seen,
                    baseline,
                    attempts,
                    Instant::now() >= deadline,
                    last_rebuild.elapsed() >= REBUILD_THROTTLE,
                );
                match decision {
                    RecoveryDecision::Pending => {}
                    RecoveryDecision::Confirmed => {
                        debug!("keyframe recovery confirmed — IDR observed after reset_video");
                        recovery = None;
                    }
                    RecoveryDecision::Retry => {
                        // Encoder recovery may have replaced the control socket;
                        // wait for its first IDR before requesting another reset.
                        if !should_request_post_connect_keyframe(seen) {
                            continue;
                        }
                        let next_attempt = attempts + 1;
                        warn!(attempt = next_attempt, "no IDR after reset_video — retrying");
                        if let Some(ctrl) = live_control(&control).await {
                            match ctrl.reset_video().await {
                                Ok(true) => {}
                                Ok(false) => continue,
                                Err(e) => {
                                    warn!(error = %e, "scrcpy reset_video retry");
                                    recovery = None;
                                    continue;
                                }
                            }
                        } else {
                            recovery = None;
                            continue;
                        }
                        recovery = Some(VideoRecovery {
                            baseline: seen,
                            deadline: Instant::now() + RECOVERY_CONFIRM,
                            attempts: next_attempt,
                        });
                    }
                    RecoveryDecision::RebuildThrottled => {
                        recovery = None;
                        warn!("keyframe recovery failed but rebuild throttled — waiting for next PLI");
                    }
                    RecoveryDecision::Rebuild => {
                        // reset_video repeatedly failed to produce an IDR.
                        // Restart the encoder only — keep the PeerConnection.
                        recovery = None;
                        last_rebuild = Instant::now();
                        warn!("video stuck after repeated reset_video — keep-PC encoder restart");
                        if let Some((install_id, generation)) =
                            session_generation(&current_session, &viewer_id).await
                        {
                            if install_id != owner_install_id { continue; }
                            if let Err(e) = internal_tx
                                .send(BridgeInternalEvent::RestartEncoder {
                                    install_id,
                                    viewer_id: viewer_id.clone(),
                                    generation,
                                    reason: "keyframe-stuck",
                                    target: None,
                                })
                                .await
                            {
                                warn!(error = %e, "failed to queue keyframe encoder restart");
                            }
                            if mqtt.managed() {
                                // No input can pass while the supervisor retires this peer.
                                return;
                            }
                        }
                    }
                }
            }
            evt = peer.next_event() => {
                let Some(evt) = evt else { return };
                if cancel.is_cancelled() { return; }
                match evt {
                    PeerEvent::Answer(sdp) => {
                        let sdp_bytes = sdp.len();
                        if let Err(e) = mqtt.publish_response(&SignalResponse::Answer { sdp }).await {
                            warn!(
                                event = "bridge.answer_sent",
                                viewer = %viewer_id,
                                trace_id = %trace_id,
                                error = %e,
                                "publish answer failed"
                            );
                        } else {
                            info!(
                                event = "bridge.answer_sent",
                                viewer = %viewer_id,
                                trace_id = %trace_id,
                                dtls_fp_short = %dtls_fp_short,
                                sdp_bytes,
                                elapsed_ms = offer_t0.elapsed().as_millis() as u64,
                                "answer published"
                            );
                        }
                    }
                    PeerEvent::LocalIce(cand) => {
                        let payload = serde_json::json!({
                            "candidate": cand,
                            "sdpMid": "0",
                            "sdpMLineIndex": 0,
                        });
                        if let Err(e) = mqtt
                            .publish_response(&SignalResponse::Ice { candidate: payload })
                            .await
                        {
                            warn!(error = %e, "publish local ice");
                        }
                    }
                    PeerEvent::Connected => {
                        ice_phase.store(IcePhase::Connected as u8, Ordering::Release);
                        VIEWER_CONNECTED.set(1);
                        if let Some(disconnected_at) = ice_disconnected_at.take() {
                            ICE_RECOVERIES_TOTAL.inc();
                            ICE_RECOVERY_SECONDS.observe(disconnected_at.elapsed().as_secs_f64());
                        }
                        // Clear any stale grace decision for this
                        // viewer — we're healthy again.
                        info!(
                            event = "bridge.ice_connected",
                            viewer = %viewer_id,
                            trace_id = %trace_id,
                            dtls_fp_short = %dtls_fp_short,
                            elapsed_ms = offer_t0.elapsed().as_millis() as u64,
                            "viewer ICE connected"
                        );
                        let _ = internal_tx
                            .send(BridgeInternalEvent::ViewerConnected {
                                viewer_id: viewer_id.clone(),
                                install_id: owner_install_id,
                            })
                            .await;
                    }
                    PeerEvent::StreamReady => {
                        // `StreamReady` means ICE/DTLS is writable. scrcpy
                        // commonly emits its natural SPS/PPS + first IDR while
                        // signaling is still in progress; that frame is then
                        // accepted by the peer pump but cannot reach the
                        // viewer. In production this left Android black for
                        // ~57 s until libwebrtc finally emitted a PLI.
                        //
                        // Only reset once an IDR has already passed through
                        // the video pump. Besides proving that the natural IDR
                        // was too early, this proves the capture listener is
                        // initialized and avoids resetVideo's startup NPE.
                        let baseline = keyframes_observed.load(Ordering::Relaxed);
                        if should_request_post_connect_keyframe(baseline) {
                            if let Some(ctrl) = live_control(&control).await {
                                info!(
                                    baseline,
                                    "stream ready after pre-connect IDR — requesting fresh keyframe"
                                );
                                match ctrl.reset_video().await {
                                    Ok(true) => {
                                        POST_CONNECT_KEYFRAMES_TOTAL.inc();
                                        recovery = Some(VideoRecovery {
                                            baseline,
                                            deadline: Instant::now() + RECOVERY_CONFIRM,
                                            attempts: 1,
                                        });
                                    }
                                    Ok(false) => {}
                                    Err(e) => warn!(error = %e, "scrcpy reset_video on stream ready"),
                                }
                            }
                        } else {
                            debug!("stream ready before first IDR — natural keyframe will be post-connect");
                        }
                    }
                    PeerEvent::Disconnected => {
                        ice_phase.store(IcePhase::Disconnected as u8, Ordering::Release);
                        VIEWER_CONNECTED.set(0);
                        if ice_disconnected_at.is_none() {
                            ICE_DISCONNECTS_TOTAL.inc();
                            ice_disconnected_at = Some(Instant::now());
                        }
                        info!(
                            event = "bridge.ice_disconnected",
                            viewer = %viewer_id,
                            trace_id = %trace_id,
                            "viewer ICE disconnected"
                        );
                        // str0m 0.9 does not distinguish transient vs
                        // fatal ICE failure — both collapse to the
                        // single `Disconnected` event here. We don't
                        // touch the session ourselves; the grace
                        // timer armed by the main loop is the only
                        // arbiter of teardown. If the same viewer
                        // comes back with a new offer, on_offer's
                        // fast path tries an ICE restart and falls
                        // back to a full rebuild iff str0m refuses.
                        let _ = internal_tx
                            .send(BridgeInternalEvent::ViewerUnhealthy {
                                viewer_id: viewer_id.clone(),
                                install_id: owner_install_id,
                                reason: "ice disconnected",
                            })
                            .await;
                    }
                    PeerEvent::ControlMessage(text) => {
                        let parsed = datachannel::parse(text.as_bytes());
                        let needs_gate = !matches!(parsed, Ok(ControlIn::Ping { .. } | ControlIn::Stats { .. } | ControlIn::ViewerReady { .. } | ControlIn::RequestKeyframe));
                        let permit = if mqtt.managed() && needs_gate {
                            let before = input_generation(&current_session, owner_install_id, recovery.as_ref()).await;
                            let decision = async {
                                let generation = before.ok_or_else(|| anyhow::anyhow!("video unavailable"))?;
                                let permit = mqtt.authorize(&viewer_id, &text).await?;
                                if input_generation(&current_session, owner_install_id, recovery.as_ref()).await != Some(generation) {
                                    if let Some(id) = permit {
                                        mqtt.not_dispatched(&id).await?;
                                    }
                                    anyhow::bail!("encoder changed during authorization");
                                }
                                Ok::<_, anyhow::Error>(permit)
                            }.await;
                            match decision {
                                Ok(id) => id,
                                Err(_) => {
                                    let input: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                                    let _ = peer.send_control_text(serde_json::json!({"type":"input_rejected", "request_id":input["request_id"], "reason":"control_not_authorized"}).to_string()).await;
                                    continue;
                                }
                            }
                        } else { None };
                        let ctrl = live_control(&control).await;
                        let outcome = if mqtt.managed() && needs_gate {
                            native_control(&text, ctrl.as_ref()).await
                        } else { forward_control(
                            &text,
                            ctrl.as_ref(),
                            &scrcpy_cfg,
                            &peer,
                            &health,
                            scroll_sensitivity,
                            &camera_sink,
                            keyframes_observed.load(Ordering::Relaxed),
                        )
                        .await };
                        if let Some(id) = permit {
                            let _ = mqtt.input_result(&id, outcome.is_ok()).await;
                            let input: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                            let _ = peer.send_control_text(serde_json::json!({"type":"input_result", "request_id":input["request_id"], "outcome":if outcome.is_ok() {"dispatched"} else {"unknown"}}).to_string()).await;
                        }
                        if let Err(e) = outcome { warn!(error = %e, "forward control"); }
                    }
                    PeerEvent::ControlChannelOpen => {
                        // Replay the device-camera usage flag so a viewer
                        // that (re)connects while an in-guest app already
                        // holds the camera open still auto-starts capture.
                        // Idle (false) is the viewer's default assumption —
                        // only the in-use state needs replay.
                        if cam_in_use.load(Ordering::Relaxed) {
                            info!("control channel open — replaying camera_needed(true)");
                            let _ = peer
                                .send_control_text(datachannel::build_camera_needed(true))
                                .await;
                        }
                    }
                    PeerEvent::VideoDataChannelOpen => {
                        // Web and Android only open `control` and stay on
                        // RTP. iOS is the only viewer that opens `video`.
                        // Adopt DC here so the first writable IDR lands on
                        // the path the sealed client can actually decode,
                        // instead of waiting for its 2.5s rtp-timeout
                        // `set_video_transport` (which it may never ack
                        // with `viewer_ready`).
                        let ctrl = live_control(&control).await;
                        apply_video_transport(
                            &peer,
                            ctrl.as_ref(),
                            VideoTransport::DataChannel,
                            "video-dc-open",
                            keyframes_observed.load(Ordering::Relaxed),
                        )
                        .await;
                    }
                    PeerEvent::KeyframeRequested => {
                        PLI_COUNT_TOTAL.inc();
                        if !should_request_post_connect_keyframe(keyframes_observed.load(Ordering::Relaxed)) {
                            continue;
                        }
                        // Already recovering: we drive reset_video on our own
                        // confirm-timeout schedule, so swallow the browser's
                        // PLI storm (it repeats every ~200 ms until an IDR
                        // lands) instead of re-issuing resets underneath it.
                        if recovery.is_some() {
                            continue;
                        }
                        let now = Instant::now();
                        if now.duration_since(last_reset_video) < PLI_THROTTLE {
                            continue;
                        }
                        last_reset_video = now;
                        if let Some(ctrl) = live_control(&control).await {
                            info!("PLI received — asking scrcpy for keyframe");
                            // Snapshot BEFORE the reset so a fresh IDR strictly
                            // after this point is what confirms recovery.
                            let baseline = keyframes_observed.load(Ordering::Relaxed);
                            match ctrl.reset_video().await {
                                Ok(true) => {}
                                Ok(false) => continue,
                                Err(e) => {
                                    warn!(error = %e, "scrcpy reset_video on PLI");
                                    continue;
                                }
                            }
                            recovery = Some(VideoRecovery {
                                baseline,
                                deadline: Instant::now() + RECOVERY_CONFIRM,
                                attempts: 1,
                            });
                        }
                    }
                    PeerEvent::Error(e) => {
                        // Fatal peer-loop exit — now also reached when
                        // `guard_str0m` catches a str0m panic instead of
                        // letting it abort the process. The WebRTC socket is
                        // already closed, so reap this session (if we still
                        // own it) the same way the video-eof path does and let
                        // the browser's reconnect land on a fresh session via
                        // `on_offer`. Without this the dead peer would linger
                        // with scrcpy still encoding into a closed socket.
                        warn!(%e, "peer error event — tearing down session for rebuild");
                        let owned_session = {
                            let mut guard = current_session.lock().await;
                            if guard.as_ref().is_some_and(|s| s.viewer_id == viewer_id && s.install_id == owner_install_id) {
                                guard.take()
                            } else { None }
                        };
                        if let Some(session) = owned_session {
                            let _ = internal_tx
                                .send(BridgeInternalEvent::ClearGraceFor {
                                    viewer_id: viewer_id.clone(),
                                    install_id: owner_install_id,
                                })
                                .await;
                            let _ = mqtt.closed(&viewer_id).await;
                            tokio::spawn(async move { session.shutdown().await; });
                            SCRCPY_RUNNING.set(0);
                        }
                        return;
                    }
                }
            }
        }
    }
}

/// Magic prefix on every video DataChannel message (`b"SCRC"` —
/// short, ASCII, big-endian on the wire so first-byte sniffing works).
const VIDEO_DC_MAGIC: u32 = 0x53435243;

/// Maximum bytes of *frame payload* per DataChannel message. Each
/// message also carries a 24-byte header. We pick **60 KB** to leave
/// safe headroom under the SCTP 64 KB default ceiling (sctp-proto
/// `max_message_size = 65536`) after DTLS overhead and SCTP chunk
/// framing. Chrome / iOS WebRTC negotiate at least this much so the
/// receiver always handles single-message reads of any fragment.
///
/// Smaller fragments would lose throughput (more header overhead per
/// kilobyte); larger fragments would risk hitting the per-stack
/// 64 KB hard limit on lossy SCTP middleboxes.
const VIDEO_DC_MAX_FRAGMENT_PAYLOAD: usize = 60 * 1024;

/// Wire format for one H.264 frame on the binary `video` DataChannel.
///
/// Header is 24 bytes, big-endian throughout. Payload is raw Annex-B
/// (the same bytes scrcpy emits on its video socket, no rewriting).
///
/// ```text
/// offset  size  field
/// ------  ----  -------------------------------------------------------
///   0      4    magic = "SCRC" (0x53435243)
///   4      1    flags     bit 0=config, bit 1=keyframe
///   5      1    frag_idx  (u8, 0-based fragment index of this message)
///   6      1    frag_count (u8, total fragments for the parent frame)
///   7      1    reserved
///   8      8    pts_us (BE u64; identical across all fragments of one frame)
///  16      4    frag_payload_len (BE u32; bytes that follow this header)
///  20      4    frame_id (BE u32; monotonic per-frame counter,
///               same across all fragments of one frame; iOS uses it
///               to group fragments belonging to the same frame even
///               under future unreliable-DC modes where SCTP ordering
///               doesn't apply)
///  24      *    Annex-B payload (this fragment's slice)
/// ```
///
/// Non-fragmented frames have `frag_idx=0, frag_count=1`. The iOS
/// decoder treats `frag_count=1` as a fast path (no reassembly buffer).
struct VideoDcFragments {
    /// Each Vec<u8> is a complete DC message ready for
    /// `chan.write(true, ...)`. Always non-empty (a 0-byte H.264 frame
    /// emits one empty fragment so the iOS side gets a heartbeat).
    messages: Vec<Vec<u8>>,
}

/// Per-peer monotonic frame counter. Used as `frame_id` in the wire
/// header so the iOS reassembler can group fragments belonging to the
/// same frame even if the transport ever delivers them out of order
/// (today SCTP ordered+reliable so this is just a sanity check).
fn next_frame_id() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static FRAME_ID: AtomicU32 = AtomicU32::new(0);
    FRAME_ID.fetch_add(1, Ordering::Relaxed)
}

fn build_video_dc_fragments(frame: &VideoFrame) -> VideoDcFragments {
    const HEADER_LEN: usize = 24;
    let frame_id = next_frame_id();
    let total_len = frame.data.len();

    // Compute fragment count. At least 1 even for an empty frame so the
    // iOS side reliably sees per-frame heartbeats and can advance its
    // bookkeeping (e.g. drop stale partial buffers if a frame was lost).
    let frag_count_usize: usize = if total_len == 0 {
        1
    } else {
        // ceil(total_len / VIDEO_DC_MAX_FRAGMENT_PAYLOAD)
        (total_len + VIDEO_DC_MAX_FRAGMENT_PAYLOAD - 1) / VIDEO_DC_MAX_FRAGMENT_PAYLOAD
    };
    // The wire field is u8; refuse to ship a frame that would need
    // more than 255 fragments (would mean a 15+ MB single H.264 AU,
    // which already breaks scrcpy's own 10 MB sanity limit upstream).
    let frag_count = frag_count_usize.min(255) as u8;

    let mut flags: u8 = 0;
    if frame.is_config {
        flags |= 0b0000_0001;
    }
    if frame.is_keyframe {
        flags |= 0b0000_0010;
    }

    let mut messages: Vec<Vec<u8>> = Vec::with_capacity(frag_count as usize);
    for idx in 0..frag_count {
        let start = (idx as usize) * VIDEO_DC_MAX_FRAGMENT_PAYLOAD;
        let end = (start + VIDEO_DC_MAX_FRAGMENT_PAYLOAD).min(total_len);
        let chunk = if start >= total_len {
            &[][..]
        } else {
            &frame.data[start..end]
        };

        let mut buf = Vec::with_capacity(HEADER_LEN + chunk.len());
        buf.extend_from_slice(&VIDEO_DC_MAGIC.to_be_bytes());
        buf.push(flags);
        buf.push(idx);
        buf.push(frag_count);
        buf.push(0); // reserved
        buf.extend_from_slice(&frame.pts_us.to_be_bytes());
        buf.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        buf.extend_from_slice(&frame_id.to_be_bytes());
        buf.extend_from_slice(chunk);
        messages.push(buf);
    }
    VideoDcFragments { messages }
}

fn should_prepend_cached_config(
    is_keyframe: bool,
    previous_frame_was_config: bool,
    has_cached_config: bool,
) -> bool {
    is_keyframe && !previous_frame_was_config && has_cached_config
}

async fn deliver_video_frame(peer: &WebRtcPeer, frame: VideoFrame) -> Result<bool> {
    let must_deliver = frame.is_keyframe || frame.is_config;
    match peer.video_transport() {
        VideoTransport::Rtp => {
            // Keyframes and SPS/PPS config packets MUST reach the peer —
            // losing them would strand the decoder until the next IDR
            // interval. Delta frames are eligible for drop-newest
            // backpressure.
            if must_deliver {
                peer.write_video(frame).await?;
                Ok(true)
            } else if peer.try_write_video(frame) {
                Ok(true)
            } else {
                VIDEO_FRAMES_DROPPED
                    .with_label_values(&["queue_full"])
                    .inc();
                Ok(false)
            }
        }
        VideoTransport::DataChannel => {
            // Build self-describing wire fragments
            // (see `build_video_dc_fragments` for the layout) and
            // ship each as a binary DC message. SCTP's
            // `max_message_size` (sctp-proto default 64 KB) caps
            // a single message; 1080p IDR frames routinely exceed
            // 100 KB so we always go through the fragmenter even
            // when one fragment would suffice.
            //
            // Keyframe/config: every fragment blocks until accepted
            // — losing any single fragment of a multi-fragment IDR
            // strands the iOS decoder until the next IDR.
            //
            // Delta: drop-newest of the WHOLE fragment list as a
            // unit if the first fragment can't enqueue (partial
            // frame would just give the iOS decoder garbage).
            let frags = build_video_dc_fragments(&frame);
            if must_deliver {
                for msg in frags.messages {
                    peer.write_video_binary(msg).await?;
                }
                Ok(true)
            } else {
                let mut iter = frags.messages.into_iter();
                if let Some(first) = iter.next() {
                    if !peer.try_write_video_binary(first) {
                        VIDEO_FRAMES_DROPPED
                            .with_label_values(&["dc_queue_full"])
                            .inc();
                        return Ok(false);
                    }
                    for msg in iter {
                        if !peer.try_write_video_binary(msg) {
                            VIDEO_FRAMES_DROPPED
                                .with_label_values(&["dc_queue_full_partial"])
                                .inc();
                            return Ok(false);
                        }
                    }
                }
                Ok(true)
            }
        }
    }
}

/// Pump H.264 NAL units from scrcpy's video socket into the WebRTC peer.
///
/// Two transport paths, selected by the **viewer** at runtime via a
/// `set_video_transport` control message and stored in
/// `WebRtcPeer::video_transport()`:
///
/// 1. **`VideoTransport::Rtp` (default)** — each `VideoFrame` flows as
///    `WriteVideo` to the peer task; str0m packetises it onto the
///    negotiated `m=video` RTP track. This is what every browser viewer
///    expects.
/// 2. **`VideoTransport::DataChannel`** — we frame each `VideoFrame` and
///    push it as `WriteVideoBinary` to the peer's `label="video"` binary
///    DataChannel. Used by the iOS native client to feed the H.264
///    elementary stream straight into `AVSampleBufferDisplayLayer`,
///    bypassing Apple's broken `RTCVideoTrack` broadcaster.
///
/// Keyframe / codec-config frames always block until accepted (correctness
/// critical); delta frames fall back to drop-newest so a slow peer task
/// never backs up the device-side encoder.
async fn run_video_pump(
    mut reader: VideoReader,
    peer: WebRtcPeer,
    cancel: CancellationToken,
    current_session: Arc<Mutex<Option<Session>>>,
    viewer_id: String,
    internal_tx: mpsc::Sender<BridgeInternalEvent>,
    keyframes_observed: Arc<AtomicU64>,
    install_id: u64,
    generation: u64,
    restarting_encoder: Arc<AtomicBool>,
    control: ControlSlot,
) {
    let mut latest_config: Option<VideoFrame> = None;
    let mut previous_frame_was_config = false;
    let mut first_keyframe_transport: Option<VideoTransport> = None;

    let exit_reason: &'static str = loop {
        let frame = tokio::select! {
            biased;
            _ = cancel.cancelled() => break "cancelled",
            next = reader.next_frame() => match next {
                Ok(Some(f)) => f,
                Ok(None) => break "video-eof",
                Err(e) => {
                    warn!(error = %e, "video read error");
                    break "video-error";
                }
            }
        };

        if cancel.is_cancelled() {
            break "cancelled";
        }
        if frame.is_keyframe {
            if let Some(ctrl) = live_control(&control).await {
                if cancel.is_cancelled() {
                    break "cancelled";
                }
                ctrl.mark_video_ready();
            }
        }

        let kind = if frame.is_config {
            "config"
        } else if frame.is_keyframe {
            "keyframe"
        } else {
            "delta"
        };
        VIDEO_FRAMES_TOTAL.with_label_values(&[kind]).inc();

        if frame.is_config {
            latest_config = Some(frame.clone());
        }

        let is_keyframe = frame.is_keyframe;
        let is_config = frame.is_config;
        if should_prepend_cached_config(
            is_keyframe,
            previous_frame_was_config,
            latest_config.is_some(),
        ) {
            if let Some(config) = latest_config.clone() {
                debug!("prepending cached H.264 config before keyframe");
                if let Err(e) = deliver_video_frame(&peer, config).await {
                    warn!(error = %e, "peer write_video (cached config)");
                    break "peer-write-error";
                }
            }
        }

        if let Err(e) = deliver_video_frame(&peer, frame).await {
            warn!(error = %e, "peer write_video");
            break "peer-write-error";
        }

        // The IDR above was accepted by the peer — any delivery failure
        // would have `break`n the loop before reaching here. Bump only now
        // so the recovery watchdog reads "confirmed" as "the decoder will
        // receive a fresh IDR", not merely "scrcpy emitted one we then
        // failed to ship".
        if cancel.is_cancelled() {
            break "cancelled";
        }
        if is_keyframe {
            keyframes_observed.fetch_add(1, Ordering::Relaxed);
            let transport = peer.video_transport();
            if should_log_first_keyframe_sent(first_keyframe_transport, transport, true) {
                first_keyframe_transport = Some(transport);
                FIRST_KEYFRAME_SENT_TOTAL
                    .with_label_values(&[transport.as_str()])
                    .inc();
                info!(
                    event = "bridge.first_keyframe_sent",
                    viewer = %viewer_id,
                    transport = transport.as_str(),
                    generation,
                    "first keyframe delivered to peer"
                );
            }
        }
        previous_frame_was_config = is_config;
    };

    // scrcpy video pipeline ended. `cancelled` is the supervisor recycling
    // the encoder (or the whole session). Unexpected EOF/error restarts
    // only the encoder and keeps the PeerConnection.
    if matches!(exit_reason, "video-eof" | "video-error") {
        let action = video_eof_action(
            restarting_encoder.load(Ordering::Acquire),
            session_generation(&current_session, &viewer_id)
                .await
                .is_some_and(|live| encoder_event_matches(live, (install_id, generation))),
        );
        match action {
            EncoderEofAction::Ignore => {
                debug!(
                    reason = exit_reason,
                    generation, "video pump exit ignored — encoder restart already in flight"
                );
            }
            EncoderEofAction::RestartKeepPc => {
                warn!(
                    reason = exit_reason,
                    generation, "scrcpy video ended — keep-PC encoder restart"
                );
                if let Err(e) = internal_tx
                    .send(BridgeInternalEvent::RestartEncoder {
                        install_id,
                        viewer_id: viewer_id.clone(),
                        generation,
                        reason: exit_reason,
                        target: None,
                    })
                    .await
                {
                    warn!(error = %e, "failed to queue video-eof encoder restart");
                }
            }
        }
    }
    debug!(reason = exit_reason, "video pump exited");
}

/// Pump Opus packets from scrcpy's audio socket into the WebRTC peer as
/// native RTP. Audio is always drop-newest: a stale 20 ms Opus frame has
/// no audible value, and the backlog latency it would introduce is worse
/// than the single-packet gap. Config (OpusHead) is filtered inside the
/// peer task since that's where codec knowledge lives.
async fn run_audio_pump(mut reader: AudioReader, peer: WebRtcPeer, cancel: CancellationToken) {
    loop {
        let pkt = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                debug!("audio pump cancelled");
                return;
            }
            next = reader.next_packet() => match next {
                Ok(Some(p)) => p,
                Ok(None) => {
                    info!("scrcpy audio socket closed");
                    return;
                }
                Err(e) => {
                    warn!(error = %e, "audio read error");
                    return;
                }
            }
        };

        let kind = if pkt.is_config { "config" } else { "data" };
        AUDIO_PACKETS_TOTAL.with_label_values(&[kind]).inc();
        if !peer.try_write_audio(pkt) {
            AUDIO_PACKETS_DROPPED.inc();
        }
    }
}

// ---------------------------------------------------------------------------

/// Apply Runtime stream-params `video` onto the next encoder start.
/// Returns true when the live profile would change. Missing or zero
/// fields leave the current cap (CLI / ExtraEnv) in place.
fn apply_bootstrap_video(cfg: &mut ScrcpyServerConfig, video: Option<&VideoCap>) -> bool {
    let Some(video) = video else {
        return false;
    };
    if video.max_width == 0 && video.max_bitrate == 0 && video.max_fps == 0 {
        return false;
    }
    let mut changed = false;
    if video.max_width > 0 && cfg.max_width != video.max_width {
        cfg.max_width = video.max_width;
        // Recompute scrcpy max_size from the short-edge profile.
        cfg.scrcpy_max_size = None;
        changed = true;
    }
    if video.max_bitrate > 0 && cfg.bitrate != video.max_bitrate {
        cfg.bitrate = video.max_bitrate;
        changed = true;
    }
    if video.max_fps > 0 && cfg.max_fps != video.max_fps {
        cfg.max_fps = video.max_fps;
        changed = true;
    }
    changed
}

/// Frozen helper: viewer `configure` is ignored on the live path.
/// Kept so tests can prove a merge would mutate cfg *without* implying
/// the DataChannel handler still writes it or restarts the encoder.
fn merge_scrcpy_configure(
    cfg: &mut ScrcpyServerConfig,
    max_fps: Option<u32>,
    max_width: Option<u32>,
    bitrate: Option<u32>,
    i_frame_interval: Option<u32>,
) -> bool {
    let mut changed = false;
    if let Some(v) = max_fps {
        if cfg.max_fps != v {
            cfg.max_fps = v;
            changed = true;
        }
    }
    if let Some(v) = max_width {
        if cfg.max_width != v {
            cfg.max_width = v;
            changed = true;
        }
    }
    if let Some(v) = bitrate {
        if cfg.bitrate != v {
            cfg.bitrate = v;
            changed = true;
        }
    }
    if let Some(v) = i_frame_interval {
        if cfg.i_frame_interval != v {
            cfg.i_frame_interval = v;
            changed = true;
        }
    }
    changed
}

/// Translate a browser DataChannel message into scrcpy control socket calls
/// or metrics updates. `peer` is used to send replies (pong, ack) back.
/// Managed phone controls are complete gestures. No unbounded key/touch-down
/// survives the authority callback, and an I/O failure is never swallowed.
async fn native_control(text: &str, control: Option<&Arc<ControlSocket>>) -> Result<()> {
    let control = control.ok_or_else(|| anyhow::anyhow!("phone control unavailable"))?;
    let v: serde_json::Value = serde_json::from_str(text)?;
    match v["type"].as_str().unwrap_or("") {
        "tap" | "swipe" => {
            let n = |key: &str| -> Result<i64> {
                v[key]
                    .as_i64()
                    .ok_or_else(|| anyhow::anyhow!("invalid coordinate"))
            };
            let (w, h, x, y) = (n("screenWidth")?, n("screenHeight")?, n("x")?, n("y")?);
            let swipe = v["type"] == "swipe";
            let (end_x, end_y) = if swipe {
                (n("endX")?, n("endY")?)
            } else {
                (x, y)
            };
            let duration = if swipe { n("durationMs")? } else { 40 };
            if !(1..=16384).contains(&w)
                || !(1..=16384).contains(&h)
                || !(20..=1000).contains(&duration)
                || [x, end_x].iter().any(|p| *p < 0 || *p >= w)
                || [y, end_y].iter().any(|p| *p < 0 || *p >= h)
            {
                anyhow::bail!("invalid gesture");
            }
            control
                .inject_touch(
                    TouchAction::Down,
                    x as i32,
                    y as i32,
                    w as u16,
                    h as u16,
                    0,
                    1.0,
                )
                .await?;
            let movement = async {
                let steps = if swipe { 10 } else { 1 };
                for i in 1..=steps {
                    tokio::time::sleep(Duration::from_millis((duration / steps) as u64)).await;
                    if swipe {
                        control
                            .inject_touch(
                                TouchAction::Move,
                                (x + (end_x - x) * i / steps) as i32,
                                (y + (end_y - y) * i / steps) as i32,
                                w as u16,
                                h as u16,
                                0,
                                1.0,
                            )
                            .await?;
                    }
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;
            let release = control
                .inject_touch(
                    TouchAction::Up,
                    end_x as i32,
                    end_y as i32,
                    w as u16,
                    h as u16,
                    0,
                    0.0,
                )
                .await;
            movement?;
            release?;
        }
        "text" => {
            let value = v["content"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("invalid text"))?;
            if value.len() > 4096 {
                anyhow::bail!("text too large");
            }
            if value.is_ascii() {
                control.inject_text(value).await?;
            } else {
                // Android key-event text injection cannot represent CJK. The
                // native scrcpy paste path accepts UTF-8 under the same gate.
                control.set_clipboard(value, true).await?;
            }
        }
        "back" | "home" => {
            let key = if v["type"] == "back" { 4 } else { 3 };
            let down = control.inject_keycode(KeyAction::Down, key, 0, 0).await;
            let up = control.inject_keycode(KeyAction::Up, key, 0, 0).await;
            down?;
            up?;
        }
        _ => anyhow::bail!("unsupported managed phone action"),
    }
    Ok(())
}

async fn forward_control(
    text: &str,
    control: Option<&Arc<ControlSocket>>,
    _scrcpy_cfg: &Arc<RwLock<ScrcpyServerConfig>>,
    peer: &WebRtcPeer,
    _health: &HealthFlags,
    scroll_sensitivity: f32,
    camera_sink: &CameraSink,
    keyframes_observed: u64,
) -> Result<()> {
    let msg = datachannel::parse(text.as_bytes())?;
    let kind = msg_kind(&msg);
    CONTROL_MESSAGES_TOTAL.with_label_values(&[kind]).inc();

    // Non-scrcpy messages are handled before we bother taking the scrcpy lock.
    match &msg {
        ControlIn::Ping { ts } => {
            let _ = peer.send_control_text(datachannel::build_pong(*ts)).await;
            return Ok(());
        }
        ControlIn::Stats {
            fps,
            bitrate_bps,
            packets_lost,
            round_trip_time,
        } => {
            VIEWER_FPS.set(*fps);
            VIEWER_BITRATE_BPS.set(*bitrate_bps);
            VIEWER_RTT_MS.set(*round_trip_time * 1000.0);
            // Monotonic browser counter — only bump Prometheus by the delta.
            static LAST_LOST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let prev = LAST_LOST.swap(*packets_lost, std::sync::atomic::Ordering::Relaxed);
            if *packets_lost >= prev {
                VIEWER_PACKETS_LOST.inc_by(*packets_lost - prev);
            } else {
                // Counter reset (reconnect); reseed without incrementing.
            }
            return Ok(());
        }
        ControlIn::ViewerReady {
            startup_ms,
            width,
            height,
        } => {
            VIEWER_FIRST_FRAME_SECONDS.observe(*startup_ms as f64 / 1000.0);
            info!(startup_ms, width, height, "viewer rendered first frame");
            return Ok(());
        }
        ControlIn::Unknown => {
            debug!("ignoring unknown datachannel message type");
            return Ok(());
        }
        ControlIn::SetVideoTransport { mode } => {
            // Kept for the sealed iOS 2.5s fallback and for any older
            // build that still opts in explicitly. Current bridge also
            // adopts DC when the `video` DataChannel opens, so this
            // message is usually a no-op after `video-dc-open`.
            match parse_video_transport_mode(mode) {
                Some(next) => {
                    apply_video_transport(
                        peer,
                        control,
                        next,
                        "set_video_transport",
                        keyframes_observed,
                    )
                    .await;
                }
                None => {
                    warn!(mode = %mode, "unknown set_video_transport mode; ignoring");
                }
            }
            return Ok(());
        }
        ControlIn::RequestKeyframe => {
            if !should_request_post_connect_keyframe(keyframes_observed) {
                return Ok(());
            }
            // iOS native client asked for a fresh IDR (e.g. after
            // displayLayer.failed or first NAL with no SPS). Forward as a
            // scrcpy `ResetVideo` control message. Throttled identically
            // to the browser-PLI path to avoid bursts during error
            // recovery loops.
            static LAST_REQ_KF: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
            const REQ_KF_THROTTLE_MS: i64 = 500;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let prev = LAST_REQ_KF.load(std::sync::atomic::Ordering::Relaxed);
            if now_ms - prev < REQ_KF_THROTTLE_MS {
                debug!("request_keyframe throttled");
                return Ok(());
            }
            LAST_REQ_KF.store(now_ms, std::sync::atomic::Ordering::Relaxed);
            if let Some(ctrl) = control {
                if let Err(e) = ctrl.reset_video().await {
                    warn!(error = %e, "scrcpy reset_video on RequestKeyframe");
                }
            } else {
                debug!("RequestKeyframe with no control socket; ignoring");
            }
            return Ok(());
        }
        ControlIn::Configure {
            max_fps,
            max_width,
            bitrate,
            i_frame_interval,
        } => {
            // Stream Protocol v1: encoder knobs are server-owned
            // (CLI/env / control plane). ≤1.3.32 viewers still send
            // `configure` the moment the control DC opens; accepting
            // the message keeps the wire compatible, but mutating
            // `scrcpy_cfg` would let a frozen app override the next
            // `app_process` profile. Do not persist, do not IDR, do
            // not emit `stream_restarted`.
            info!(
                max_fps = ?max_fps,
                max_width = ?max_width,
                bitrate = ?bitrate,
                i_frame_interval = ?i_frame_interval,
                "ignoring viewer configure — encoder profile is server-owned"
            );
            return Ok(());
        }
        ControlIn::CameraStart {
            width,
            height,
            fps,
            facing,
        } => {
            info!(width, height, fps, %facing, "camera_start — wiring browser webcam into virtual camera");
            // Bridge → in-guest endpoint: announce the capability so the
            // vHAL advertises the right camera characteristics before frames.
            let cfg = CameraConfig::new(*width, *height, *fps, facing);
            camera_sink.start(cfg).await;

            // Peer → sink pathway. The peer forwards depayloaded inbound
            // Annex-B AUs into a small channel; the drain task coalesces any
            // backlog to the *latest* AU (prefer live, not stale), then hands
            // it to the CMR1 live-slot. After a coalesce/drop of non-IDR we
            // wait for the next keyframe so the guest decoder is never fed a
            // broken reference chain. The task ends when the peer drops
            // `frame_tx`.
            let (frame_tx, mut frame_rx) = mpsc::channel::<CameraFrame>(4);
            let sink_for_task = camera_sink.clone();
            let peer_for_recovery = peer.clone();
            tokio::spawn(async move {
                let mut waiting_for_idr = true;
                while let Some(first) = frame_rx.recv().await {
                    // Coalesce: if the peer got ahead of AF_UNIX, keep only
                    // the newest AU so the virtual camera tracks realtime.
                    let mut frame = first;
                    let mut coalesced = 0u64;
                    while let Ok(more) = frame_rx.try_recv() {
                        coalesced += 1;
                        frame = more;
                    }
                    if coalesced > 0 {
                        CAMERA_FRAMES_DROPPED
                            .with_label_values(&["coalesce"])
                            .inc_by(coalesced);
                    }

                    let is_keyframe = frame.is_keyframe();
                    CAMERA_FRAMES_TOTAL
                        .with_label_values(&[if is_keyframe { "keyframe" } else { "delta" }])
                        .inc();

                    // After skipping intermediate AUs a non-IDR is unsafe —
                    // wait for the next IDR instead of glitching the guest.
                    if coalesced > 0 && !is_keyframe {
                        waiting_for_idr = true;
                        CAMERA_FRAMES_DROPPED
                            .with_label_values(&["waiting_idr"])
                            .inc();
                        CAMERA_PLI_TOTAL.with_label_values(&["coalesce"]).inc();
                        let _ = peer_for_recovery.request_camera_keyframe().await;
                        continue;
                    }

                    if waiting_for_idr && !is_keyframe {
                        CAMERA_FRAMES_DROPPED
                            .with_label_values(&["waiting_idr"])
                            .inc();
                        continue;
                    }

                    match sink_for_task.push_frame(frame.data) {
                        PushFrameOutcome::Queued => {
                            CAMERA_FRAMES_TOTAL.with_label_values(&["forwarded"]).inc();
                            if is_keyframe {
                                waiting_for_idr = false;
                            }
                        }
                        PushFrameOutcome::Coalesced => {
                            // Live-slot already had a pending AU; we replaced
                            // it. Non-IDR after a replace still breaks the
                            // chain once the older AU is gone.
                            CAMERA_FRAMES_TOTAL.with_label_values(&["forwarded"]).inc();
                            if is_keyframe {
                                waiting_for_idr = false;
                            } else {
                                waiting_for_idr = true;
                                CAMERA_PLI_TOTAL.with_label_values(&["sink_coalesce"]).inc();
                                debug!(
                                    "camera live-slot coalesced non-IDR; requesting recovery IDR"
                                );
                                let _ = peer_for_recovery.request_camera_keyframe().await;
                            }
                        }
                        PushFrameOutcome::Inactive => {
                            debug!("camera frame while sink inactive; dropping");
                        }
                    }
                }
                debug!("camera frame forwarder exiting");
            });
            if let Err(e) = peer.set_camera_sink(Some(frame_tx)).await {
                warn!(error = %e, "camera_start: set_camera_sink failed");
                let _ = peer
                    .send_control_text(datachannel::build_camera_status(false, "peer_gone"))
                    .await;
                return Ok(());
            }
            // Prime an IDR from the browser so the endpoint gets a decodable
            // entry point promptly (belt-and-suspenders with the peer-side
            // priming on SetCameraSink / MediaAdded).
            CAMERA_PLI_TOTAL.with_label_values(&["camera_start"]).inc();
            let _ = peer.request_camera_keyframe().await;
            let _ = peer
                .send_control_text(datachannel::build_camera_status(true, "started"))
                .await;
            return Ok(());
        }
        ControlIn::CameraStop => {
            info!("camera_stop — tearing down virtual camera");
            let _ = peer.set_camera_sink(None).await;
            camera_sink.stop().await;
            let _ = peer
                .send_control_text(datachannel::build_camera_status(false, "stopped"))
                .await;
            return Ok(());
        }
        _ => {}
    }

    let Some(control) = control else {
        // Ping/stats already returned above. Touch/key/etc. need the
        // scrcpy control socket — log so "DC works but no inject" is visible.
        warn!(
            kind,
            "control message dropped: scrcpy control socket not connected"
        );
        return Ok(());
    };

    match msg {
        ControlIn::Touch {
            action,
            x,
            y,
            pointer_id,
            pressure,
            screen_width,
            screen_height,
        } => {
            if let Some(a) = TouchAction::parse(&action) {
                if let Err(e) = control
                    .inject_touch(
                        a,
                        x,
                        y,
                        screen_width.max(1),
                        screen_height.max(1),
                        pointer_id,
                        pressure,
                    )
                    .await
                {
                    warn!(
                        error = %e,
                        action = %action,
                        x,
                        y,
                        pointer_id,
                        screen_width,
                        screen_height,
                        "inject_touch failed"
                    );
                }
            } else {
                warn!(action = %action, "touch action parse failed");
            }
        }
        ControlIn::Scroll {
            x,
            y,
            dx,
            dy,
            screen_width,
            screen_height,
        } => {
            let (sx, sy) = datachannel::wheel_to_scroll(dx, dy, scroll_sensitivity);
            debug!(dx, dy, sx, sy, scroll_sensitivity, "scroll");
            let _ = control
                .inject_scroll(x, y, screen_width.max(1), screen_height.max(1), sx, sy)
                .await;
        }
        ControlIn::Key { action, keycode } => {
            if let Some(code) = crate::scrcpy::protocol::keycode_from_name(&keycode) {
                let a = if action == "up" {
                    KeyAction::Up
                } else {
                    KeyAction::Down
                };
                let _ = control.inject_keycode(a, code, 0, 0).await;
            }
        }
        ControlIn::Text { content } => {
            if !content.is_empty() {
                // Rust path uses scrcpy's `InjectText` control message,
                // which supports full Unicode and does not require shell
                // escaping (unlike `adb shell input text`).
                let _ = control.inject_text(&content).await;
            }
        }
        ControlIn::Back => {
            let _ = control.back_or_screen_on(KeyAction::Down).await;
            let _ = control.back_or_screen_on(KeyAction::Up).await;
        }
        ControlIn::Home => {
            if let Some(code) = crate::scrcpy::protocol::keycode_from_name("KEYCODE_HOME") {
                let _ = control.inject_keycode(KeyAction::Down, code, 0, 0).await;
                let _ = control.inject_keycode(KeyAction::Up, code, 0, 0).await;
            }
        }
        ControlIn::Configure { .. } => {
            // Handled pre-lock above; unreachable here.
        }
        // handled above
        ControlIn::Ping { .. }
        | ControlIn::Stats { .. }
        | ControlIn::ViewerReady { .. }
        | ControlIn::SetVideoTransport { .. }
        | ControlIn::RequestKeyframe
        | ControlIn::CameraStart { .. }
        | ControlIn::CameraStop
        | ControlIn::Unknown => {}
    }
    Ok(())
}

fn msg_kind(msg: &ControlIn) -> &'static str {
    match msg {
        ControlIn::Touch { .. } => "touch",
        ControlIn::Scroll { .. } => "scroll",
        ControlIn::Key { .. } => "key",
        ControlIn::Text { .. } => "text",
        ControlIn::Back => "back",
        ControlIn::Home => "home",
        ControlIn::Configure { .. } => "configure",
        ControlIn::Ping { .. } => "ping",
        ControlIn::Stats { .. } => "stats",
        ControlIn::ViewerReady { .. } => "viewer_ready",
        ControlIn::SetVideoTransport { .. } => "set_video_transport",
        ControlIn::RequestKeyframe => "request_keyframe",
        ControlIn::CameraStart { .. } => "camera_start",
        ControlIn::CameraStop => "camera_stop",
        ControlIn::Unknown => "unknown",
    }
}

/// Every viewer ICE shape we have actually shipped:
/// - string `candidate` with sibling `sdpMid` (desktop-viewer)
/// - `{candidate, sdpMid, sdpMLineIndex}` (web device-viewer `toJSON()`)
/// - nested `{candidate: {candidate, sdpMid, sdpMLineIndex}}` (iOS)
fn parse_remote_ice(
    candidate: &serde_json::Value,
    sdp_mid: Option<String>,
    sdp_mline_index: Option<u16>,
) -> Option<RemoteIceInit> {
    match candidate {
        serde_json::Value::String(line) => {
            RemoteIceInit::from_parts(line.clone(), sdp_mid, sdp_mline_index)
        }
        serde_json::Value::Object(object) => {
            let nested_mid = object
                .get("sdpMid")
                .and_then(|value| value.as_str())
                .map(str::to_owned)
                .or(sdp_mid);
            let nested_index = json_mline_index(object.get("sdpMLineIndex")).or(sdp_mline_index);
            match object.get("candidate") {
                Some(inner) if inner.is_object() || inner.is_string() => {
                    parse_remote_ice(inner, nested_mid, nested_index)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn json_mline_index(value: Option<&serde_json::Value>) -> Option<u16> {
    match value? {
        serde_json::Value::Number(number) => {
            number.as_u64().and_then(|value| u16::try_from(value).ok())
        }
        serde_json::Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// Trickle ICE that arrived before `on_offer` installed a peer.
/// MQTT can deliver the viewer's first relay ahead of the offer;
/// dropping it is why some sessions never form a pair.
struct PendingRemoteIce {
    candidates: Vec<RemoteIceInit>,
}

impl Default for PendingRemoteIce {
    fn default() -> Self {
        Self {
            candidates: Vec::new(),
        }
    }
}

impl PendingRemoteIce {
    const MAX_BUFFERED: usize = 32;

    fn push(&mut self, init: RemoteIceInit) {
        if self.candidates.len() >= Self::MAX_BUFFERED {
            self.candidates.remove(0);
        }
        self.candidates.push(init);
    }

    fn len(&self) -> usize {
        self.candidates.len()
    }

    fn clear(&mut self) {
        self.candidates.clear();
    }

    fn drain(&mut self) -> std::vec::Drain<'_, RemoteIceInit> {
        self.candidates.drain(..)
    }
}

async fn flush_pending_remote_ice(
    current_session: &Mutex<Option<Session>>,
    pending: &mut PendingRemoteIce,
) {
    if pending.len() == 0 {
        return;
    }
    let guard = current_session.lock().await;
    let Some(session) = guard.as_ref() else {
        pending.clear();
        return;
    };
    let flushed = pending.len();
    for init in pending.drain() {
        if let Err(error) = session.peer.add_remote_ice(init).await {
            warn!(%error, "flush buffered remote ICE");
        }
    }
    info!(flushed, "applied buffered remote ICE to new peer");
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use std::io::Write;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[test]
    fn encoder_events_cannot_cross_installations_with_reused_generation() {
        assert!(!encoder_event_matches((2, 1), (1, 1)));
        assert!(!encoder_event_matches((2, 2), (2, 1)));
        assert!(encoder_event_matches((2, 1), (2, 1)));
    }

    #[test]
    fn grace_is_replaced_for_reinstalled_same_viewer() {
        let mut grace = None;
        arm_grace(&mut grace, "viewer".into(), 1, "old disconnect");
        arm_grace(&mut grace, "viewer".into(), 2, "new disconnect");
        let active = grace.unwrap();
        assert_eq!(active.install_id, 2);
        assert_eq!(active.reason, "new disconnect");
    }

    // ── DTLS fingerprint / fast-path eligibility ────────────────────────────

    const FP_A: &str =
        "sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00";
    const FP_B: &str =
        "sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";

    #[test]
    fn extract_fingerprint_session_level() {
        let sdp = format!(
            "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\na=fingerprint:{FP_A}\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        );
        assert_eq!(
            extract_dtls_fingerprint(&sdp).as_deref(),
            Some(FP_A.to_ascii_lowercase().as_str()),
        );
    }

    #[test]
    fn extract_fingerprint_media_level() {
        let sdp = format!(
            "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=fingerprint:{FP_A}\r\n"
        );
        assert_eq!(
            extract_dtls_fingerprint(&sdp).as_deref(),
            Some(FP_A.to_ascii_lowercase().as_str()),
        );
    }

    #[test]
    fn extract_fingerprint_missing() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n";
        assert_eq!(extract_dtls_fingerprint(sdp), None);
    }

    #[test]
    fn extract_fingerprint_normalizes_case() {
        // Browsers emit uppercase hex, str0m lowercase — both must
        // canonicalize to the same value.
        let upper = format!("a=fingerprint:{FP_A}\r\n");
        let lower = format!("a=fingerprint:{}\r\n", FP_A.to_ascii_lowercase());
        assert_eq!(
            extract_dtls_fingerprint(&upper),
            extract_dtls_fingerprint(&lower),
        );
    }

    #[test]
    fn parse_remote_ice_string_with_sibling_mid() {
        let init = parse_remote_ice(
            &serde_json::json!("candidate:1 1 udp 1 1.2.3.4 9 typ relay"),
            Some("0".into()),
            Some(0),
        )
        .expect("string candidate");
        assert_eq!(init.sdp_mid.as_deref(), Some("0"));
        assert_eq!(init.sdp_mline_index, Some(0));
    }

    #[test]
    fn parse_remote_ice_object_to_json_shape() {
        let init = parse_remote_ice(
            &serde_json::json!({
                "candidate": "candidate:1 1 udp 1 1.2.3.4 9 typ relay",
                "sdpMid": "1",
                "sdpMLineIndex": 1
            }),
            None,
            None,
        )
        .expect("object candidate");
        assert_eq!(init.sdp_mid.as_deref(), Some("1"));
        assert_eq!(init.sdp_mline_index, Some(1));
    }

    #[test]
    fn parse_remote_ice_nested_ios_shape() {
        let init = parse_remote_ice(
            &serde_json::json!({
                "candidate": {
                    "candidate": "candidate:1 1 udp 1 1.2.3.4 9 typ relay",
                    "sdpMid": "0",
                    "sdpMLineIndex": 0
                }
            }),
            None,
            None,
        )
        .expect("nested candidate");
        assert_eq!(init.sdp_mid.as_deref(), Some("0"));
        assert_eq!(init.candidate.contains("typ relay"), true);
    }

    #[test]
    fn parse_remote_ice_ignores_empty_end_of_candidates() {
        assert!(parse_remote_ice(&serde_json::json!(""), None, None).is_none());
        assert!(parse_remote_ice(&serde_json::json!({"candidate": ""}), None, None).is_none());
    }

    #[test]
    fn pending_remote_ice_drops_oldest_when_full() {
        let mut pending = PendingRemoteIce::default();
        for index in 0..(PendingRemoteIce::MAX_BUFFERED + 2) {
            pending
                .push(RemoteIceInit::from_parts(format!("candidate:{index}"), None, None).unwrap());
        }
        assert_eq!(pending.len(), PendingRemoteIce::MAX_BUFFERED);
        assert!(pending.candidates[0].candidate.ends_with(":2"));
    }

    #[test]
    fn peer_event_kind_covers_non_answer_variants() {
        assert_eq!(peer_event_kind(&PeerEvent::Connected), "connected");
        assert_eq!(peer_event_kind(&PeerEvent::StreamReady), "stream_ready");
        assert_eq!(peer_event_kind(&PeerEvent::Disconnected), "disconnected");
        assert_eq!(
            peer_event_kind(&PeerEvent::KeyframeRequested),
            "keyframe_requested"
        );
    }

    #[test]
    fn fast_path_same_fingerprint_eligible() {
        // Genuine ICE restart: same RTCPeerConnection, same certificate.
        assert!(fast_path_eligible(Some(FP_A), Some(FP_A)));
    }

    #[test]
    fn fast_path_new_fingerprint_rebuilds() {
        // Page reload: same viewerId but a brand-new RTCPeerConnection
        // with a fresh certificate — must NOT take the fast path.
        assert!(!fast_path_eligible(Some(FP_A), Some(FP_B)));
    }

    #[test]
    fn fast_path_missing_fingerprint_rebuilds() {
        // Conservative: unknown certificate identity on either side
        // disqualifies the ICE-restart optimization.
        assert!(!fast_path_eligible(None, Some(FP_A)));
        assert!(!fast_path_eligible(Some(FP_A), None));
        assert!(!fast_path_eligible(None, None));
    }

    #[test]
    fn extracts_ice_generation_from_session_or_media_sdp() {
        let session_level = "v=0\r\na=ice-ufrag:generation-a\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\n";
        let media_level = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 96\r\na=ice-ufrag:generation-b\r\n";
        assert_eq!(
            extract_ice_ufrag(session_level).as_deref(),
            Some("generation-a")
        );
        assert_eq!(
            extract_ice_ufrag(media_level).as_deref(),
            Some("generation-b")
        );
    }

    #[test]
    fn classifies_media_renegotiation_without_starting_new_ice() {
        assert_eq!(
            classify_in_place_negotiation(Some("stable"), Some("stable")),
            NegotiationKind::MediaRenegotiation,
        );
        assert_eq!(
            classify_in_place_negotiation(Some("old"), Some("new")),
            NegotiationKind::IceRestart,
        );
        assert_eq!(
            classify_in_place_negotiation(None, Some("new")),
            NegotiationKind::IceRestart,
        );
    }

    // ── Keyframe-recovery state machine ────────────────────────────────────

    #[test]
    fn recovery_pending_before_deadline() {
        // Confirm window hasn't elapsed yet — wait regardless of IDR state.
        assert_eq!(
            evaluate_recovery(5, 5, 1, /*deadline_reached*/ false, true),
            RecoveryDecision::Pending,
        );
    }

    #[test]
    fn recovery_confirmed_when_new_idr_arrives() {
        // A strictly higher counter than the baseline = a fresh IDR landed.
        assert_eq!(
            evaluate_recovery(6, 5, 1, true, true),
            RecoveryDecision::Confirmed,
        );
    }

    #[test]
    fn recovery_retries_when_no_idr_and_attempts_remain() {
        // First attempt, deadline reached, no new IDR → ask scrcpy again.
        assert_eq!(
            evaluate_recovery(5, 5, 1, true, true),
            RecoveryDecision::Retry,
        );
    }

    #[test]
    fn recovery_rebuilds_after_attempts_exhausted() {
        // attempts == MAX_RESET_ATTEMPTS, still no IDR, rebuild allowed.
        assert_eq!(
            evaluate_recovery(5, 5, MAX_RESET_ATTEMPTS, true, true),
            RecoveryDecision::Rebuild,
        );
    }

    #[test]
    fn recovery_rebuild_is_throttled() {
        // Out of attempts but a rebuild happened too recently — back off.
        assert_eq!(
            evaluate_recovery(
                5,
                5,
                MAX_RESET_ATTEMPTS,
                true,
                /*rebuild_allowed*/ false
            ),
            RecoveryDecision::RebuildThrottled,
        );
    }

    #[test]
    fn recovery_confirm_wins_even_with_attempts_exhausted() {
        // A late IDR that lands exactly at the escalation tick still counts
        // as recovered — never rebuild a session that just healed itself.
        assert_eq!(
            evaluate_recovery(7, 5, MAX_RESET_ATTEMPTS, true, true),
            RecoveryDecision::Confirmed,
        );
    }

    #[test]
    fn recovery_rebuild_keeps_peer_connection() {
        assert_eq!(
            encoder_restart_kind(),
            EncoderRestartKind::KeepPeerConnection
        );
    }

    #[tokio::test]
    async fn idle_scrcpy_shutdown_is_a_noop() {
        let adb = Adb {
            serial: "unused".into(),
            host: "127.0.0.1".into(),
            port: 5037,
        };
        let mut shutdown = ScrcpyShutdown::idle(adb);
        shutdown.shutdown().await;
    }

    #[test]
    fn unexpected_video_eof_restarts_encoder_not_peer() {
        assert_eq!(
            video_eof_action(false, true),
            EncoderEofAction::RestartKeepPc
        );
    }

    // ── failed encoder starts ─────────────────────────────────────────────

    type FailedStart = (
        Arc<Mutex<Option<Session>>>,
        mpsc::Receiver<BridgeInternalEvent>,
        mpsc::Sender<BridgeInternalEvent>,
        EncoderAttachPlan,
    );

    /// A session installed exactly as for an offer. The serial and port do
    /// not exist, so every encoder start fails without touching a device.
    async fn installed_session() -> FailedStart {
        let bridge = Bridge::new(make_cli(), HealthFlags::default());
        let current = Arc::new(Mutex::new(None));
        let (tx, rx) = mpsc::channel(4);
        let plan = bridge
            .install_ice_session(
                WebRtcPeer::spawn(PeerOptions::default()).unwrap(),
                "viewer".into(),
                None,
                None,
                Adb::new("no-such-device", "127.0.0.1", 1),
                Arc::new(Signaling::discard()),
                Arc::new(RwLock::new(sample_scrcpy_cfg())),
                current.clone(),
                tx.clone(),
                String::new(),
                String::new(),
                Instant::now(),
            )
            .await;
        (current, rx, tx, plan)
    }

    fn attach(
        current: &Arc<Mutex<Option<Session>>>,
        tx: &mpsc::Sender<BridgeInternalEvent>,
        plan: EncoderAttachPlan,
    ) {
        spawn_encoder_attach(
            HealthFlags::default(),
            Arc::new(RwLock::new(sample_scrcpy_cfg())),
            current.clone(),
            tx.clone(),
            plan,
            None,
            None,
        );
    }

    #[test]
    fn native_video_failure_retires_the_peer_but_bandwidth_selection_does_not() {
        for reason in [
            "video-eof",
            "video-error",
            "encoder-start-error",
            "keyframe-stuck",
        ] {
            assert!(retires_native_encoder(reason));
        }
        assert!(!retires_native_encoder("bwe"));
    }

    #[tokio::test]
    async fn gestures_require_a_live_keyframe_from_the_same_encoder() {
        let (current, _, _, plan) = installed_session().await;
        let owner = plan.install_id;
        let (frames, restarting) = {
            let guard = current.lock().await;
            let session = guard.as_ref().unwrap();
            (
                session.keyframes_observed.clone(),
                session.restarting_encoder.clone(),
            )
        };
        restarting.store(false, Ordering::Release);
        assert_eq!(input_generation(&current, owner, None).await, None);
        frames.store(1, Ordering::Relaxed);
        let before = input_generation(&current, owner, None).await.unwrap();
        assert_eq!(input_generation(&current, owner + 1, None).await, None);
        let recovery = VideoRecovery {
            baseline: 1,
            deadline: Instant::now(),
            attempts: 1,
        };
        assert_eq!(
            input_generation(&current, owner, Some(&recovery)).await,
            None
        );
        frames.store(2, Ordering::Relaxed);
        assert_eq!(
            input_generation(&current, owner, Some(&recovery)).await,
            Some(before)
        );
        let _ = prepare_encoder_restart(current.lock().await.as_mut().unwrap(), None, "bwe");
        assert_eq!(input_generation(&current, owner, None).await, None);
        restarting.store(false, Ordering::Release);
        assert_ne!(
            input_generation(&current, owner, None).await.unwrap(),
            before
        );
    }

    #[test]
    fn lowest_video_cap_stays_fixed_during_bandwidth_changes() {
        let start = std::time::Instant::now();
        let mut bwe = BweController::new(720, 720, start);
        for second in 1..=60 {
            let bps = if second < 30 { 100_000 } else { 30_000_000 };
            assert!(matches!(
                bwe.observe(Some(bps), start + Duration::from_secs(second)),
                BweDecision::Hold
            ));
        }
    }

    #[tokio::test]
    async fn failed_first_start_is_reported_and_allows_the_next_restart() {
        let (current, mut rx, tx, plan) = installed_session().await;
        attach(&current, &tx, plan);
        let event = timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the failure must reach the session loop")
            .unwrap();
        let BridgeInternalEvent::RestartEncoder {
            install_id,
            generation,
            reason,
            ..
        } = event
        else {
            panic!("unexpected event");
        };
        assert_eq!(reason, "encoder-start-error");
        let guard = current.lock().await;
        let session = guard.as_ref().expect("the peer is kept");
        // Native: the loop retires this session. MQTT: a later trigger, which
        // uses the live generation, may start the encoder again.
        assert!(encoder_event_matches(
            (session.install_id, session.encoder_generation),
            (install_id, generation)
        ));
        assert!(!session.restarting_encoder.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn failure_of_an_older_start_leaves_the_newer_one_alone() {
        let (current, mut rx, tx, first) = installed_session().await;
        {
            let mut guard = current.lock().await;
            let _ = prepare_encoder_restart(guard.as_mut().unwrap(), None, "viewport");
        }
        attach(&current, &tx, first);
        assert!(timeout(Duration::from_secs(3), rx.recv()).await.is_err());
        let guard = current.lock().await;
        assert!(guard
            .as_ref()
            .unwrap()
            .restarting_encoder
            .load(Ordering::Acquire));
    }

    // ── configure merge (must not imply a live-session restart) ───────────

    fn sample_scrcpy_cfg() -> ScrcpyServerConfig {
        ScrcpyServerConfig {
            max_fps: 30,
            max_width: 1920,
            bitrate: 8_000_000,
            i_frame_interval: 2,
            ..ScrcpyServerConfig::default()
        }
    }

    #[test]
    fn configure_merge_applies_each_changed_knob() {
        let mut cfg = sample_scrcpy_cfg();
        assert!(merge_scrcpy_configure(
            &mut cfg,
            Some(30),
            Some(1080),
            Some(6_000_000),
            Some(1),
        ));
        assert_eq!(cfg.max_fps, 30);
        assert_eq!(cfg.max_width, 1080);
        assert_eq!(cfg.bitrate, 6_000_000);
        assert_eq!(cfg.i_frame_interval, 1);
    }

    #[test]
    fn configure_merge_is_noop_when_values_match() {
        let mut cfg = sample_scrcpy_cfg();
        let max_fps = cfg.max_fps;
        let max_width = cfg.max_width;
        let bitrate = cfg.bitrate;
        let i_frame_interval = cfg.i_frame_interval;
        assert!(!merge_scrcpy_configure(
            &mut cfg,
            Some(max_fps),
            Some(max_width),
            Some(bitrate),
            Some(i_frame_interval),
        ));
    }

    #[test]
    fn configure_merge_ignores_absent_fields() {
        let mut cfg = sample_scrcpy_cfg();
        let before = cfg.clone();
        assert!(!merge_scrcpy_configure(&mut cfg, None, None, None, None));
        assert_eq!(cfg.max_fps, before.max_fps);
        assert_eq!(cfg.max_width, before.max_width);
        assert_eq!(cfg.bitrate, before.bitrate);
        assert_eq!(cfg.i_frame_interval, before.i_frame_interval);
    }

    #[test]
    fn configure_merge_gop_only_still_counts_as_change() {
        // Mobile first-connect often only changes GOP. That must stay a
        // persist-only merge — never a live encoder restart.
        let mut cfg = sample_scrcpy_cfg();
        assert!(merge_scrcpy_configure(&mut cfg, None, None, None, Some(1)));
        assert_eq!(cfg.i_frame_interval, 1);
        assert_eq!(cfg.max_width, 1920);
        assert_eq!(cfg.bitrate, 8_000_000);
    }

    #[test]
    fn bootstrap_video_applies_720p_profile() {
        let mut cfg = sample_scrcpy_cfg();
        let video = VideoCap {
            codec: "H264".into(),
            max_width: 720,
            max_fps: 30,
            max_bitrate: 2_500_000,
        };
        assert!(apply_bootstrap_video(&mut cfg, Some(&video)));
        assert_eq!(cfg.max_width, 720);
        assert_eq!(cfg.bitrate, 2_500_000);
        assert_eq!(cfg.scrcpy_max_size, None);
        assert_eq!(cfg.resolved_max_size(), 1280);
        assert!(!apply_bootstrap_video(&mut cfg, Some(&video)));
    }

    #[test]
    fn bootstrap_video_absent_keeps_cli_defaults() {
        let mut cfg = sample_scrcpy_cfg();
        assert!(!apply_bootstrap_video(&mut cfg, None));
        assert_eq!(cfg.max_width, 1920);
        assert_eq!(cfg.bitrate, 8_000_000);
    }

    #[test]
    fn requests_post_connect_keyframe_when_natural_idr_was_early() {
        assert!(should_request_post_connect_keyframe(1));
        assert!(should_request_post_connect_keyframe(12));
    }

    #[test]
    fn keeps_natural_keyframe_when_it_has_not_arrived_yet() {
        assert!(!should_request_post_connect_keyframe(0));
    }

    #[test]
    fn dc_switch_from_rtp_requests_idr() {
        assert!(should_reset_video_on_transport_switch(
            VideoTransport::Rtp,
            VideoTransport::DataChannel,
        ));
    }

    #[test]
    fn dc_switch_is_noop_when_already_on_dc() {
        assert!(!should_reset_video_on_transport_switch(
            VideoTransport::DataChannel,
            VideoTransport::DataChannel,
        ));
    }

    #[test]
    fn rtp_switch_does_not_request_idr() {
        assert!(!should_reset_video_on_transport_switch(
            VideoTransport::DataChannel,
            VideoTransport::Rtp,
        ));
    }

    #[test]
    fn parses_video_transport_aliases() {
        assert_eq!(
            parse_video_transport_mode("datachannel"),
            Some(VideoTransport::DataChannel)
        );
        assert_eq!(parse_video_transport_mode("rtp"), Some(VideoTransport::Rtp));
        assert_eq!(parse_video_transport_mode("udp"), None);
    }

    #[test]
    fn logs_first_keyframe_once_per_transport() {
        assert!(should_log_first_keyframe_sent(
            None,
            VideoTransport::Rtp,
            true
        ));
        assert!(!should_log_first_keyframe_sent(
            Some(VideoTransport::Rtp),
            VideoTransport::Rtp,
            true
        ));
        assert!(should_log_first_keyframe_sent(
            Some(VideoTransport::Rtp),
            VideoTransport::DataChannel,
            true
        ));
        assert!(!should_log_first_keyframe_sent(
            None,
            VideoTransport::DataChannel,
            false
        ));
    }

    #[test]
    fn prepends_cached_config_for_bare_keyframe() {
        assert!(should_prepend_cached_config(
            /*is_keyframe*/ true, /*previous_frame_was_config*/ false,
            /*has_cached_config*/ true,
        ));
    }

    #[test]
    fn does_not_prepend_when_keyframe_follows_config() {
        assert!(!should_prepend_cached_config(
            /*is_keyframe*/ true, /*previous_frame_was_config*/ true,
            /*has_cached_config*/ true,
        ));
    }

    #[test]
    fn does_not_prepend_without_cached_config() {
        assert!(!should_prepend_cached_config(
            /*is_keyframe*/ true, /*previous_frame_was_config*/ false,
            /*has_cached_config*/ false,
        ));
    }

    #[test]
    fn does_not_prepend_for_delta_frame() {
        assert!(!should_prepend_cached_config(
            /*is_keyframe*/ false, /*previous_frame_was_config*/ false,
            /*has_cached_config*/ true,
        ));
    }

    /// Build a `Cli` populated with placeholder values for every required
    /// field. Individual tests override the subset they exercise.
    fn make_cli() -> Cli {
        Cli {
            native_stdio: false,
            device_id: "dev-test".into(),
            adb_serial: "127.0.0.1:5555".into(),
            adb_host: "127.0.0.1".into(),
            adb_port: 5037,
            max_fps: 30,
            max_width: 1920,
            scrcpy_max_size: None,
            bitrate: 4_000_000,
            i_frame_interval: 2,
            disable_audio: true,
            ice_urls: vec!["stun:stun.l.google.com:19302".into()],
            turn_username: None,
            turn_credential: None,
            metrics_port: 0,
            public_ips: vec![],
            ice_gather_wait_ms: 0,
            camera_sink_addr: "127.0.0.1:7910".into(),
            log_format: "text".into(),
            scrcpy_server_jar: None,
            remote_jar_path: "/data/local/tmp/scrcpy-server.jar".into(),
            agent_gateway_url: "http://127.0.0.1:1".into(),
            bridge_private_key_file: String::new(),
            bridge_public_key_file: String::new(),
            scroll_sensitivity: 1.0,
            jwt_refresh_lead_secs: 60,
            jwt_refresh_min_interval_secs: 30,
        }
    }

    /// Write a valid-format Ed25519 seed (32 bytes) + public key (32 bytes)
    /// to tempfiles so `bootstrap_fetch` can sign a request before the mock
    /// server rejects it.
    fn write_identity() -> (tempfile::NamedTempFile, tempfile::NamedTempFile) {
        let seed = [7u8; 32];
        let pubk = [9u8; 32];
        let mut priv_f = tempfile::NamedTempFile::new().unwrap();
        priv_f.write_all(B64.encode(seed).as_bytes()).unwrap();
        let mut pub_f = tempfile::NamedTempFile::new().unwrap();
        pub_f.write_all(B64.encode(pubk).as_bytes()).unwrap();
        (priv_f, pub_f)
    }

    #[tokio::test]
    async fn resolve_requires_key_files() {
        let mut cli = make_cli();
        cli.bridge_private_key_file = String::new();
        cli.bridge_public_key_file = String::new();
        let mut bridge = Bridge::new(cli, HealthFlags::default());
        let err = bridge
            .resolve_initial_credentials()
            .await
            .expect_err("missing key files must abort");
        let msg = format!("{err}");
        assert!(
            msg.contains("BRIDGE_PRIVATE_KEY_FILE") && msg.contains("BRIDGE_PUBLIC_KEY_FILE"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn initial_bootstrap_backoff_is_bounded() {
        assert_eq!(initial_bootstrap_retry_delay(1), Duration::from_secs(1));
        assert_eq!(initial_bootstrap_retry_delay(2), Duration::from_secs(2));
        assert_eq!(initial_bootstrap_retry_delay(3), Duration::from_secs(4));
        assert_eq!(initial_bootstrap_retry_delay(4), Duration::from_secs(8));
        assert_eq!(initial_bootstrap_retry_delay(20), Duration::from_secs(8));
    }

    #[tokio::test]
    async fn initial_bootstrap_retries_transient_connect_failure() {
        let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = reserved.local_addr().unwrap();
        drop(reserved);

        tokio::spawn(async move {
            // Leave the port closed long enough for the first request to get a
            // connection error, then serve the retry from the same address.
            tokio::time::sleep(Duration::from_millis(500)).await;
            let listener = TcpListener::bind(addr).await.unwrap();
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut request).await;
            let body = r#"{"mqttUrl":"mqtt://broker.test:1883","mqttToken":"jwt","deviceTopic":"devices/device-dev-test","iceServers":[],"expiresAt":4102444800}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(response.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let (priv_f, pub_f) = write_identity();
        let mut cli = make_cli();
        cli.agent_gateway_url = format!("http://{addr}");
        cli.bridge_private_key_file = priv_f.path().to_string_lossy().into_owned();
        cli.bridge_public_key_file = pub_f.path().to_string_lossy().into_owned();
        let mut bridge = Bridge::new(cli, HealthFlags::default());
        let started = Instant::now();

        let (creds, response) = bridge
            .resolve_initial_credentials()
            .await
            .expect("transient connection failure should recover");

        // Retry delay is 1s, but a parallel suite can let the late-bound
        // listener win the first reqwest attempt after ~500ms.
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert_eq!(creds.broker_url, "mqtt://broker.test:1883");
        assert_eq!(response.device_topic, "devices/device-dev-test");
    }

    /// Spin up a one-shot TCP listener that always answers with HTTP 401
    /// and verify that `resolve_initial_credentials` surfaces the bootstrap
    /// failure instead of silently continuing.
    #[tokio::test]
    async fn resolve_bubbles_bootstrap_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // Accept one connection, read request (ignore), reply 401.
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 401 Unauthorized\r\n\
                          content-length: 12\r\n\
                          content-type: text/plain\r\n\
                          connection: close\r\n\r\nunauthorized",
                    )
                    .await;
                let _ = sock.shutdown().await;
            }
        });

        let (priv_f, pub_f) = write_identity();
        let mut cli = make_cli();
        cli.agent_gateway_url = format!("http://{}", addr);
        cli.bridge_private_key_file = priv_f.path().to_string_lossy().into_owned();
        cli.bridge_public_key_file = pub_f.path().to_string_lossy().into_owned();
        let mut bridge = Bridge::new(cli, HealthFlags::default());
        let err = bridge
            .resolve_initial_credentials()
            .await
            .expect_err("401 from Agent Gateway must fail resolve");
        let chain = format!("{err:#}");
        assert!(
            chain.contains("bootstrap") || chain.contains("401") || chain.contains("Unauthorized"),
            "error chain should mention bootstrap/401: {chain}"
        );
    }

    /// `MqttSignaling::connect` must fail fast when `topic_prefix` is
    /// empty — otherwise we'd silently fall back to an empty prefix and
    /// EMQX would reject every subscribe/publish with `not authorized`
    /// long after the process considered itself "online".
    #[tokio::test]
    async fn mqtt_connect_rejects_empty_topic_prefix() {
        use crate::mqtt::MqttSignalingConfig;
        let result = crate::mqtt::MqttSignaling::connect(MqttSignalingConfig {
            broker_url: "mqtt://127.0.0.1:1".into(),
            username: "device".into(),
            token: "whatever".into(),
            topic_prefix: "   ".into(), // whitespace must count as empty
            client_id: "scrcpy-bridge-test".into(),
            connected_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
        .await;
        match result {
            Ok(_) => panic!("empty topic_prefix must fail fast"),
            Err(e) => {
                let msg = format!("{e}");
                assert!(
                    msg.contains("topic_prefix"),
                    "error should mention topic_prefix: {msg}"
                );
            }
        }
    }

    /// When bootstrap returns a TURN server carrying its own short-lived
    /// credentials, `merge_ice_servers` MUST copy that entry verbatim
    /// and MUST NOT overwrite its `username`/`credential` with the
    /// CLI's `--turn-username` / `--turn-credential` (those only apply
    /// to dev-only CLI-injected servers).
    #[test]
    fn ice_servers_prefer_bootstrap() {
        let bootstrap = vec![IceServerPayload {
            urls: vec!["turn:turn.runtime:3478".into()],
            username: Some("runtime-user".into()),
            credential: Some("runtime-pass".into()),
        }];
        let mut cli = make_cli();
        cli.ice_urls = vec![
            "stun:stun.l.google.com:19302".into(), // not in bootstrap, keep
            "turn:turn.runtime:3478".into(),       // duplicate of bootstrap, drop
        ];
        cli.turn_username = Some("cli-user".into());
        cli.turn_credential = Some("cli-pass".into());

        let merged = merge_ice_servers(&bootstrap, &cli);

        // Bootstrap entry preserved with its original creds.
        let turn = merged
            .iter()
            .find(|s| s.urls.iter().any(|u| u == "turn:turn.runtime:3478"))
            .expect("bootstrap TURN must be kept");
        assert_eq!(turn.username.as_deref(), Some("runtime-user"));
        assert_eq!(turn.credential.as_deref(), Some("runtime-pass"));

        // CLI STUN appended with CLI creds (which for STUN are harmless).
        let stun = merged
            .iter()
            .find(|s| s.urls.iter().any(|u| u == "stun:stun.l.google.com:19302"))
            .expect("non-duplicate CLI entry must be appended");
        assert_eq!(stun.username.as_deref(), Some("cli-user"));
        assert_eq!(stun.credential.as_deref(), Some("cli-pass"));

        // No duplicate entry for the URL shared with bootstrap.
        let count = merged
            .iter()
            .filter(|s| s.urls.iter().any(|u| u == "turn:turn.runtime:3478"))
            .count();
        assert_eq!(count, 1, "bootstrap URL must not be duplicated by CLI");
    }

    /// When bootstrap's `iceServers` list is empty (Runtime has no TURN
    /// configured — typical in `goreman` local dev), CLI entries must
    /// still seed the merged list so host/STUN candidates work.
    #[test]
    fn ice_servers_fallback_to_cli_when_bootstrap_empty() {
        let bootstrap: Vec<IceServerPayload> = vec![];
        let mut cli = make_cli();
        cli.ice_urls = vec!["stun:stun.l.google.com:19302".into()];
        cli.turn_username = None;
        cli.turn_credential = None;

        let merged = merge_ice_servers(&bootstrap, &cli);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].urls, vec!["stun:stun.l.google.com:19302"]);
    }
}
