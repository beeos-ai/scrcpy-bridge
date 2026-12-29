//! The bridge process as a phone host runs it. The only `adb` it can find
//! refuses every command, so no device is involved.
#![cfg(unix)]

use std::{fs, os::unix::fs::PermissionsExt, process::Stdio, time::Duration};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use webrtc::{
    api::{media_engine::MediaEngine, APIBuilder},
    peer_connection::configuration::RTCConfiguration,
    rtp_transceiver::{
        rtp_codec::RTPCodecType, rtp_transceiver_direction::RTCRtpTransceiverDirection,
        RTCRtpTransceiverInit,
    },
};

#[tokio::test]
async fn a_view_whose_first_encoder_start_fails_is_closed() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("scrcpy-bridge-test-{}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let adb = dir.join("adb");
    fs::write(&adb, "#!/bin/sh\nexit 1\n")?;
    fs::set_permissions(&adb, fs::Permissions::from_mode(0o755))?;

    let mut media = MediaEngine::default();
    media.register_default_codecs()?;
    let viewer = APIBuilder::new()
        .with_media_engine(media)
        .build()
        .new_peer_connection(RTCConfiguration::default())
        .await?;
    let receive = RTCRtpTransceiverInit {
        direction: RTCRtpTransceiverDirection::Recvonly,
        send_encodings: vec![],
    };
    viewer
        .add_transceiver_from_kind(RTPCodecType::Video, Some(receive))
        .await?;
    let _control = viewer.create_data_channel("control", None).await?;
    let sdp = viewer.create_offer(None).await?.sdp;

    let mut bridge = tokio::process::Command::new(env!("CARGO_BIN_EXE_scrcpy-bridge"))
        .args(["--native-stdio", "--device-id", "none"])
        .args(["--adb-serial", "none", "--disable-audio"])
        .args(["--metrics-port", "0"])
        .env("PATH", &dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = bridge.stdin.take().context("stdin")?;
    let mut output = BufReader::new(bridge.stdout.take().context("stdout")?).lines();
    for frame in [
        json!({"type":"init","iceServers":[],"iceTransportPolicy":"all"}),
        json!({"type":"offer","viewerId":"viewer","sdp":sdp}),
    ] {
        input.write_all(format!("{frame}\n").as_bytes()).await?;
    }
    let closed = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(line) = output.next_line().await? {
            let frame: Value = serde_json::from_str(&line)?;
            if frame["type"] == "closed" {
                return Ok::<_, anyhow::Error>(frame);
            }
        }
        anyhow::bail!("the bridge ended without closing the view")
    })
    .await
    .context("the failed view stayed open")??;
    assert_eq!(closed["viewerId"], "viewer");
    viewer.close().await?;
    fs::remove_dir_all(dir)?;
    Ok(())
}
