//! An offer lives for exactly one authenticated connection. No caller
//! supplies a path, command, package URL, version, or signing key.
use super::*;
use ai_commander_protocol::official_update::{
    ReleasePlatform, StableVersion, UPDATE_HEADER, UPDATE_VERSION, UpdateFrame, UpdateIntent,
    VerifiedRelease, parse_update_frame, verify_release,
};

// The public key is pinned at build time in the shared protocol crate.
pub(super) const PUBLISHER_PUBLIC_KEY: [u8; 32] =
    ai_commander_protocol::official_update::PUBLISHER_PUBLIC_KEY;

// A release build pins the independently reviewed public key and exact
// signed envelope together. Enable once official-release.json is signed via
// .github/workflows/sign-release.yml.
const RELEASE: Option<(&[u8; 32], &[u8])> = None;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn negotiated(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(UPDATE_HEADER).iter();
    values.next().and_then(|v| v.to_str().ok()) == Some(UPDATE_VERSION) && values.next().is_none()
}

#[derive(Clone)]
pub(super) struct Offer {
    id: Uuid,
    release: VerifiedRelease,
    platform: ReleasePlatform,
    tx: mpsc::Sender<RequestUpdate>,
}

pub(super) struct RequestUpdate {
    offer: Offer,
    headers: HeaderMap,
    done: oneshot::Sender<bool>,
}

fn release_envelope(
    platform: ReleasePlatform,
    component: bool,
) -> Option<(&'static [u8; 32], &'static [u8])> {
    // RELEASE is retained only for the isolated integration fixture's source
    // substitution. Production uses the same signed image channel as install.
    let (key, envelope) = match RELEASE {
        Some(value) => value,
        None => {
            let channel = if component {
                release_channel::component(platform)
                    .ok()?
                    .or(release_channel::active().ok()?)
            } else {
                release_channel::active().ok()?
            }?;
            (&PUBLISHER_PUBLIC_KEY, channel.envelope())
        }
    };
    Some((key, envelope))
}

pub(super) fn legacy_windows_manual_version(
    current: Option<&str>,
    platform: Option<DevicePlatform>,
) -> Option<String> {
    let platform = match platform? {
        DevicePlatform::Linux => ReleasePlatform::Linux,
        DevicePlatform::Windows => ReleasePlatform::Windows,
    };
    let version = StableVersion::parse(current?).ok()?;
    // Legacy clients fetch only the fixed unified envelope. An independent
    // release therefore requires the existing local installer/CLI/tray once.
    if version <= StableVersion::parse(release_channel::LEGACY_UNIFIED).ok()? {
        if let Some(channel) = release_channel::component(platform).ok()? {
            let release =
                verify_release(channel.envelope(), &PUBLISHER_PUBLIC_KEY, now(), version, 0)
                    .ok()?;
            release.artifact(platform)?;
            return Some(release.version().canonical());
        }
    }
    if platform != ReleasePlatform::Windows || version >= StableVersion::parse("v0.3.3").ok()? {
        return None;
    }
    let (key, envelope) = release_envelope(platform, false)?;
    let release = verify_release(envelope, key, now(), version, 0).ok()?;
    release.artifact(platform)?;
    Some(release.version().canonical())
}

pub(super) fn offer(
    enabled: bool,
    current: Option<&str>,
    platform: Option<DevicePlatform>,
    tx: mpsc::Sender<RequestUpdate>,
) -> Option<Offer> {
    if !enabled {
        return None;
    }
    let platform = match platform? {
        DevicePlatform::Linux => ReleasePlatform::Linux,
        DevicePlatform::Windows => ReleasePlatform::Windows,
    };
    let version = StableVersion::parse(current?).ok()?;
    // Older Windows helpers did not coordinate tray shutdown and could leave
    // the existing tray mapped while replacing it. Require the fixed local
    // installer once before offering future web-triggered upgrades.
    if platform == ReleasePlatform::Windows && version < StableVersion::parse("v0.3.3").ok()? {
        return None;
    }
    let component = version > StableVersion::parse(release_channel::LEGACY_UNIFIED).ok()?;
    // If a split platform channel is already active, legacy agents should
    // update directly via its local installer. Do not advertise a now
    // unnecessary intermediate unified web update to v0.3.9.
    if !component && RELEASE.is_none() && release_channel::component(platform).ok()?.is_some() {
        return None;
    }
    let (key, envelope) = release_envelope(platform, component)?;
    let release = verify_release(envelope, key, now(), version, 0).ok()?;
    release.artifact(platform)?;
    Some(Offer {
        id: Uuid::new_v4(),
        release,
        platform,
        tx,
    })
}

impl Offer {
    pub(super) fn summary(&self) -> Option<Value> {
        (!self.tx.is_closed() && now() < self.release.expires_at()).then(|| {
            json!({
                "id": self.id,
                "version": self.release.version().canonical()
            })
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    device_id: Uuid,
    offer_id: Uuid,
}

pub(super) async fn request(
    State(s): State<Relay>,
    headers: HeaderMap,
    Json(selection): Json<Selection>,
) -> Response {
    // Browser owner only. In particular a local fixture owner token or an
    // MCP bearer with access to this device cannot authorize an update.
    let Some(scope) = s
        .admin_post(&headers)
        .filter(|_| s.admin_session.is_some() || s.tenant)
    else {
        return status(StatusCode::UNAUTHORIZED, "owner session required");
    };
    let stamp = {
        let inner = s.inner.lock().unwrap();
        inner
            .devices
            .get(&selection.device_id)
            .filter(|d| d.scope == scope && !d.revoked)
            .and_then(|d| d.conn.as_ref()?.runtime.clone())
    };
    let Some(stamp) = stamp else {
        return status(StatusCode::NOT_FOUND, "update unavailable");
    };
    let (done, rx) = oneshot::channel();
    let result = s.with_current_runtime(&stamp, |i| {
        let id = selection.device_id;
        let conn = i.devices.get_mut(&id)?.conn.as_mut()?;
        let target = conn.update.as_ref()?;
        if target.id != selection.offer_id || target.summary().is_none() {
            return None;
        }
        let offer = conn.update.take()?;
        let version = offer.release.version().canonical();
        let tx = offer.tx.clone();
        audit_for(i, scope, Some(id), "device_update", None, "requested");
        if !i.healthy {
            return None;
        }
        tx.try_send(RequestUpdate {
            offer,
            headers,
            done,
        })
        .ok()?;
        Some(version)
    });
    let Some(version) = result else {
        return status(StatusCode::CONFLICT, "update unavailable");
    };
    // A sent commit is not an installation success. Only a subsequent
    // authenticated connection can report the new running version.
    match tokio::time::timeout(Duration::from_secs(85), rx).await {
        Ok(Ok(false)) => status(StatusCode::CONFLICT, "update declined"),
        Ok(Ok(true)) => private_json(json!({"status":"requested","version":version})),
        _ => status(StatusCode::BAD_GATEWAY, "update not confirmed"),
    }
}

async fn send(socket: &mut WebSocket, frame: UpdateFrame) -> Option<()> {
    let text = serde_json::to_string(&frame).ok()?;
    socket.send(Message::Text(text.into())).await.ok()
}

async fn response(socket: &mut WebSocket) -> Option<UpdateFrame> {
    loop {
        match socket.next().await?.ok()? {
            Message::Text(data) => return parse_update_frame(data.as_bytes()).ok(),
            Message::Pong(_) => (),
            Message::Ping(p) => socket.send(Message::Pong(p)).await.ok()?,
            _ => return None,
        }
    }
}

// An interrupted exchange terminates the connection. No stale control
// message can subsequently be interpreted as a tool response.
pub(super) async fn exchange(
    s: &Relay,
    socket: &mut WebSocket,
    stamp: &FullRuntimeStamp,
    scope: Scope,
    request: RequestUpdate,
) -> Option<()> {
    let RequestUpdate {
        offer,
        headers,
        done,
    } = request;
    let release = &offer.release;
    let authorized = || {
        !done.is_closed()
            && now() < release.expires_at()
            && s.admin_post(&headers) == Some(scope)
            && s.with_current_runtime(stamp, |_| Some(())).is_some()
    };
    if !authorized() {
        return None;
    }
    let intent = UpdateIntent {
        device_id: stamp.device_id(),
        access_grant: stamp.access_grant().clone(),
        session_generation: stamp.session_generation(),
        request_id: offer.id,
        version: release.version(),
        sequence: release.sequence(),
        manifest_sha256: release.manifest_sha256().to_owned(),
        platform: offer.platform,
        deadline_unix: (now() + 80).min(release.expires_at()),
    };
    send(
        socket,
        UpdateFrame::Prepare {
            intent: intent.clone(),
        },
    )
    .await?;
    let archive_sha256 = match response(socket).await? {
        UpdateFrame::Prepared {
            intent: echoed,
            archive_sha256,
        } if echoed == intent => archive_sha256,
        UpdateFrame::Final {
            intent: echoed,
            outcome: ai_commander_protocol::official_update::UpdateOutcome::Rejected,
        } if echoed == intent => {
            // An explicit negative reply does not damage the tool session.
            s.with_current_runtime(stamp, |i| {
                audit_for(
                    i,
                    scope,
                    Some(stamp.device_id()),
                    "device_update",
                    None,
                    "rejected",
                );
                Some(())
            })?;
            let _ = done.send(false);
            return Some(());
        }
        _ => return None,
    };
    if archive_sha256 != release.artifact(offer.platform)?.archive().sha256()
        || now() >= intent.deadline_unix
        || !authorized()
    {
        return None;
    }
    send(
        socket,
        UpdateFrame::Commit {
            intent,
            archive_sha256,
        },
    )
    .await?;
    let _ = done.send(true);
    Some(())
}
