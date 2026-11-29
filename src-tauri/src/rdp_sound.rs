//! The sound of an RDP session (schema 10's `rdp_sound`, on by default;
//! desktop only).
//!
//! Solanum offers the server plain 16-bit PCM only (48 and 44.1 kHz, stereo
//! and mono), so nothing is decoded here: each block goes to the window as it
//! came (`wire::audio`), and the window plays it through Web Audio. No volume
//! capability is advertised, so the server applies its own volume to the
//! samples. The server's blocks are bounded by the protocol (a Wave PDU holds
//! at most 64 KiB), a block whose length does not match its format is
//! dropped, and so is sound sent more than `MAX_AHEAD` ahead of the time it
//! takes to play (`Pace`).
//!
//! Windows wants this channel present for drive redirection too ([MS-RDPEFS]
//! Appendix A<1>), so a session with a shared folder and no sound still
//! attaches it, offering nothing (`SoundOut::silent`).

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use ironrdp_rdpsnd::client::RdpsndClientHandler;
use ironrdp_rdpsnd::pdu::{AudioFormat, PitchPdu, VolumePdu, WaveFormat};

/// Where the session's messages go (the window), as `rdp::Sink`.
pub(crate) type Out = Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>;

/// What the window holds before it plays a block (`RdpView`'s cushion),
/// told to the server so it can keep pictures and sound together.
pub(crate) const WINDOW_LATENCY: Duration = Duration::from_millis(80);

/// A PCM format of `channels` and `rate`, 16 bits a sample.
pub(crate) fn pcm(channels: u16, rate: u32) -> AudioFormat {
    let block = channels * 2;
    AudioFormat {
        format: WaveFormat::PCM,
        n_channels: channels,
        n_samples_per_sec: rate,
        n_avg_bytes_per_sec: rate * u32::from(block),
        n_block_align: block,
        bits_per_sample: 16,
        data: None,
    }
}

/// How long a block of `data` in `format` plays.
pub(crate) fn duration_of(format: &AudioFormat, data: &[u8]) -> Duration {
    let frames = (data.len() / usize::from(format.n_block_align.max(1))) as u128;
    let nanos = frames * 1_000_000_000 / u128::from(format.n_samples_per_sec.max(1));
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

/// How far ahead of the clock sound may be sent to the window.
pub(crate) const MAX_AHEAD: Duration = Duration::from_secs(1);

/// Keeps what goes to the window near the time it takes to play: blocks a
/// server sends faster than that (a flood) are dropped here instead of
/// queueing in the window's channel (D-012; the window itself drops what is
/// more than 0.5 s late).
#[derive(Debug, Default)]
pub(crate) struct Pace {
    /// When the first block went.
    origin: Option<std::time::Instant>,
    /// How much sound has gone since then.
    sent: Duration,
}

impl Pace {
    /// Whether a block that plays for `length` may go at `now`; counted if
    /// so. After a pause the clock starts over from now.
    pub(crate) fn admit(&mut self, now: std::time::Instant, length: Duration) -> bool {
        let origin = *self.origin.get_or_insert(now);
        let played = now.saturating_duration_since(origin);
        self.sent = self.sent.max(played);
        if self.sent.saturating_add(length) > played.saturating_add(MAX_AHEAD) {
            return false;
        }
        self.sent = self.sent.saturating_add(length);
        true
    }
}

/// The formats offered, in order of preference.
pub(crate) fn offered() -> Vec<AudioFormat> {
    vec![pcm(2, 48_000), pcm(2, 44_100), pcm(1, 48_000), pcm(1, 44_100), pcm(2, 22_050)]
}

/// The session's sound output.
pub(crate) struct SoundOut {
    out: Option<Out>,
    formats: Vec<AudioFormat>,
    pace: Pace,
}

impl std::fmt::Debug for SoundOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoundOut").field("plays", &self.out.is_some()).field("formats", &self.formats.len()).finish()
    }
}

impl SoundOut {
    /// Sound played in the window.
    pub(crate) fn playing(out: Out) -> Self {
        SoundOut { out: Some(out), formats: offered(), pace: Pace::default() }
    }

    /// The channel without sound (a shared folder needs it).
    pub(crate) fn silent() -> Self {
        SoundOut { out: None, formats: Vec::new(), pace: Pace::default() }
    }
}

/// A block as the window gets it, or None when it is not whole samples of an
/// offered format.
pub(crate) fn block(format: &AudioFormat, data: &[u8]) -> Option<Vec<u8>> {
    let offered = format.format == WaveFormat::PCM && format.bits_per_sample == 16 && matches!(format.n_channels, 1 | 2);
    if !offered || data.is_empty() || data.len() % usize::from(format.n_block_align.max(1)) != 0 {
        return None;
    }
    Some(crate::rdp::wire::audio(format.n_channels, format.n_samples_per_sec, data))
}

impl RdpsndClientHandler for SoundOut {
    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    /// What both sides have, in Solanum's order; said in the session's log.
    fn choose_formats(&self, server_formats: &[AudioFormat]) -> Vec<AudioFormat> {
        let chosen = ironrdp_rdpsnd::pdu::retain_offered(self.formats.clone(), server_formats);
        if let Some(out) = &self.out {
            out(crate::rdp::wire::text(crate::rdp::wire::LOG, crate::rdp::wire::LOG_INFO, &match chosen.first() {
                Some(f) => format!("Sound: {} Hz, {}.", f.n_samples_per_sec, if f.n_channels == 2 { "stereo" } else { "mono" }),
                None => "This server offers no sound Solanum can play (is its audio service running?).".into(),
            }));
        }
        chosen
    }

    fn wave(&mut self, format: &AudioFormat, _ts: u32, data: Cow<'_, [u8]>) {
        if let (Some(out), Some(message)) = (&self.out, block(format, &data)) {
            if self.pace.admit(std::time::Instant::now(), duration_of(format, &data)) {
                out(message);
            }
        }
    }

    fn playback_latency(&self) -> Duration {
        WINDOW_LATENCY
    }

    fn set_volume(&mut self, _volume: VolumePdu) {}

    fn set_pitch(&mut self, _pitch: PitchPdu) {}

    fn close(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn plain_pcm_is_offered_and_its_blocks_reach_the_window() {
        assert!(offered().iter().all(|f| f.format == WaveFormat::PCM && f.bits_per_sample == 16));
        assert_eq!(offered()[0].n_avg_bytes_per_sec, 192_000);
        let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let log = Arc::clone(&sent);
        let mut sound = SoundOut::playing(Arc::new(move |m| {
            log.lock().unwrap().push(m);
            true
        }));
        assert_eq!(sound.get_formats().len(), 5);
        let chosen = sound.choose_formats(&[pcm(1, 44_100), pcm(2, 48_000)]);
        assert_eq!(chosen, vec![pcm(2, 48_000), pcm(1, 44_100)], "ours, in our order");
        sent.lock().unwrap().clear();
        let samples: Vec<u8> = (0..16).collect();
        sound.wave(&pcm(2, 48_000), 0, Cow::Borrowed(&samples));
        let m = sent.lock().unwrap()[0].clone();
        assert_eq!(u32::from_le_bytes(m[..4].try_into().unwrap()), crate::rdp::wire::AUDIO);
        let body = &m[crate::rdp::wire::HEADER_LEN..];
        assert_eq!(u16::from_le_bytes([body[0], body[1]]), 2);
        assert_eq!(u32::from_le_bytes(body[2..6].try_into().unwrap()), 48_000);
        assert_eq!(&body[6..], &samples[..]);
    }

    /// D-012: a server sending sound faster than it plays (or flooding)
    /// gets no more than a second ahead of the clock into the window; after
    /// a pause the clock starts over.
    #[test]
    fn sound_faster_than_it_plays_is_dropped() {
        let t0 = std::time::Instant::now();
        let tenth = Duration::from_millis(100);
        let mut pace = Pace::default();
        assert_eq!((0..20).filter(|_| pace.admit(t0, tenth)).count(), 10, "a second ahead at most");
        assert!(!pace.admit(t0 + Duration::from_millis(50), tenth));
        assert!(pace.admit(t0 + Duration::from_millis(100), tenth), "as it plays, more goes");
        let later = t0 + Duration::from_secs(60);
        assert_eq!((0..20).filter(|_| pace.admit(later, tenth)).count(), 10, "no credit for the silence");
        assert_eq!(duration_of(&pcm(2, 48_000), &[0; 192_000]), Duration::from_secs(1));
        assert_eq!(duration_of(&pcm(1, 44_100), &[0; 8_820]), Duration::from_millis(100));
    }

    #[test]
    fn broken_blocks_and_silence_send_nothing() {
        assert!(block(&pcm(2, 44_100), &[1, 2, 3]).is_none(), "not whole samples");
        assert!(block(&pcm(2, 44_100), &[]).is_none());
        let mut adpcm = pcm(2, 44_100);
        adpcm.format = WaveFormat::ADPCM;
        assert!(block(&adpcm, &[0; 8]).is_none(), "a format never offered");
        let mut eight = pcm(1, 8_000);
        eight.bits_per_sample = 8;
        assert!(block(&eight, &[0; 8]).is_none());
        let mut silent = SoundOut::silent();
        assert!(silent.get_formats().is_empty(), "the channel only, for a shared folder");
        silent.wave(&pcm(2, 48_000), 0, Cow::Borrowed(&[0; 4]));
    }
}
